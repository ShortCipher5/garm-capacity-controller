//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"
)

// Read-only, fixed executable paths. We never install network rules, execute
// configurable commands, or accept a declarative site's claimed policy as fact.
func stockInspectionExecutable(path string) bool {
	real, e := filepath.EvalSymlinks(path)
	if e != nil || real != path || rootControlledAncestors(filepath.Dir(real)) != nil {
		return false
	}
	i, e := os.Stat(real)
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&0022 != 0 || i.Mode().Perm()&0111 == 0 || i.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return false
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// Debian's usrmerge iproute2 package may place the regular executable in
// /usr/bin and leave /usr/sbin/ip as a symlink. Choose only a fixed, directly
// validated executable; never follow the alias or search PATH.
func stockIPInspectionPath(valid func(string) bool) string {
	if valid == nil {
		return ""
	}
	for _, path := range []string{"/usr/sbin/ip", "/usr/bin/ip"} {
		if valid(path) {
			return path
		}
	}
	return ""
}

type stockLimitedOutput struct{ b bytes.Buffer }

func (w *stockLimitedOutput) Write(p []byte) (int, error) {
	if len(p) > 1<<20-w.b.Len() {
		return 0, ErrBoundary
	}
	return w.b.Write(p)
}
func readStockNamespaceCommand(ctx context.Context, o Observation, path string, args ...string) ([]byte, error) {
	if !stockInspectionExecutable("/usr/bin/nsenter") || !stockInspectionExecutable(path) {
		return nil, ErrBoundary
	}
	f, e := o.OpenNetworkNamespace()
	if e != nil {
		return nil, ErrBoundary
	}
	defer f.Close()
	cmd := exec.CommandContext(ctx, "/usr/bin/nsenter", append([]string{"--net=/proc/self/fd/3", "--", path}, args...)...)
	cmd.ExtraFiles = []*os.File{f}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var out stockLimitedOutput
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if cmd.Run() != nil {
		return nil, ErrBoundary
	}
	return out.b.Bytes(), nil
}

func stockNamespaceAddress(raw []byte, c StockEgressConfig) (string, error) {
	// ip -j -4 address show: allow only a single non-loopback interface, exact
	// source and prefix; no additional non-loopback IPv4 address or alias.
	var rows []struct {
		Ifname  string `json:"ifname"`
		Ifindex int    `json:"ifindex"`
		Address []struct {
			Family, Local string
			Prefixlen     int
			Scope         string
		} `json:"addr_info"`
	}
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 2 {
		return "", ErrBoundary
	}
	peer := false
	lo := false
	index := 0
	bridge := netip.MustParsePrefix(c.BridgeCIDR)
	for _, r := range rows {
		if r.Ifindex <= 0 || len(r.Address) != 1 {
			return "", ErrBoundary
		}
		a := r.Address[0]
		if a.Family != "inet" {
			return "", ErrBoundary
		}
		if r.Ifname == "lo" {
			if lo || a.Local != "127.0.0.1" || a.Prefixlen != 8 || a.Scope != "host" {
				return "", ErrBoundary
			}
			lo = true
			continue
		}
		if peer || r.Ifname != "eth0" || a.Local != c.Peer || a.Prefixlen != bridge.Bits() || a.Scope != "global" {
			return "", ErrBoundary
		}
		peer = true
		index = r.Ifindex
	}
	if !peer || !lo {
		return "", ErrBoundary
	}
	return fmt.Sprint(index), nil
}
func stockHostBridgeIndex(c StockEgressConfig) (int, error) {
	listen := netip.MustParseAddrPort(c.Listen)
	b := netip.MustParsePrefix(c.BridgeCIDR)
	interfaces, e := net.Interfaces()
	if e != nil {
		return 0, ErrBoundary
	}
	found := 0
	for _, i := range interfaces {
		addrs, e := i.Addrs()
		if e != nil {
			return 0, ErrBoundary
		}
		for _, raw := range addrs {
			p, e := netip.ParsePrefix(raw.String())
			if e != nil || p.Addr() != listen.Addr() {
				continue
			}
			if found != 0 || i.Index <= 0 || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || p.Masked() != b {
				return 0, ErrBoundary
			}
			found = i.Index
		}
	}
	if found == 0 {
		return 0, ErrBoundary
	}
	return found, nil
}

// Expected exact nftables program (installed only by separately authorized site
// commissioning):
//
//	table inet garm_stock_egress {
//	  chain output { type filter hook output priority 300; policy drop;
//	    oifname "lo" accept
//	    meta skuid 65530 ip daddr <bridge IP> tcp dport <port> accept
//	  }
//	}
//
// Commissioning provides a dedicated namespace with no other nftables objects
// (including Docker embedded DNS NAT; the stock proxy address is literal).
// The namespace-local output filter after ordinary output DNAT permits only
// loopback and the exact proxy endpoint under stock UID. Its drop verdict
// cannot be overridden by another base chain. Trusted root owns this namespace.
func stockFirewallPolicy(raw []byte, c StockEgressConfig) error {
	var top struct {
		Entries []map[string]json.RawMessage `json:"nftables"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&top) != nil || d.Decode(new(any)) != io.EOF {
		return ErrBoundary
	}
	// Compare actual netfilter semantics, not a supplied receipt. Runtime-only
	// numeric handles are permitted and removed from table/chain/rule wrappers;
	// no extra rules, sets, expressions, comments, verdicts or other objects.
	var actual []map[string]any
	metadata := false
	for _, entry := range top.Entries {
		if len(entry) != 1 {
			return ErrBoundary
		}
		for k, v := range entry {
			if k == "metainfo" {
				if metadata || len(actual) != 0 {
					return ErrBoundary
				}
				metadata = true
				continue
			}
			if k != "table" && k != "chain" && k != "rule" {
				return ErrBoundary
			}
			var body map[string]any
			if json.Unmarshal(v, &body) != nil {
				return ErrBoundary
			}
			if h, ok := body["handle"]; ok {
				if n, ok := h.(float64); !ok || n <= 0 || n != float64(uint64(n)) {
					return ErrBoundary
				}
				delete(body, "handle")
			}
			actual = append(actual, map[string]any{k: body})
		}
	}
	want, e := stockExpectedFirewall(c)
	if e != nil || !reflect.DeepEqual(actual, want) {
		return ErrBoundary
	}
	return nil
}

// stockExpectedFirewall returns the complete expected nft JSON semantics, in
// fixed order. A separate rendering helper emits the equivalent native nft
// script. Role routes allow only their literal TCP destination. Ingress gets
// reply-only connections to one peer, never NEW outbound traffic.
func stockExpectedFirewall(c StockEgressConfig) ([]map[string]any, error) {
	if !c.validEssentialRoutes() {
		return nil, ErrBoundary
	}
	target, e := netip.ParseAddrPort(c.Listen)
	if e != nil {
		return nil, ErrBoundary
	}
	m := func(left any, right any) map[string]any {
		return map[string]any{"match": map[string]any{"op": "==", "left": left, "right": right}}
	}
	meta := func(k string) map[string]any { return map[string]any{"meta": map[string]any{"key": k}} }
	payload := func(p, f string) map[string]any {
		return map[string]any{"payload": map[string]any{"protocol": p, "field": f}}
	}
	ct := func(k string) map[string]any { return map[string]any{"ct": map[string]any{"key": k}} }
	rule := func(verdict string, expr ...map[string]any) map[string]any {
		expr = append(expr, map[string]any{verdict: nil})
		return map[string]any{"rule": map[string]any{"family": "inet", "table": "garm_stock_egress", "chain": "output", "expr": expr}}
	}
	out := []map[string]any{{"table": map[string]any{"family": "inet", "name": "garm_stock_egress"}}, {"chain": map[string]any{"family": "inet", "table": "garm_stock_egress", "name": "output", "type": "filter", "hook": "output", "prio": 300, "policy": "drop"}}, rule("drop", m(payload("ip", "daddr"), "127.0.0.11")), rule("accept", m(meta("oifname"), "lo")), rule("accept", m(meta("skuid"), 65530), m(payload("ip", "daddr"), target.Addr().String()), m(payload("tcp", "dport"), int(target.Port())))}
	for _, route := range []string{c.WriterEndpoint, c.OwnerAEndpoint, c.OwnerBEndpoint} {
		if route == "" {
			continue
		}
		a := netip.MustParseAddrPort(route)
		out = append(out, rule("accept", m(meta("skuid"), 65532), m(payload("ip", "daddr"), a.Addr().String()), m(payload("tcp", "dport"), int(a.Port()))))
	}
	if c.IngressPeer != "" {
		out = append(out, rule("accept", m(meta("skuid"), 65531), m(payload("ip", "daddr"), c.IngressPeer), m(payload("tcp", "sport"), 8443), m(ct("state"), "established"), m(ct("direction"), "reply")))
	}
	// Use the exact JSON decoder shape (float64 numbers and []any expression arrays).
	raw, _ := json.Marshal(out)
	var want []map[string]any
	if json.Unmarshal(raw, &want) != nil {
		return nil, ErrBoundary
	}
	return want, nil
}

func stockFirewallScript(c StockEgressConfig) ([]byte, error) {
	if !c.validEssentialRoutes() {
		return nil, ErrBoundary
	}
	t, e := netip.ParseAddrPort(c.Listen)
	if e != nil {
		return nil, ErrBoundary
	}
	// Never run on a host namespace. Commissioner's caller authenticates the
	// private Docker network, exact pinned namespace FD, and semantic boot/DNS
	// boundary before replacing that namespace's own nft table atomically.
	var b strings.Builder
	fmt.Fprint(&b, "flush ruleset\ntable inet garm_stock_egress {\n chain output {\n  type filter hook output priority 300; policy drop;\n  ip daddr 127.0.0.11 drop\n  oifname \"lo\" accept\n")
	fmt.Fprintf(&b, "  meta skuid 65530 ip daddr %s tcp dport %d accept\n", t.Addr(), t.Port())
	for _, route := range []string{c.WriterEndpoint, c.OwnerAEndpoint, c.OwnerBEndpoint} {
		if route == "" {
			continue
		}
		a := netip.MustParseAddrPort(route)
		fmt.Fprintf(&b, "  meta skuid 65532 ip daddr %s tcp dport %d accept\n", a.Addr(), a.Port())
	}
	if c.IngressPeer != "" {
		fmt.Fprintf(&b, "  meta skuid 65531 ip daddr %s tcp sport 8443 ct state established ct direction reply accept\n", c.IngressPeer)
	}
	fmt.Fprint(&b, " }\n}\n")
	return []byte(b.String()), nil
}

func observeStockEgressPolicy(ctx context.Context, c StockEgressConfig, o Observation) (string, error) {
	return observeStockEgressPolicyAt(ctx, c, o, time.Now().UTC())
}

func observeStockEgressPolicyAt(ctx context.Context, c StockEgressConfig, o Observation, at time.Time) (string, error) {
	// Observe both peer and netfilter in the pinned live namespace; check the
	// actual host bind address as well. The caller then rechecks topology.
	if stockObserveInternalBridgeAt(ctx, c, false, at) != nil {
		return "", ErrBoundary
	}
	host, e := stockHostBridgeIndex(c)
	if e != nil {
		return "", ErrBoundary
	}
	ipPath := stockIPInspectionPath(stockInspectionExecutable)
	if ipPath == "" {
		return "", ErrBoundary
	}
	raw, e := readStockNamespaceCommand(ctx, o, ipPath, "-j", "-4", "address", "show")
	if e != nil {
		return "", ErrBoundary
	}
	peer, e := stockNamespaceAddress(raw, c)
	if e != nil {
		return "", ErrBoundary
	}
	fw, e := readStockNamespaceCommand(ctx, o, "/usr/sbin/nft", "-j", "-n", "-y", "-s", "list", "ruleset")
	if e != nil || stockFirewallPolicy(fw, c) != nil {
		return "", ErrBoundary
	}
	// Hash policy bytes too: even an otherwise semantically compatible
	// replacement changes the generation and closes existing tunnels.
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%d\x00%s\x00%x", host, peer, sha256.Sum256(fw))))), nil
}

func stockProcTCPAddress(a netip.AddrPort) string {
	ip := a.Addr().As4()
	return fmt.Sprintf("%02X%02X%02X%02X:%04X", ip[3], ip[2], ip[1], ip[0], a.Port())
}
func stockPeerSocket(raw []byte, peer, listen netip.AddrPort) bool {
	lines := strings.Split(string(raw), "\n")
	if len(lines) < 2 || !strings.Contains(lines[0], "local_address") {
		return false
	}
	n := 0
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 10 {
			return false
		}
		if f[1] == stockProcTCPAddress(peer) && f[2] == stockProcTCPAddress(listen) && f[3] == "01" && f[7] == "65530" {
			n++
		}
	}
	return n == 1
}
func verifyStockEgressPeer(ctx context.Context, c StockEgressConfig, in net.Conn) error {
	r, ok := in.RemoteAddr().(*net.TCPAddr)
	l, lok := in.LocalAddr().(*net.TCPAddr)
	if !ok || !lok {
		return ErrBoundary
	}
	rp, lp := r.AddrPort(), l.AddrPort()
	rp = netip.AddrPortFrom(rp.Addr().Unmap(), rp.Port())
	lp = netip.AddrPortFrom(lp.Addr().Unmap(), lp.Port())
	if lp.String() != c.Listen || rp.Addr().String() != c.Peer || rp.Port() == 0 {
		return ErrBoundary
	}
	bounded, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	o, e := Observe(bounded, c.Boundary)
	if e != nil {
		return ErrBoundary
	}
	raw, e := boundedRead(fmt.Sprintf("/proc/%d/net/tcp", o.garmPID), 4<<20)
	if e != nil || !stockPeerSocket(raw, rp, lp) {
		return ErrBoundary
	}
	after, e := Observe(bounded, c.Boundary)
	if e != nil || !samePassthroughGeneration(o, after) {
		return ErrBoundary
	}
	return nil
}
