//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"time"
)

type stockBridgeNetwork struct {
	ID                                        string `json:"Id"`
	Name                                      string
	Driver, Scope                             string
	Internal, Ingress, Attachable, EnableIPv6 bool
	EnableIPv4                                *bool
	Options, Labels                           map[string]string
	IPAM                                      struct {
		Driver  string
		Options map[string]string
		Config  []struct {
			Subnet, Gateway, IPRange string
			AuxAddress               map[string]string `json:"AuxiliaryAddresses"`
		}
	}
	Containers map[string]struct{ IPv4Address, IPv6Address string }
}

func stockNetworkMatches(n stockBridgeNetwork, c StockEgressConfig, empty bool) bool {
	target, e := netip.ParseAddrPort(c.Listen)
	if e != nil {
		return false
	}
	if n.ID != c.NetworkID || n.Driver != "bridge" || n.Scope != "local" || !n.Internal || n.Ingress || n.Attachable || n.EnableIPv6 || (n.EnableIPv4 != nil && !*n.EnableIPv4) || len(n.Options) != 0 || n.Labels["capacity.disposable-stock-egress"] != "true" || n.IPAM.Driver != "default" || len(n.IPAM.Options) != 0 || len(n.IPAM.Config) != 1 {
		return false
	}
	ipam := n.IPAM.Config[0]
	if ipam.Subnet != c.BridgeCIDR || ipam.Gateway != target.Addr().String() || ipam.IPRange != "" || len(ipam.AuxAddress) != 0 {
		return false
	}
	if empty {
		return len(n.Containers) == 0
	}
	if len(n.Containers) != 1 {
		return false
	}
	peer, ok := n.Containers[c.Boundary.GarmID]
	return ok && peer.IPv4Address == fmt.Sprintf("%s/%d", c.Peer, netip.MustParsePrefix(c.BridgeCIDR).Bits()) && peer.IPv6Address == ""
}
func stockObserveInternalBridge(ctx context.Context, c StockEgressConfig, empty bool) error {
	return stockObserveInternalBridgeAt(ctx, c, empty, time.Now().UTC())
}

func stockObserveInternalBridgeAt(ctx context.Context, c StockEgressConfig, empty bool, at time.Time) error {
	if os.Geteuid() != 0 || c.validateAt(at) != nil || rootControlledAncestors("/run") != nil {
		return ErrBoundary
	}
	d, e := newDockerInspectionReader(c.Boundary.DockerSocket)
	if e != nil {
		return ErrBoundary
	}
	defer d.close()
	var n stockBridgeNetwork
	if d.get(ctx, "/networks/"+c.NetworkID, &n) != nil || !stockNetworkMatches(n, c, empty) {
		return ErrBoundary
	}
	v, e := d.inspect(ctx, c.Boundary.GarmID)
	if e != nil || len(v.HostConfig.Dns) != 1 || v.HostConfig.Dns[0] != "127.0.0.1" || len(v.HostConfig.DnsSearch) != 0 || len(v.HostConfig.DnsOptions) != 0 {
		return ErrBoundary
	}
	if empty {
		if !stockBootContainerMatches(v, n, c) {
			return ErrBoundary
		}
		return nil
	}

	if v.NetworkSettings == nil || len(v.NetworkSettings.Networks) != 1 {
		return ErrBoundary
	}
	for _, a := range v.NetworkSettings.Networks {
		if a.NetworkID != c.NetworkID || a.IPAddress != c.Peer || a.IPPrefixLen != netip.MustParsePrefix(c.BridgeCIDR).Bits() || a.Gateway != "" {
			return ErrBoundary
		}
	}
	return nil
}

func stockBootContainerMatches(v container, n stockBridgeNetwork, c StockEgressConfig) bool {
	if v.State.Running || v.ID != c.Boundary.GarmID || v.Image != c.Boundary.GarmImage || v.Config.User != "65530:65530" || v.Config.WorkingDir != "/" || len(v.Config.Entrypoint) != 0 || !reflect.DeepEqual(v.Config.Cmd, managedStockCommand()) || !reflect.DeepEqual(v.Config.Env, []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}) || v.HostConfig.Privileged || !v.HostConfig.ReadonlyRootfs || len(v.HostConfig.CapAdd) != 0 || !contains(v.HostConfig.CapDrop, "ALL") || !contains(v.HostConfig.SecurityOpt, "no-new-privileges:true") || len(v.HostConfig.PortBindings) != 0 || v.HostConfig.PublishAllPorts == nil || *v.HostConfig.PublishAllPorts || v.HostConfig.PidMode != "" || v.HostConfig.IpcMode == "host" || len(v.HostConfig.Devices) != 0 || v.NetworkSettings == nil || len(v.NetworkSettings.Networks) != 1 || n.Name == "" || (v.HostConfig.NetworkMode != n.ID && v.HostConfig.NetworkMode != n.Name) {
		return false
	}
	for name, a := range v.NetworkSettings.Networks {
		if (name != n.Name && name != n.ID) || (a.NetworkID != "" && a.NetworkID != n.ID) || a.IPAMConfig == nil || a.IPAMConfig.IPv4Address != c.Peer || a.IPAMConfig.IPv6Address != "" {
			return false
		}
	}
	return true
}

// StockEgressPreflightNetwork checks an existing, empty, dedicated Docker
// internal network before stock starts. No network is created or adopted here.
// The initial transition must attach ONLY this exact ID at the pinned IP. An
// internal network has no Internet route before the namespace firewall exists.
func StockEgressPreflightNetwork(ctx context.Context, c StockEgressConfig) error {
	if ctx == nil || c.ExpectedGeneration != "" || c.WriterEndpoint != "" || c.OwnerAEndpoint != "" || c.OwnerBEndpoint != "" || c.IngressPeer != "" {
		return ErrBoundary
	}
	ctx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	return stockObserveInternalBridge(ctx, c, true)
}

// StockEgressFirewallCommissioning is an explicit disposable-only, namespace
// limited operation. It replaces only the independently reviewed exact boot
// ruleset in the authenticated private namespace, not host or production nft.
// Initial staged gateway/ingress external routes must remain absent.
type StockEgressFirewallCommissioning struct {
	Config                    StockEgressConfig `json:"config"`
	ExpectedBootRulesetSHA256 string            `json:"expected_boot_ruleset_sha256,omitempty"`
}

func stockBootRulesetSafe(raw []byte) bool {
	// Docker DNS NAT uses one IPv4 nat table and named OUTPUT/POSTROUTING
	// (including DOCKER_ aliases). Never adopt any other preexisting table or
	// object. The reviewer pins the exact actual bytes before removal. Empty
	// rulesets are accepted only on the verified dedicated internal network.
	var top struct {
		Entries []map[string]json.RawMessage `json:"nftables"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&top) != nil || d.Decode(new(any)) != io.EOF {
		return false
	}
	table := false
	chains := map[string]bool{}
	meta := false
	allowed := func(s string) bool {
		return s == "OUTPUT" || s == "POSTROUTING" || s == "DOCKER_OUTPUT" || s == "DOCKER_POSTROUTING"
	}
	for _, entry := range top.Entries {
		if len(entry) != 1 {
			return false
		}
		for k, v := range entry {
			if k == "metainfo" {
				if meta || table {
					return false
				}
				meta = true
				continue
			}
			var body struct {
				Family, Table, Name, Chain string
				Expr                       []map[string]json.RawMessage
			}
			if json.Unmarshal(v, &body) != nil || body.Family != "ip" {
				return false
			}
			switch k {
			case "table":
				if table || body.Name != "nat" {
					return false
				}
				table = true
			case "chain":
				if !table || body.Table != "nat" || !allowed(body.Name) || chains[body.Name] {
					return false
				}
				chains[body.Name] = true
			case "rule":
				if !table || body.Table != "nat" || !chains[body.Chain] || len(body.Expr) == 0 || len(body.Expr) > 8 {
					return false
				}
				addressMatch := false
				verdict := false
				for _, expr := range body.Expr {
					if len(expr) != 1 {
						return false
					}
					for ek, ev := range expr {
						switch ek {
						case "match":
							var m struct {
								Op    string
								Left  map[string]json.RawMessage
								Right json.RawMessage
							}
							if json.Unmarshal(ev, &m) != nil || m.Op != "==" || len(m.Left) != 1 {
								return false
							}
							if payload, ok := m.Left["payload"]; ok {
								var p struct{ Protocol, Field string }
								if json.Unmarshal(payload, &p) != nil {
									return false
								}
								if p.Protocol == "ip" && (p.Field == "saddr" || p.Field == "daddr") {
									var a string
									if json.Unmarshal(m.Right, &a) != nil || a != "127.0.0.11" {
										return false
									}
									addressMatch = true
								} else if (p.Protocol == "tcp" || p.Protocol == "udp") && (p.Field == "sport" || p.Field == "dport") {
									var port uint16
									if json.Unmarshal(m.Right, &port) != nil || port == 0 {
										return false
									}
								} else {
									return false
								}
							} else if meta, ok := m.Left["meta"]; ok {
								var p struct{ Key string }
								var proto string
								if json.Unmarshal(meta, &p) != nil || p.Key != "l4proto" || json.Unmarshal(m.Right, &proto) != nil || (proto != "tcp" && proto != "udp") {
									return false
								}
							} else {
								return false
							}
						case "dnat", "snat":
							var nat struct {
								Addr string
								Port uint16
							}
							if json.Unmarshal(ev, &nat) != nil || nat.Port == 0 || (ek == "dnat" && nat.Addr != "127.0.0.11") || (ek == "snat" && (nat.Addr != "" && nat.Addr != "127.0.0.11")) || (ek == "snat" && nat.Port != 53) || verdict {
								return false
							}
							verdict = true
						case "counter":
						case "jump":
							var j struct{ Target string }
							if json.Unmarshal(ev, &j) != nil || (j.Target != "DOCKER_OUTPUT" && j.Target != "DOCKER_POSTROUTING") || verdict {
								return false
							}
							verdict = true
						default:
							return false
						}
					}
				}
				if !addressMatch || !verdict {
					return false
				}
			default:
				return false
			}
		}
	}
	return true
}
func rawStockBootRuleset(ctx context.Context, c StockEgressConfig, o Observation) ([]byte, error) {
	if stockObserveInternalBridge(ctx, c, false) != nil {
		return nil, ErrBoundary
	}
	raw, e := readStockNamespaceCommand(ctx, o, "/usr/sbin/nft", "-j", "-n", "-y", "-s", "list", "ruleset")
	if e != nil {
		return nil, ErrBoundary
	}
	if stockBootRulesetSafe(raw) {
		return raw, nil
	}
	// nft exposes some Docker iptables-nft translations as opaque xt targets.
	// Bind an exact complete second view and require nft to be unchanged around
	// it. Invoke only the fixed root-owned multiplexer, not a PATH/symlink alias.
	saved, e := readStockNamespaceCommand(ctx, o, "/usr/sbin/xtables-nft-multi", "iptables-nft-save", "-t", "nat")
	if e != nil {
		return nil, ErrBoundary
	}
	normalized, ok := stockBootXTRuleset(raw, saved)
	if !ok {
		return nil, ErrBoundary
	}
	after, e := readStockNamespaceCommand(ctx, o, "/usr/sbin/nft", "-j", "-n", "-y", "-s", "list", "ruleset")
	if e != nil || !bytes.Equal(raw, after) {
		return nil, ErrBoundary
	}
	// Length-delimited framing eliminates ambiguities in the review fingerprint.
	return json.Marshal(struct{ NFT, Saved []byte }{raw, normalized})
}
func ObserveStockEgressBootRuleset(ctx context.Context, c StockEgressFirewallCommissioning) (string, error) {
	if ctx == nil || c.Config.validate() != nil || c.Config.ExpectedGeneration != "" || c.ExpectedBootRulesetSHA256 != "" {
		return "", ErrBoundary
	}
	o, e := Observe(ctx, c.Config.Boundary)
	if e != nil {
		return "", ErrBoundary
	}
	raw, e := rawStockBootRuleset(ctx, c.Config, o)
	if e != nil {
		return "", ErrBoundary
	}
	after, e := Observe(ctx, c.Config.Boundary)
	if e != nil || !samePassthroughGeneration(o, after) {
		return "", ErrBoundary
	}
	return stockBootFingerprint(o, c.Config, raw)
}
func stockBootFingerprint(o Observation, c StockEgressConfig, raw []byte) (string, error) {
	generation, e := passthroughGeneration(o)
	if e != nil {
		return "", ErrBoundary
	}
	p, _ := json.Marshal(c)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("stock-egress-boot/v1\x00%s\x00%x\x00%x", generation, sha256.Sum256(p), sha256.Sum256(raw))))), nil
}
func CommissionStockEgressFirewall(ctx context.Context, c StockEgressFirewallCommissioning) error {
	if ctx == nil || c.Config.validate() != nil || c.Config.ExpectedGeneration != "" || !digest.MatchString(c.ExpectedBootRulesetSHA256) || !stockInspectionExecutable("/usr/bin/nsenter") || !stockInspectionExecutable("/usr/sbin/nft") {
		return ErrBoundary
	}
	ctx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	o, e := Observe(ctx, c.Config.Boundary)
	if e != nil {
		return ErrBoundary
	}
	raw, e := rawStockBootRuleset(ctx, c.Config, o)
	if e != nil {
		return ErrBoundary
	}
	pin, e := stockBootFingerprint(o, c.Config, raw)
	if e != nil || pin != c.ExpectedBootRulesetSHA256 {
		return ErrBoundary
	}
	// Must be the deployed, private namespace FD, not a path supplied by the
	// caller. Reinspect before mutation; never execute on host or an alias.
	after, e := Observe(ctx, c.Config.Boundary)
	if e != nil || !samePassthroughGeneration(o, after) || stockObserveInternalBridge(ctx, c.Config, false) != nil {
		return ErrBoundary
	}
	f, e := after.OpenNetworkNamespace()
	if e != nil {
		return ErrBoundary
	}
	defer f.Close()
	actual, e := rawStockBootRuleset(ctx, c.Config, after)
	if e != nil || !bytes.Equal(raw, actual) {
		return ErrBoundary
	}
	script, e := stockFirewallScript(c.Config)
	if e != nil {
		return ErrBoundary
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/nsenter", "--net=/proc/self/fd/3", "--", "/usr/sbin/nft", "-f", "-")
	cmd.ExtraFiles = []*os.File{f}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(script)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if cmd.Run() != nil {
		return ErrBoundary
	}
	fresh, e := Observe(ctx, c.Config.Boundary)
	if e != nil || !samePassthroughGeneration(after, fresh) {
		return ErrBoundary
	}
	_, e = observeStockEgressPolicy(ctx, c.Config, fresh)
	if e != nil {
		return ErrBoundary
	}
	return nil
}
