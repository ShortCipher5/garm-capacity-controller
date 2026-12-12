//go:build linux

package dirintake

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"reflect"
)

var (
	// ErrMediatedEgressUnproven indicates that the host-side no-direct-path
	// nftables policy preventing direct guest access to GitHub could not be
	// verified in the kernel.
	ErrMediatedEgressUnproven = errors.New("no-direct-path mediated egress policy unproven")
)

// MediatedEgressSpec defines the enforceable host-side no-direct-path nftables
// policy for a single isolated runner guest.
//
// Invariant:
//   - host_input: permits ONLY TCP from GuestIP on GuestInterface to
//     HostTransitIP:BrokerPort; drops all other host input from GuestInterface.
//   - host_output: permits ONLY established/related return traffic from
//     HostTransitIP:BrokerPort to GuestIP (plus related ICMP errors); drops
//     all other host output to GuestInterface.
//   - transit (forward hook): drops ALL forwarded traffic from/to GuestInterface
//     (zero direct TCP/UDP 443 or any other direct path to GitHub or the internet).
type MediatedEgressSpec struct {
	TableName      string `json:"table_name"`
	GuestInterface string `json:"guest_interface"`
	GuestIP        string `json:"guest_ip"`
	HostTransitIP  string `json:"host_transit_ip"`
	BrokerPort     uint16 `json:"broker_port"`
}

func (s MediatedEgressSpec) Valid() bool {
	if len(s.TableName) == 0 || len(s.TableName) > 48 || !isSafeNFTIdent(s.TableName) {
		return false
	}
	if len(s.GuestInterface) == 0 || len(s.GuestInterface) > 15 || !isSafeNFTIdent(s.GuestInterface) {
		return false
	}
	gIP, err1 := netip.ParseAddr(s.GuestIP)
	hIP, err2 := netip.ParseAddr(s.HostTransitIP)
	if err1 != nil || err2 != nil || !gIP.Is4() || !hIP.Is4() ||
		!gIP.IsPrivate() || !hIP.IsPrivate() || gIP.IsLoopback() || hIP.IsLoopback() ||
		gIP == hIP || gIP.String() != s.GuestIP || hIP.String() != s.HostTransitIP {
		return false
	}
	return s.BrokerPort > 0
}

func isSafeNFTIdent(s string) bool {
	for i, r := range s {
		if i == 0 && !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

type nftObj = map[string]any

func nftMeta(k string) nftObj { return nftObj{"meta": nftObj{"key": k}} }
func nftPayload(proto, field string) nftObj {
	return nftObj{"payload": nftObj{"protocol": proto, "field": field}}
}
func nftMatch(left any, op string, right any) nftObj {
	return nftObj{"match": nftObj{"op": op, "left": left, "right": right}}
}

// CompileNoDirectPathNFTables returns the exact canonical nftables JSON objects
// for the no-direct-path policy enforced on the host.
func CompileNoDirectPathNFTables(s MediatedEgressSpec) ([]nftObj, error) {
	if !s.Valid() {
		return nil, ErrMediatedEgressUnproven
	}
	table := s.TableName
	iface := s.GuestInterface
	out := []nftObj{
		{"table": nftObj{"family": "inet", "name": table}},
	}
	chain := func(name, hook string, prio int) {
		out = append(out, nftObj{"chain": nftObj{
			"family": "inet",
			"table":  table,
			"name":   name,
			"type":   "filter",
			"hook":   hook,
			"prio":   prio,
			"policy": "accept",
		}})
	}
	chain("host_input", "input", -320)
	chain("host_output", "output", -160)
	chain("transit", "forward", -320)

	rule := func(ch string, expr ...nftObj) {
		out = append(out, nftObj{"rule": nftObj{"family": "inet", "table": table, "chain": ch, "expr": expr}})
	}
	drop := nftObj{"drop": nil}
	accept := nftObj{"accept": nil}

	// 1. host_input: permit ONLY GuestIP -> HostTransitIP:BrokerPort TCP on GuestInterface; drop everything else.
	rule("host_input",
		nftMatch(nftMeta("iifname"), "==", iface),
		nftMatch(nftMeta("nfproto"), "==", "ipv4"),
		nftMatch(nftPayload("ip", "saddr"), "==", s.GuestIP),
		nftMatch(nftPayload("ip", "daddr"), "==", s.HostTransitIP),
		nftMatch(nftPayload("tcp", "dport"), "==", int(s.BrokerPort)),
		accept,
	)
	rule("host_input", nftMatch(nftMeta("iifname"), "==", iface), drop)

	// 2. host_output: permit ONLY established/related return traffic from HostTransitIP:BrokerPort -> GuestIP.
	rule("host_output",
		nftMatch(nftMeta("oifname"), "==", iface),
		nftMatch(nftMeta("nfproto"), "==", "ipv4"),
		nftMatch(nftPayload("ip", "saddr"), "==", s.HostTransitIP),
		nftMatch(nftPayload("ip", "daddr"), "==", s.GuestIP),
		nftMatch(nftPayload("tcp", "sport"), "==", int(s.BrokerPort)),
		nftMatch(nftObj{"ct": nftObj{"key": "state"}}, "in", nftObj{"set": []string{"established", "related"}}),
		accept,
	)
	rule("host_output", nftMatch(nftMeta("oifname"), "==", iface), drop)

	// 3. transit (forward): DROP ALL forwarded traffic from or to GuestInterface (zero direct path to GitHub/internet).
	rule("transit", nftMatch(nftMeta("iifname"), "==", iface), drop)
	rule("transit", nftMatch(nftMeta("oifname"), "==", iface), drop)

	return out, nil
}

// RenderNoDirectPathNFTablesText renders a human-readable nftables config file
// matching CompileNoDirectPathNFTables exactly.
func RenderNoDirectPathNFTablesText(s MediatedEgressSpec) (string, error) {
	if !s.Valid() {
		return "", ErrMediatedEgressUnproven
	}
	return fmt.Sprintf(`table inet %s {
	chain host_input {
		type filter hook input priority -320; policy accept;
		iifname "%s" meta nfproto ipv4 ip saddr %s ip daddr %s tcp dport %d accept
		iifname "%s" drop
	}

	chain host_output {
		type filter hook output priority -160; policy accept;
		oifname "%s" meta nfproto ipv4 ip saddr %s ip daddr %s tcp sport %d ct state { established, related } accept
		oifname "%s" drop
	}

	chain transit {
		type filter hook forward priority -320; policy accept;
		iifname "%s" drop
		oifname "%s" drop
	}
}
`, s.TableName,
		s.GuestInterface, s.GuestIP, s.HostTransitIP, s.BrokerPort,
		s.GuestInterface,
		s.GuestInterface, s.HostTransitIP, s.GuestIP, s.BrokerPort,
		s.GuestInterface,
		s.GuestInterface,
		s.GuestInterface,
	), nil
}

// NFTTableReader fetches the raw JSON output of `nft -j list table inet <table>`.
type NFTTableReader func(ctx context.Context, tableName string) ([]byte, error)

// DefaultNFTTableReader executes read-only `nft -j list table inet <table>`.
func DefaultNFTTableReader(ctx context.Context, tableName string) ([]byte, error) {
	if !isSafeNFTIdent(tableName) {
		return nil, ErrMediatedEgressUnproven
	}
	cmd := exec.CommandContext(ctx, "nft", "-j", "list", "table", "inet", tableName)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, ErrMediatedEgressUnproven
	}
	return out.Bytes(), nil
}

// ObservedNFTHandles captures the kernel table handle and ordered rule handles
// observed in an exact verified no-direct-path nftables table. Because Linux
// nftables assigns fresh monotonic handles whenever a table or rule is flushed
// and recreated, unchanged handles across continuous checks prove the ruleset
// was never dropped and reloaded between checks.
type ObservedNFTHandles struct {
	TableHandle int64   `json:"table_handle"`
	RuleHandles []int64 `json:"rule_handles"`
}

// InspectNoDirectPathNFTables verifies that the exact compiled no-direct-path
// nftables table is loaded in the kernel AND extracts its kernel table and
// rule handles for continuous lifetime enforcement tracking.
func InspectNoDirectPathNFTables(ctx context.Context, spec MediatedEgressSpec, reader NFTTableReader) (ObservedNFTHandles, error) {
	var zero ObservedNFTHandles
	if ctx == nil || ctx.Err() != nil || !spec.Valid() {
		return zero, ErrMediatedEgressUnproven
	}
	want, err := CompileNoDirectPathNFTables(spec)
	if err != nil {
		return zero, err
	}
	if reader == nil {
		reader = DefaultNFTTableReader
	}
	raw, err := reader(ctx, spec.TableName)
	if err != nil {
		return zero, ErrMediatedEgressUnproven
	}
	handles, ok := matchNFTTableAndHandles(raw, want)
	if !ok {
		return zero, ErrMediatedEgressUnproven
	}
	return handles, nil
}

// VerifyNoDirectPathNFTables performs a strictly read-only check that the exact
// compiled no-direct-path nftables table is loaded in the kernel with zero
// extra permissive rules or missing drop guards.
func VerifyNoDirectPathNFTables(ctx context.Context, spec MediatedEgressSpec, reader NFTTableReader) error {
	_, err := InspectNoDirectPathNFTables(ctx, spec, reader)
	return err
}

func sameNFTTable(raw []byte, want []nftObj) bool {
	_, ok := matchNFTTableAndHandles(raw, want)
	return ok
}

func matchNFTTableAndHandles(raw []byte, want []nftObj) (ObservedNFTHandles, bool) {
	var handles ObservedNFTHandles
	var parsed struct {
		Items []nftObj `json:"nftables"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return ObservedNFTHandles{}, false
	}
	filtered := make([]nftObj, 0, len(parsed.Items))
	for _, item := range parsed.Items {
		if len(item) != 1 {
			return ObservedNFTHandles{}, false
		}
		if _, ok := item["metainfo"]; ok {
			continue
		}
		for k, v := range item {
			if k != "table" && k != "chain" && k != "rule" {
				return ObservedNFTHandles{}, false
			}
			m, ok := v.(map[string]any)
			if !ok {
				return ObservedNFTHandles{}, false
			}
			if hRaw, hasHandle := m["handle"]; hasHandle {
				if hf, ok := hRaw.(float64); ok && hf > 0 && float64(int64(hf)) == hf {
					switch k {
					case "table":
						handles.TableHandle = int64(hf)
					case "rule":
						handles.RuleHandles = append(handles.RuleHandles, int64(hf))
					}
				}
			}
			delete(m, "handle")
		}
		filtered = append(filtered, item)
	}
	normRaw, err := json.Marshal(want)
	if err != nil {
		return ObservedNFTHandles{}, false
	}
	var normalized []nftObj
	if json.Unmarshal(normRaw, &normalized) != nil {
		return ObservedNFTHandles{}, false
	}
	if !reflect.DeepEqual(filtered, normalized) {
		return ObservedNFTHandles{}, false
	}
	return handles, true
}
