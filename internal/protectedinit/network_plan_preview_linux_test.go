//go:build linux

package protectedinit

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
)

func TestNetworkPlanPreviewBindsOriginalWithoutInferring(t *testing.T) {
	original := networkPlanPreviewWire{
		Version: networkPlanPreviewVersion, DomainID: strings.Repeat("a", 64), PolicyDigest: strings.Repeat("b", 64),
		EgressDigest: strings.Repeat("c", 64), ResourceID: "eb6afb6f-48d3-4ce2-bb1e-e1bc3a4625dd", Interface: "eth0",
		Address: "10.252.0.8/24", Gateway: "10.252.0.1", Resolvers: []string{"1.1.1.1"}, // strings only, no DNS operations
	}
	marshal := func(v networkPlanPreviewWire) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := marshal(original)
	approved := networkPlanPreviewApproval{
		digest: protectedboot.Hash(raw), domainID: original.DomainID, policyDigest: original.PolicyDigest,
		resourceID: original.ResourceID, egressDigest: original.EgressDigest,
		address: netip.MustParsePrefix(original.Address), runnerGateway: netip.MustParsePrefix("10.252.0.1/24"),
		resolvers: original.Resolvers,
	}
	out, err := parseNetworkPlanPreview(raw, approved)
	if err != nil || out.address != approved.address || out.gateway != approved.runnerGateway.Addr() ||
		string(out.resolverBytes) != "nameserver 1.1.1.1\n" {
		t.Fatal("exact offline fixture pin refused", err)
	}

	for _, change := range []func(*networkPlanPreviewWire){
		func(w *networkPlanPreviewWire) { w.Interface = "eth1" },
		func(w *networkPlanPreviewWire) { w.ResourceID = "eef506d9-c895-44a0-88ca-a7089aa33cd6" },
		func(w *networkPlanPreviewWire) { w.EgressDigest = strings.Repeat("d", 64) },
		func(w *networkPlanPreviewWire) { w.Address = "10.252.0.9/24" },
		func(w *networkPlanPreviewWire) { w.Address = "10.252.0.8/16" },
		func(w *networkPlanPreviewWire) { w.Gateway = "10.252.0.2" },
		func(w *networkPlanPreviewWire) { w.Gateway = "" },
		func(w *networkPlanPreviewWire) { w.Resolvers = nil },
	} {
		wire := original
		change(&wire)
		body := marshal(wire)
		a := approved
		a.digest = protectedboot.Hash(body)
		if _, err := parseNetworkPlanPreview(body, a); err == nil {
			t.Fatal("valid content digest substituted for independent approval")
		}
	}
	for _, body := range [][]byte{
		append(bytes.Clone(raw), '\n'),
		bytes.Replace(raw, []byte(`"interface"`), []byte(`"routes":[],"interface"`), 1),
		bytes.Replace(raw, []byte(`"interface"`), []byte(`"interface":"eth0","interface"`), 1),
	} {
		a := approved
		a.digest = protectedboot.Hash(body)
		if _, err := parseNetworkPlanPreview(body, a); err == nil {
			t.Fatal("noncanonical or extra plan attributes accepted")
		}
	}
	approved.address = netip.Prefix{}
	if _, err := parseNetworkPlanPreview(raw, approved); err == nil {
		t.Fatal("bridge without reservation supplied guest address")
	}
}
