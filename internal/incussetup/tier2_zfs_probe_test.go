package incussetup

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestTier2StorageFixedProbeDoesNotReplayPriorInspection(t *testing.T) {
	if tier2StorageProbeCommand != "/usr/bin/sudo -n -- /usr/local/libexec/garm/garm-tier2-storage-inspect" {
		t.Fatal(tier2StorageProbeCommand)
	}
	target := tier2TestTarget(t)
	now := time.Now().Truncate(time.Millisecond)
	requested := Tier2StorageProbePolicy{ReceiptSHA256: strings.Repeat("a", 64)}
	report := tier2Report("pristine", "")
	inspectCalls, observeCalls := 0, 0
	clock := func() time.Time { return now }
	inspect := func(context.Context) (Report, error) { inspectCalls++; return report, nil }
	observe := func(_ context.Context, raw []byte) ([]byte, error) {
		observeCalls++
		var request tier2StorageProbeRequest
		if !exactTier2ProbeJSON(raw, &request) || request.Policy != requested || request.Challenge.ObservationNonce != report.Nonce ||
			request.Challenge.NotBeforeUnixMS != now.UnixMilli() {
			t.Fatal("missing original read binding")
		}
		inv := Tier2StorageInventory{Tools: "present", Module: "unloaded", Imported: "unavailable", Importables: "not_observed", Pools: []Tier2ZFSObservedPool{}}
		return json.Marshal(tier2StorageProbeReply{Protocol: tier2StorageProbeProtocol, RequestSHA256: tier2StorageDigest(raw),
			Evidence: Tier2StorageProbeEvidence{Tools: inv.Tools, Module: inv.Module, Imported: inv.Imported, Importables: inv.Importables}, Inventory: inv})
	}
	_, plan, evidence, err := target.inspectTier2StorageWithProbe(t.Context(), "runner", tier2Intent(), requested, clock, inspect, observe)
	if err != nil || inspectCalls != 1 || observeCalls != 1 || evidence.IncusReobserved || evidence.Tools != "present" || plan.InventoryVerified || plan.Status != "zfs_inventory_unverified" {
		t.Fatalf("%+v %+v %v", plan, evidence, err)
	}
	late := func(ctx context.Context) (Report, error) {
		r, e := inspect(ctx)
		now = now.Add(20 * time.Second)
		return r, e
	}
	_, plan, evidence, err = target.inspectTier2StorageWithProbe(t.Context(), "runner", tier2Intent(), requested, clock, late, observe)
	if err != nil || observeCalls != 1 || evidence.Tools != "" || plan.InventoryVerified {
		t.Fatalf("late inspection reached probe: %+v %+v %v", plan, evidence, err)
	}
}

func TestTier2StorageFixedProbeRejectsUnownedTopologyAssertions(t *testing.T) {
	now := time.Now()
	report := tier2Report("pristine", "")
	ch, ok := tier2StorageChallenge(tier2TestTarget(t), "runner", tier2Intent(), report, now, now.Add(time.Second))
	if !ok {
		t.Fatal("challenge unavailable")
	}
	wire := []byte("fixture request")
	inv := Tier2StorageInventory{Tools: "present", Module: "unloaded", Imported: "unavailable", Importables: "not_observed", Pools: []Tier2ZFSObservedPool{}}
	valid := tier2StorageProbeReply{Protocol: tier2StorageProbeProtocol, RequestSHA256: tier2StorageDigest(wire),
		Inventory: inv, Evidence: Tier2StorageProbeEvidence{Tools: inv.Tools, Module: inv.Module, Imported: inv.Imported, Importables: inv.Importables}}
	for _, edit := range []func(*tier2StorageProbeReply){
		func(r *tier2StorageProbeReply) { r.RequestSHA256 = strings.Repeat("f", 64) },
		func(r *tier2StorageProbeReply) { r.Inventory.Importables = "clear"; r.Evidence.Importables = "clear" },
		func(r *tier2StorageProbeReply) { r.Evidence.IncusReobserved = true },
		func(r *tier2StorageProbeReply) { r.Evidence.Module = "absent" },
	} {
		a := valid
		edit(&a)
		raw, _ := json.Marshal(a)
		if _, _, ok := decodeTier2StorageProbe(raw, wire, ch, now); ok {
			t.Fatalf("admitted %+v", a)
		}
	}
	complete := tier2Inventory()
	valid.Inventory = complete
	raw, _ := json.Marshal(valid)
	if _, _, ok := decodeTier2StorageProbe(raw, wire, ch, now); ok {
		t.Fatal("passive profile accepted imported pool assertions")
	}
}
