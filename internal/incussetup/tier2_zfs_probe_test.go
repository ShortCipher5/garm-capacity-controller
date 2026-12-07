package incussetup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"

	"encoding/json"
	"golang.org/x/crypto/ssh"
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
	_, plan, evidence, err := target.inspectTier2StorageWithProbe(t.Context(), "runner", tier2Intent(), requested, func(context.Context) bool { return true }, clock, inspect, observe)
	if err != nil || inspectCalls != 1 || observeCalls != 1 || evidence.IncusReobserved || evidence.Tools != "present" || plan.InventoryVerified || plan.Status != "zfs_inventory_unverified" {
		t.Fatalf("%+v %+v %v", plan, evidence, err)
	}
	late := func(ctx context.Context) (Report, error) {
		r, e := inspect(ctx)
		now = now.Add(20 * time.Second)
		return r, e
	}
	_, plan, evidence, err = target.inspectTier2StorageWithProbe(t.Context(), "runner", tier2Intent(), requested, func(context.Context) bool { return true }, clock, late, observe)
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

func TestTier2StorageGuardWithholdsFixedDispatch(t *testing.T) {
	target := tier2TestTarget(t)
	requested := Tier2StorageProbePolicy{ReceiptSHA256: strings.Repeat("a", 64)}
	report := tier2Report("pristine", "")
	for _, tc := range []struct {
		name         string
		nilGuard     bool
		allowInitial bool
		wantSession  int
	}{
		{name: "no guard", nilGuard: true},
		{name: "withdrawn after first read"},
		{name: "withdrawn during session handshake", allowInitial: true, wantSession: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inspected, sessions, runs := false, 0, 0
			authorized := tc.allowInitial
			guard := func(context.Context) bool {
				if !inspected {
					t.Fatal("probe guard ran before exact Incus inspection")
				}
				return authorized
			}
			if tc.nilGuard {
				guard = nil
			}
			inspect := func(context.Context) (Report, error) {
				inspected = true
				return report, nil
			}
			observe := func(ctx context.Context, _ []byte) ([]byte, error) {
				sessions++
				authorized = false
				if runAuthorizedTier2StorageProbe(ctx, guard, func(string) error { runs++; return nil }) {
					t.Fatal("withdrawn guard admitted fixed command")
				}
				return nil, ErrTier2StorageObservation
			}
			got, plan, evidence, err := target.inspectTier2StorageWithProbe(t.Context(), "runner", tier2Intent(), requested, guard, time.Now, inspect, observe)
			if err != nil || got.Nonce != report.Nonce || plan.Status != "zfs_inventory_unverified" ||
				evidence != (Tier2StorageProbeEvidence{}) || !inspected || sessions != tc.wantSession || runs != 0 {
				t.Fatalf("report=%+v plan=%+v evidence=%+v sessions=%d runs=%d err=%v", got, plan, evidence, sessions, runs, err)
			}
		})
	}
}

func TestTier2StorageExecGuardRechecksCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if runAuthorizedTier2StorageProbe(ctx, func(context.Context) bool { cancel(); return true }, func(string) error {
		t.Fatal("canceled scope reached exec")
		return nil
	}) {
		t.Fatal("canceled scope permitted exec")
	}
	if !runAuthorizedTier2StorageProbe(t.Context(), func(context.Context) bool { return true }, func(command string) error {
		if command != tier2StorageProbeCommand {
			t.Fatalf("unexpected command: %q", command)
		}
		return nil
	}) {
		t.Fatal("valid guard withheld fixed command")
	}
}

type tier2ProbeSetupSigner struct {
	ssh.Signer
	onPublicKey func()
}

func (s tier2ProbeSetupSigner) PublicKey() ssh.PublicKey {
	s.onPublicKey()
	return s.Signer.PublicKey()
}

func TestTier2StorageGuardWithdrawnDuringPinSetupNeverDials(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	target := tier2TestTarget(t)
	target.AdminFingerprint = ssh.FingerprintSHA256(signer.PublicKey())
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	authorized := true
	guard := func(context.Context) bool { return authorized }
	if !tier2StorageProbeAuthorized(ctx, guard) {
		t.Fatal("initial authorization refused")
	}
	_, err = target.runTier2StorageReadSSH(ctx, tier2ProbeSetupSigner{
		Signer: signer, onPublicKey: func() { authorized = false },
	}, nil, guard, func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("revoked receipt reached dial")
		return nil, ErrTier2StorageObservation
	})
	if authorized || err != ErrTier2StorageObservation {
		t.Fatalf("authorized=%v err=%v", authorized, err)
	}
}

func TestTier2ConfiguredZFSSourceRequiresBoundFreshLogicalObservation(t *testing.T) {
	target := tier2TestTarget(t)
	policy := Tier2StorageProbePolicy{ReceiptSHA256: strings.Repeat("a", 64)}
	for _, name := range []string{"bound", "withdrawn", "expired", "wrong_request", "foreign_driver", "invalid_source", "ambiguous_wire"} {
		t.Run(name, func(t *testing.T) {
			now := time.Now().Truncate(time.Millisecond)
			active := true
			report := tier2Report("configured", "zfs")
			observe := func(_ context.Context, raw []byte) ([]byte, error) {
				root := &Tier2IncusRootStorage{Pool: "default", Driver: "zfs", State: "created", Dataset: "tank/incus"}
				evidence := Tier2StorageProbeEvidence{Tools: "present", Module: "loaded", Imported: "unavailable", Importables: "not_observed", IncusReobserved: true}
				inv := Tier2StorageInventory{Tools: evidence.Tools, Module: evidence.Module, Imported: evidence.Imported, Importables: evidence.Importables, Pools: []Tier2ZFSObservedPool{}, IncusRoot: root}
				reply := tier2StorageProbeReply{Protocol: tier2StorageProbeProtocol, RequestSHA256: tier2StorageDigest(raw), Inventory: inv, Evidence: evidence}
				switch name {
				case "withdrawn":
					active = false
				case "expired":
					now = now.Add(tier2StorageProbeBudget)
				case "wrong_request":
					reply.RequestSHA256 = strings.Repeat("b", 64)
				case "foreign_driver":
					root.Driver, root.Dataset = "dir", ""
				case "invalid_source":
					root.Dataset = "tank/../elsewhere"
				}
				encoded, _ := json.Marshal(reply)
				if name == "ambiguous_wire" {
					encoded = append([]byte(`{"configured_zfs":{"incus_root_pool":"fake","configured_zfs_source":"fake"},`), encoded[1:]...)
				}
				return encoded, nil
			}
			_, plan, evidence, err := target.inspectTier2StorageWithProbe(t.Context(), "runner", tier2Intent(), policy, func(context.Context) bool { return active }, func() time.Time { return now }, func(context.Context) (Report, error) { return report, nil }, observe)
			source, ok := evidence.ConfiguredZFSSource("runner", report)
			altered := report
			altered.Nonce = strings.Repeat("b", 64)
			if _, ok := evidence.ConfiguredZFSSource("runner", altered); ok {
				t.Fatal("tuple accepted for another inspection")
			}
			if _, ok := evidence.ConfiguredZFSSource("other", report); ok {
				t.Fatal("tuple accepted for another target")
			}
			if err != nil || ok != (name == "bound") || ok && source != (Tier2ConfiguredZFSSource{"default", "tank/incus"}) ||
				plan.InventoryVerified || plan.Status != "zfs_inventory_unverified" || plan.AutomaticStorageChange || plan.ZFSScalingQualified {
				t.Fatalf("source=%+v has_source=%v plan=%+v err=%v", source, ok, plan, err)
			}
		})
	}
}
