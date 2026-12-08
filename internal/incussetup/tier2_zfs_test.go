package incussetup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"golang.org/x/crypto/ssh"
	"strings"
	"testing"
	"time"
)

func tier2Report(state, driver string) Report {
	allowed := false
	r := Report{Outcome: "observed", State: state, Nonce: strings.Repeat("1", 64), Eligible: &allowed}
	if state == "configured" {
		r.Version = "7.0.2"
		r.RootStorageDriver = driver
		r.Certificate = strings.Repeat("2", 64)
	}
	if state == "pristine" || state == "pristine_missing_dnsmasq" {
		r.Version = "7.0.2"
	}
	return r
}

func tier2TestTarget(t *testing.T) Target {
	t.Helper()
	hostPub, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	adminPub, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	host, _ := ssh.NewPublicKey(hostPub)
	admin, _ := ssh.NewPublicKey(adminPub)
	return Target{Address: "192.0.2.10", Port: 22, User: "fixture", HostKey: string(ssh.MarshalAuthorizedKey(host)), AdminFingerprint: ssh.FingerprintSHA256(admin)}
}
func tier2Inventory() Tier2StorageInventory {
	return Tier2StorageInventory{Tools: "present", Module: "loaded", Imported: "complete", Importables: "not_observed",
		Pools: []Tier2ZFSObservedPool{{Name: "runners", GUID: "100", Health: "ONLINE", DatasetsComplete: true,
			Datasets: []Tier2ZFSObservedDataset{{Name: "runners/guests", GUID: "101", Kind: "filesystem"}}}},
		IncusRoot: &Tier2IncusRootStorage{Pool: "default", Driver: "zfs", State: "created", Dataset: "runners/guests"}}
}
func tier2Intent() Tier2StorageIntent {
	return Tier2StorageIntent{Driver: "zfs", IncusPool: "default", ZPool: "runners", ZPoolGUID: "100", Dataset: "runners/guests", DatasetGUID: "101"}
}

func TestTier2StorageInventoryCannotAuthorizeAStorageChange(t *testing.T) {
	for _, test := range []struct {
		name, state, driver, want string
		patch                     func(*Tier2StorageInventory)
		wantAbsent                bool
	}{
		{"preserve intended root", "configured", "zfs", "zfs_existing_exact_root", nil, false},
		{"wrong driver", "configured", "dir", "wrong_driver", nil, true},
		{"same pool name different GUID", "configured", "zfs", "zfs_foreign_topology", func(i *Tier2StorageInventory) { i.Pools[0].GUID = "199" }, false},
		{"same dataset name different GUID", "configured", "zfs", "zfs_foreign_topology", func(i *Tier2StorageInventory) { i.Pools[0].Datasets[0].GUID = "197" }, false},
		{"conflicting Incus root", "configured", "zfs", "zfs_root_binding_conflict", func(i *Tier2StorageInventory) { i.IncusRoot.Dataset = "runners/foreign" }, false},
		{"degraded pool", "configured", "zfs", "zfs_partial_or_uncertain", func(i *Tier2StorageInventory) { i.Pools[0].Health = "DEGRADED" }, false},
		{"importables detected", "configured", "zfs", "zfs_partial_or_importable", func(i *Tier2StorageInventory) { i.Importables = "detected" }, false},
		{"unknown imported inventory", "pristine", "", "zfs_partial_or_uncertain", func(i *Tier2StorageInventory) { i.Imported = "partial"; i.IncusRoot = nil }, false},
		{"healthy existing but unbound", "pristine", "", "zfs_existing_pool_not_bound", func(i *Tier2StorageInventory) { i.IncusRoot = nil }, false},
		{"clean only with independent absence", "missing", "", "zfs_no_tools_or_pools", func(i *Tier2StorageInventory) {
			i.Tools = "absent"
			i.Module = "unloaded"
			i.Imported = "unavailable"
			i.Importables = "clear"
			i.Pools = []Tier2ZFSObservedPool{}
			i.IncusRoot = nil
		}, false},
		{"tooling but no installed module", "missing", "", "zfs_tools_only", func(i *Tier2StorageInventory) {
			i.Module = "unloaded"
			i.Imported = "unavailable"
			i.Importables = "clear"
			i.Pools = []Tier2ZFSObservedPool{}
			i.IncusRoot = nil
		}, false},
		{"cannot infer clean empty list", "missing", "", "zfs_uncertain_topology", func(i *Tier2StorageInventory) { i.Pools = []Tier2ZFSObservedPool{}; i.IncusRoot = nil }, false},
		{"unknown tool availability", "missing", "", "zfs_inventory_unverified", nil, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			inv := tier2Inventory()
			if test.patch != nil {
				test.patch(&inv)
			}
			r := tier2Report(test.state, test.driver)
			var source *Tier2StorageInventory
			if !test.wantAbsent {
				source = &inv
				if !validTier2StorageInventory(inv, Tier2StorageChallenge{IncusState: test.state, RootDriver: test.driver}) {
					t.Fatal("invalid synthetic inventory")
				}
			}
			got := classifyTier2Storage("runner", tier2Intent(), r, source)
			if got.Status != test.want || got.AutomaticStorageChange || got.ZFSScalingQualified {
				t.Fatalf("%+v", got)
			}
		})
	}
	dir := classifyTier2Storage("runner", Tier2StorageIntent{Driver: "dir"}, tier2Report("configured", "dir"), nil)
	if dir.Status != "stock_dir_existing" || dir.InventoryVerified || dir.AutomaticStorageChange {
		t.Fatalf("%+v", dir)
	}
}

func TestTier2StorageAcceptsOnlyFreshExactSignedRead(t *testing.T) {
	target := tier2TestTarget(t)
	reviewer, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Millisecond)
	ctx := context.Background()
	report := tier2Report("configured", "zfs")
	inspect := func(context.Context) (Report, error) { return report, nil }
	encode := func(s Tier2StorageStatement) []byte {
		b, err := json.Marshal(Tier2StorageEnvelope{Statement: s, Signature: ed25519.Sign(key, s.SigningBytes())})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	approved := func(ctx context.Context, ch Tier2StorageChallenge) ([]byte, error) {
		if ch.ObservationNonce != report.Nonce || ch.IncusCertificateSHA256 != report.Certificate || ch.RootDriver != "zfs" || ch.RecipeSHA256 != RecipeHash() {
			t.Fatalf("%+v", ch)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("unbounded source")
		}
		return encode(Tier2StorageStatement{Challenge: ch, ObservedUnixMS: now.UnixMilli(), Inventory: tier2Inventory()}), nil
	}
	trust := Tier2StorageWitness{PublicKey: reviewer, ExpiresAt: now.Add(time.Minute), Observe: approved}
	_, plan, e := target.inspectTier2Storage(ctx, "target", tier2Intent(), &trust, func() time.Time { return now }, inspect)
	if e != nil || plan.Status != "zfs_existing_exact_root" || !plan.InventoryVerified {
		t.Fatalf("%+v %v", plan, e)
	}
	for _, mut := range []func(*Tier2StorageStatement){
		func(s *Tier2StorageStatement) { s.Challenge.ObservationNonce = strings.Repeat("f", 64) },
		func(s *Tier2StorageStatement) { s.Challenge.IntentSHA256 = strings.Repeat("f", 64) },
		func(s *Tier2StorageStatement) { s.Challenge.IncusCertificateSHA256 = strings.Repeat("f", 64) },
		func(s *Tier2StorageStatement) { s.Challenge.HostSHA256 = strings.Repeat("f", 64) },
		func(s *Tier2StorageStatement) { s.ObservedUnixMS-- },
		func(s *Tier2StorageStatement) { s.Inventory.IncusRoot.Driver = "dir" },
		func(s *Tier2StorageStatement) { s.Inventory.Pools = append(s.Inventory.Pools, s.Inventory.Pools[0]) },
		func(s *Tier2StorageStatement) { s.Inventory.Pools[0].Datasets[0].Name = "runners/../foreign" },
	} {
		trust.Observe = func(_ context.Context, ch Tier2StorageChallenge) ([]byte, error) {
			st := Tier2StorageStatement{Challenge: ch, ObservedUnixMS: now.UnixMilli(), Inventory: tier2Inventory()}
			mut(&st)
			return encode(st), nil
		}
		_, p, err := target.inspectTier2Storage(ctx, "target", tier2Intent(), &trust, func() time.Time { return now }, inspect)
		if err != nil || p.InventoryVerified || p.Status != "zfs_inventory_unverified" {
			t.Fatalf("%+v %v", p, err)
		}
	}
}

func TestTier2StorageDriverProjectionUsesTrustedReportWithoutMintingWitness(t *testing.T) {
	report := tier2Report("configured", "zfs")
	plan, err := PlanTier2ObservedDriver("runner-a", tier2Intent(), report)
	if err != nil || plan.Status != "zfs_inventory_unverified" || plan.InventoryVerified || plan.AutomaticStorageChange || plan.ZFSScalingQualified {
		t.Fatalf("%+v %v", plan, err)
	}
	report.Outcome = "verified"
	if _, err := PlanTier2ObservedDriver("runner-a", tier2Intent(), report); err == nil {
		t.Fatal("accepted apply report")
	}
	malformed := tier2Intent()
	malformed.ZPoolGUID = ""
	if malformed.Valid() {
		t.Fatal("matched target by name without immutable pool ID")
	}
}
