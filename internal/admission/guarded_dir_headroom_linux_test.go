package admission

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"testing"
)

func TestDirHeadroomRetainsChargedBudgets(t *testing.T) {
	const mib = 1 << 20
	for _, c := range []struct {
		name                string
		available, capacity uint64
		charge              int64
		want                bool
	}{
		{"exact", 4 * mib, 2 * mib, 1, true},
		{"one_byte_low", 4*mib - 1, 2 * mib, 1, false},
		{"host_charges_still_count", 4 * mib, 2 * mib, 2, false},
		{"staging_charge_overflow", math.MaxUint64, 1, math.MaxInt64, false},
		{"confirmed_zero", 0, 2 * mib, 0, false},
		{"no_candidate", 4 * mib, 0, 0, false},
		{"negative_charge", 4 * mib, 1, -1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := meetsDirHeadroom(c.available, mib, c.capacity, c.charge); got != c.want {
				t.Fatalf("fit = %v, want %v", got, c.want)
			}
		})
	}
}

func TestDirAssessmentShowsOtherRepoUnknownCharge(t *testing.T) {
	const host = "host"
	const repoA = "11111111-1111-4111-8111-111111111111"
	const repoB = "22222222-2222-4222-8222-222222222222"
	const poolA = "33333333-3333-4333-8333-333333333333"
	const poolB = "44444444-4444-4444-8444-444444444444"
	const group = "55555555-5555-4555-8555-555555555555"
	const mib = 1 << 20
	budget := Resources{CPU: 2000, RAM: 2048, Disk: 4, Runners: 1}
	pool := Pool{Budget: budget, Hosts: []string{host}}
	store := sqliteFixtureStore(t, Config{
		Global: budget, Hosts: map[string]Host{host: {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]Pool{poolA: pool, poolB: pool}, MaxObservationAge: time.Minute,
	}, true)
	if err := os.Chmod(filepath.Dir(store.path), 0700); err != nil {
		t.Fatal(err)
	}
	policy := BrokerPolicy{
		Repositories: []BrokerRepositoryPolicy{
			{ID: repoA, MaxRunners: 1, Weight: 1, Pools: []BrokerPoolPolicy{{ID: poolA, MaxRunners: 1}}},
			{ID: repoB, MaxRunners: 1, Weight: 1, Pools: []BrokerPoolPolicy{{ID: poolB, MaxRunners: 1}}},
		},
		Groups: []ServerGroup{{ID: group, Name: "shared", Hosts: []string{host}, Repositories: []string{repoA, repoB}, Pools: []string{}, Limit: Resources{CPU: budget.CPU, RAM: budget.RAM, Runners: 1}}},
	}
	if err := store.ReplaceBrokerPolicy(t.Context(), policy); err != nil {
		t.Fatal(err)
	}
	digest := func(c string) string { return strings.Repeat(c, 64) }
	fence, err := store.BeginReconciliation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	binding := HostBinding{Host: host, ServerKeyFingerprint: digest("c"), OriginFingerprint: digest("d"), ScopeFingerprint: digest("e"),
		ServerName: "dedicated", ServerVersion: "7.0.2", ObservedAt: store.now()}
	if err := store.BindHostIdentities(t.Context(), fence, []HostBinding{binding}); err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, store, []InventoryResource{{ID: "uncertain-a", Pool: poolA, Host: host, State: "unknown", Resources: budget}})
	candidate := nativeidentity.DirAllocation{
		Version: nativeidentity.DirAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend,
		ID: digest("a"), RequestKey: digest("b"), Controller: "controller", RepositoryID: repoB, GroupID: group,
		Host: host, GARMPoolID: poolB, NativeProject: "candidate", NativePool: "private", NativeServerKey: digest("c"),
		NativeOrigin: digest("d"), NativeScope: digest("e"), DomainID: digest("f"), PolicyDigest: digest("1"),
		OwnerIncarnation: digest("2"), OwnerScopeSHA256: digest("3"), BootID: "66666666-6666-4666-8666-666666666666",
		KernelRelease: "6.12.1-fixture", MountNamespaceInode: 1,
		BackingDirectory: nativeidentity.DirMount{MountID: 19, Inode: 80, DeviceMajor: 253},
		BackingFile:      nativeidentity.DirMount{MountID: 19, Inode: 82, DeviceMajor: 253},
		SourceDirectory:  nativeidentity.DirMount{MountID: 20, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		FilesystemUUID:   "77777777-7777-4777-8777-777777777777", LoopIndex: 9, DiskSequence: 33, AllocatedBytes: mib,
	}
	before, err := store.ReadSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out, err := AssessGuardedDirSQLiteFile(t.Context(), store.path, candidate, nativeidentity.DirHeadroomEvidence{}, mib)
	if err != nil {
		t.Fatal(err)
	}
	if out.GroupCharged != budget || out.HostCharged != budget || out.GroupLimit.Runners != 1 ||
		out.GroupRunnerStatus != "configured_group_runner_limit_reached" || out.HeadroomStatus != "missing_stale_or_mismatched_headroom" || out.AvailableBytes != nil ||
		out.WriteEligibility != "held_independent_dir_custody_unavailable" {
		t.Fatalf("unexpected dir assessment %+v", out)
	}
	now := time.Now().UTC()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	challenge := digest("8")
	witness := func(available uint64) nativeidentity.DirHeadroomEvidence {
		t.Helper()
		statement := nativeidentity.DirHeadroomStatement{Version: nativeidentity.DirHeadroomVersion,
			StorageBackend: nativeidentity.DirStorageBackend, AllocationSHA256: candidate.Digest(), BackingDirectory: candidate.BackingDirectory,
			AvailableBytes: available, Challenge: challenge, ObservedAt: now, ExpiresAt: now.Add(10 * time.Second)}
		payload, err := json.Marshal(statement)
		if err != nil {
			t.Fatal(err)
		}
		signature := ed25519.Sign(key, append([]byte(nativeidentity.DirHeadroomVersion+"\x00"), payload...))
		envelope, err := json.Marshal(nativeidentity.DirHeadroomEnvelope{Statement: statement, Signature: hex.EncodeToString(signature)})
		if err != nil {
			t.Fatal(err)
		}
		evidence, err := nativeidentity.VerifyDirHeadroom(envelope, key.Public().(ed25519.PublicKey), challenge, now)
		if err != nil {
			t.Fatal(err)
		}
		return evidence
	}
	for _, check := range []struct {
		available uint64
		status    string
	}{{6 * mib, "headroom_observed"}, {5 * mib, "insufficient_headroom"}, {0, "insufficient_headroom"}} {
		checked, err := AssessGuardedDirSQLiteFile(t.Context(), store.path, candidate, witness(check.available), mib)
		if err != nil || checked.AvailableBytes == nil || *checked.AvailableBytes != check.available ||
			checked.HeadroomStatus != check.status || checked.GroupRunnerStatus != out.GroupRunnerStatus || checked.WriteEligibility != out.WriteEligibility {
			t.Fatalf("headroom check changed authorities or charges: %+v %v", checked, err)
		}
	}
	candidate.NativeServerKey = digest("9")
	mismatched, err := AssessGuardedDirSQLiteFile(t.Context(), store.path, candidate, nativeidentity.DirHeadroomEvidence{}, mib)
	if err != nil || mismatched.HeadroomStatus != "native_scope_unbound_or_mismatched" || mismatched.GroupCharged != out.GroupCharged {
		t.Fatalf("unbound daemon obscured the charge or appeared qualified: %+v %v", mismatched, err)
	}
	after, err := store.ReadSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Audit) != len(after.Audit) || before.Allocated.Global != after.Allocated.Global {
		t.Fatal("read-only assessment changed the ledger")
	}
}
