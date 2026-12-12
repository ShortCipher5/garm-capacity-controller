package admission

import (
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestDirAtomicReleaseKeepsOneSharedSlotUntilExactProof(t *testing.T) {
	h := func(s byte) string { return string(bytes.Repeat([]byte{s}, 64)) }
	const host = "host"
	const poolA = "33333333-3333-4333-8333-333333333333"
	const poolB = "44444444-4444-4444-8444-444444444444"
	const group = "55555555-5555-4555-8555-555555555555"
	size := Resources{CPU: 1000, RAM: 512, Disk: 1024, Runners: 1}
	pool := Pool{Budget: size, Hosts: []string{host}}
	s := sqliteFixtureStore(t, Config{Global: size, Hosts: map[string]Host{
		host: {Budget: size, Mode: "enabled", Healthy: true, ObservedAt: time.Now()},
	}, Pools: map[string]Pool{poolA: pool, poolB: pool}, MaxObservationAge: time.Minute}, true)
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	keeper := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	pub := func(key ed25519.PrivateKey) string { return hex.EncodeToString(key.Public().(ed25519.PublicKey)) }
	marshal := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	sign := func(key ed25519.PrivateKey, domain string, v any) string {
		return hex.EncodeToString(ed25519.Sign(key, append([]byte(domain+"\x00"), marshal(v)...)))
	}
	a := nativeidentity.DirAllocation{
		Version: nativeidentity.DirAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend, ID: h('a'), RequestKey: h('b'),
		RepositoryID: "11111111-1111-4111-8111-111111111111", GroupID: group, GARMPoolID: poolA,
		Controller: "controller", Host: host, NativeProject: "default", NativePool: "isolated",
		NativeServerKey: h('c'), NativeOrigin: h('d'), NativeScope: h('e'), DomainID: h('f'), PolicyDigest: h('6'),
		OwnerIncarnation: h('1'), OwnerScopeSHA256: h('2'), BootID: "22222222-2222-4222-8222-222222222222",
		KernelRelease: "6.12.1-fixture", MountNamespaceInode: 1,
		BackingDirectory: nativeidentity.DirMount{MountID: 19, Inode: 80, DeviceMajor: 253},
		BackingFile:      nativeidentity.DirMount{MountID: 19, Inode: 82, DeviceMajor: 253},
		SourceDirectory:  nativeidentity.DirMount{MountID: 20, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		FilesystemUUID:   "66666666-6666-4666-8666-666666666666", LoopIndex: 9, DiskSequence: 33, AllocatedBytes: 1 << 30,
	}
	original := nativeidentity.DirIncarnation{
		PreStart: nativeidentity.DirPreStart{Allocation: a, ParentClaim: h('1'), CreateClaim: h('2'),
			CreateOperation: "77777777-7777-4777-8777-777777777777", ResourceID: "88888888-8888-4888-8888-888888888888",
			Root: nativeidentity.DirMount{MountID: 20, Inode: 21, DeviceMajor: 7, DeviceMinor: 9}},
		StartClaim: h('3'), StartOperation: "99999999-9999-4999-8999-999999999999", RootGeneration: a.FilesystemUUID,
		PIDNamespaceInode: 10, CgroupInode: 20,
	}
	pins := GuardedDirRoute{Allocation: a, OwnerKey: pub(owner), StorageKey: pub(keeper), FreeFloor: 1 << 20}
	ar := Request{Key: a.RequestKey, Host: host, Pool: poolA, Resources: size}
	br := Request{Key: h('c'), Host: host, Pool: poolB, Resources: size}
	if _, err := s.Admit(t.Context(), ar); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	deleted := DirDeleteRecord{Claim: h('5'), Operation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", ProcessRecord: h('7')}
	head := writeranchor.Head{Epoch: 3, CheckpointSHA256: h('8')}
	challenge := h('9')
	retained := nativeidentity.DirRetainedProcess{Version: nativeidentity.DirRetainedProcessVersion,
		OriginalSHA256: original.Digest(), DeleteClaim: deleted.Claim, DeleteID: deleted.Operation, CompletedAt: now.Add(-time.Minute)}
	deleted.ProcessRecord = retained.TerminalRecord()
	deleted.RetainedProcess = marshal(nativeidentity.DirRetainedProcessEnvelope{Statement: retained, Signature: sign(owner, retained.Version, retained)})

	exec := nativeidentity.DirProcessRetirement{Version: nativeidentity.DirProcessRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
		OriginalSHA256: original.Digest(), DeleteClaim: deleted.Claim, DeleteOperation: deleted.Operation, DeleteOutcome: "succeeded",
		ResourceID: original.PreStart.ResourceID, CgroupInode: original.CgroupInode, PIDNamespaceInode: original.PIDNamespaceInode,
		CgroupRemoved: true, NamespaceEnded: true, TerminalRecord: deleted.ProcessRecord, Challenge: challenge,
		CompletedAt: now.Add(-time.Minute), ObservedAt: now, ExpiresAt: now.Add(8 * time.Second)}
	storage := nativeidentity.DirStorageRetirement{Version: nativeidentity.DirStorageRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
		OriginalSHA256: original.Digest(), AllocationSHA256: a.Digest(), DeleteClaim: deleted.Claim, DeleteOperation: deleted.Operation,
		LoopIndex: a.LoopIndex, OriginalDiskSeq: a.DiskSequence, LoopResult: nativeidentity.DirLoopWithdrawn, BackingResult: nativeidentity.DirBackingRetired,
		SurvivingReferences: nativeidentity.DirSurvivingReferencesNone,
		TerminalRecord:      h('d'), CheckpointSHA256: head.CheckpointSHA256, CheckpointEpoch: head.Epoch, Challenge: challenge,
		CompletedAt: now.Add(-time.Second), ObservedAt: now, ExpiresAt: now.Add(8 * time.Second)}
	ownerRaw := marshal(nativeidentity.DirProcessRetirementEnvelope{Statement: exec, Signature: sign(owner, exec.Version, exec)})
	if err := s.transaction(t.Context(), func(tx *sql.Tx) error {
		if err := initGuardedDirCatalog(tx); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO guarded_dir_charges VALUES(?,?,?,?,?,?)", a.RequestKey, a.ID, a.Digest(), evidenceDigest(marshal(pins)), 1, string(marshal(a))); err != nil {
			return err
		}
		for _, in := range []GuardedDirLifecycleReport{{PreStart: &original.PreStart}, {Started: &original}, {Delete: &deleted, Challenge: challenge, OwnerProof: ownerRaw}} {
			if err := recordGuardedDirLifecycle(tx, pins, in, now); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	release := func(sample nativeidentity.DirStorageRetirement, current writeranchor.Head) error {
		st := marshal(nativeidentity.DirStorageRetirementEnvelope{Statement: sample, Signature: sign(keeper, sample.Version, sample)})
		return s.transaction(t.Context(), func(tx *sql.Tx) error {
			_, err := releaseGuardedDirTx(tx, ar, pins, GuardedDirReleaseEvidence{Challenge: challenge, Owner: ownerRaw, Storage: st, Current: current}, time.Now)
			return err
		})
	}
	for _, mutant := range []func(*nativeidentity.DirStorageRetirement, *writeranchor.Head){
		func(s *nativeidentity.DirStorageRetirement, _ *writeranchor.Head) { s.OriginalDiskSeq++ },
		func(s *nativeidentity.DirStorageRetirement, _ *writeranchor.Head) { s.LoopResult = "delete_ack" },
		func(s *nativeidentity.DirStorageRetirement, _ *writeranchor.Head) {
			s.SurvivingReferences = "surviving_handle_reference"
		},
		func(_ *nativeidentity.DirStorageRetirement, h *writeranchor.Head) { h.Epoch++ },
	} {
		u, v := storage, head
		mutant(&u, &v)
		if release(u, v) == nil {
			t.Fatal("mismatched evidence released the original slot")
		}
	}
	if _, err := s.Admit(t.Context(), br); err == nil {
		t.Fatal("second pool bypassed charged original")
	}
	assertHeldOriginals := func(want GuardedDirHeldOriginals) {
		t.Helper()
		err := s.readTransaction(t.Context(), func(tx *sql.Tx) error {
			spec := Tier1ActivationSpec{Scopes: []Tier1ScopePin{{PoolID: poolA, StorageBackend: nativeidentity.DirStorageBackend}}}
			rows, err := readGuardedDirPoolStatus(tx, spec, Allocations{}, nil)
			if err != nil {
				return err
			}
			if len(rows) != 1 || rows[0].HeldOriginals != want {
				t.Fatalf("operator status shows wrong held originals: %+v", rows)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	assertHeldOriginals(GuardedDirHeldOriginals{ReleaseProofPending: 1})
	if err := s.readTransaction(t.Context(), checkDirHandover); !errors.Is(err, ErrTier1UnresolvedHandover) {
		t.Fatal("handover passed before signed release", err)
	}
	if err := release(storage, head); err != nil {
		t.Fatal(err)
	}
	assertHeldOriginals(GuardedDirHeldOriginals{})
	if err := s.readTransaction(t.Context(), checkDirHandover); err != nil {
		t.Fatal("handover blocked after signed release", err)
	}
	if _, err := s.Admit(t.Context(), br); err != nil {
		t.Fatal("successor remained blocked after durable release", err)
	}
	if err := release(storage, head); err != nil {
		t.Fatal("reconciliation did not return the original release", err)
	}
	state, err := s.ReadSnapshot(t.Context())
	if err != nil || state.Allocated.Global.Runners != 1 || state.Allocated.Pools[poolB].Runners != 1 {
		t.Fatal("repeat release consumed the successor", err)
	}
}

func TestDirGrantCannotFallBackToLegacyStockPlacement(t *testing.T) {
	store := placementFixture(t)
	request := placementRequest("dir-affinity")
	grant := issueStockTestGrant(t, store, request.Execution.Name)
	if err := store.transaction(t.Context(), func(tx *sql.Tx) error {
		if err := initGuardedDirCatalog(tx); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT INTO guarded_dir_grant_links VALUES(?,?,?)", grant.ID, strings.Repeat("a", 64), request.Key)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AdmitStockProviderPlacement(t.Context(), request, stockAuthority(), stockDigest()); !errors.Is(err, ErrGuardedDirLifecycle) {
		t.Fatalf("legacy stock path did not refuse the dir grant: %v", err)
	}
	state, err := store.ReadBrokerGrantState(t.Context())
	if err != nil || len(state.Grants) != 1 || state.Grants[0].State != "unused" || len(state.Reservations) != 0 {
		t.Fatalf("dir grant or reservation changed on refusal: %+v %v", state.Grants, err)
	}
}

func TestDirAtomicReleaseRequiresExactPolicyPinsAndPreservesCharge(t *testing.T) {
	h := func(s byte) string { return string(bytes.Repeat([]byte{s}, 64)) }
	const host = "host"
	const poolA = "33333333-3333-4333-8333-333333333333"
	const poolB = "44444444-4444-4444-8444-444444444444"
	const group = "55555555-5555-4555-8555-555555555555"
	size := Resources{CPU: 1000, RAM: 512, Disk: 1024, Runners: 1}
	pool := Pool{Budget: size, Hosts: []string{host}}
	s := sqliteFixtureStore(t, Config{Global: size, Hosts: map[string]Host{
		host: {Budget: size, Mode: "enabled", Healthy: true, ObservedAt: time.Now()},
	}, Pools: map[string]Pool{poolA: pool, poolB: pool}, MaxObservationAge: time.Minute}, true)
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	keeper := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	pub := func(key ed25519.PrivateKey) string { return hex.EncodeToString(key.Public().(ed25519.PublicKey)) }
	marshal := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	sign := func(key ed25519.PrivateKey, domain string, v any) string {
		return hex.EncodeToString(ed25519.Sign(key, append([]byte(domain+"\x00"), marshal(v)...)))
	}
	a := nativeidentity.DirAllocation{
		Version: nativeidentity.DirAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend, ID: h('a'), RequestKey: h('b'),
		RepositoryID: "11111111-1111-4111-8111-111111111111", GroupID: group, GARMPoolID: poolA,
		Controller: "controller", Host: host, NativeProject: "default", NativePool: "isolated",
		NativeServerKey: h('c'), NativeOrigin: h('d'), NativeScope: h('e'), DomainID: h('f'), PolicyDigest: h('6'),
		OwnerIncarnation: h('1'), OwnerScopeSHA256: h('2'), BootID: "22222222-2222-4222-8222-222222222222",
		KernelRelease: "6.12.1-fixture", MountNamespaceInode: 1,
		BackingDirectory: nativeidentity.DirMount{MountID: 19, Inode: 80, DeviceMajor: 253},
		BackingFile:      nativeidentity.DirMount{MountID: 19, Inode: 82, DeviceMajor: 253},
		SourceDirectory:  nativeidentity.DirMount{MountID: 20, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		FilesystemUUID:   "66666666-6666-4666-8666-666666666666", LoopIndex: 9, DiskSequence: 33, AllocatedBytes: 1 << 30,
	}
	original := nativeidentity.DirIncarnation{
		PreStart: nativeidentity.DirPreStart{Allocation: a, ParentClaim: h('1'), CreateClaim: h('2'),
			CreateOperation: "77777777-7777-4777-8777-777777777777", ResourceID: "88888888-8888-4888-8888-888888888888",
			Root: nativeidentity.DirMount{MountID: 20, Inode: 21, DeviceMajor: 7, DeviceMinor: 9}},
		StartClaim: h('3'), StartOperation: "99999999-9999-4999-8999-999999999999", RootGeneration: a.FilesystemUUID,
		PIDNamespaceInode: 10, CgroupInode: 20,
	}
	const wantPolicyGen uint64 = 7
	wantPolicySHA := h('e')
	pins := GuardedDirRoute{
		Allocation: a, OwnerKey: pub(owner), StorageKey: pub(keeper), FreeFloor: 1 << 20,
		PolicyGeneration: wantPolicyGen, ExclusionPolicySHA256: wantPolicySHA,
	}
	if !pins.ValidDeployed() {
		t.Fatal("correctly pinned route failed ValidDeployed()")
	}
	ar := Request{Key: a.RequestKey, Host: host, Pool: poolA, Resources: size}
	br := Request{Key: h('c'), Host: host, Pool: poolB, Resources: size}
	if _, err := s.Admit(t.Context(), ar); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	deleted := DirDeleteRecord{Claim: h('5'), Operation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}
	head := writeranchor.Head{Epoch: 3, CheckpointSHA256: h('8')}
	challenge := h('9')
	retained := nativeidentity.DirRetainedProcess{Version: nativeidentity.DirRetainedProcessVersion,
		OriginalSHA256: original.Digest(), DeleteClaim: deleted.Claim, DeleteID: deleted.Operation, CompletedAt: now.Add(-time.Minute)}
	deleted.ProcessRecord = retained.TerminalRecord()
	deleted.RetainedProcess = marshal(nativeidentity.DirRetainedProcessEnvelope{Statement: retained, Signature: sign(owner, retained.Version, retained)})

	exec := nativeidentity.DirProcessRetirement{Version: nativeidentity.DirProcessRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
		OriginalSHA256: original.Digest(), DeleteClaim: deleted.Claim, DeleteOperation: deleted.Operation, DeleteOutcome: "succeeded",
		ResourceID: original.PreStart.ResourceID, CgroupInode: original.CgroupInode, PIDNamespaceInode: original.PIDNamespaceInode,
		CgroupRemoved: true, NamespaceEnded: true, TerminalRecord: deleted.ProcessRecord, Challenge: challenge,
		CompletedAt: now.Add(-time.Minute), ObservedAt: now, ExpiresAt: now.Add(8 * time.Second)}
	storage := nativeidentity.DirStorageRetirement{Version: nativeidentity.DirStorageRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
		OriginalSHA256: original.Digest(), AllocationSHA256: a.Digest(),
		PolicyGeneration: wantPolicyGen, ExclusionPolicySHA: wantPolicySHA,
		DeleteClaim: deleted.Claim, DeleteOperation: deleted.Operation,
		LoopIndex: a.LoopIndex, OriginalDiskSeq: a.DiskSequence, LoopResult: nativeidentity.DirLoopWithdrawn, BackingResult: nativeidentity.DirBackingRetired,
		SurvivingReferences: nativeidentity.DirSurvivingReferencesNone,
		TerminalRecord:      h('d'), CheckpointSHA256: head.CheckpointSHA256, CheckpointEpoch: head.Epoch, Challenge: challenge,
		CompletedAt: now.Add(-time.Second), ObservedAt: now, ExpiresAt: now.Add(8 * time.Second)}
	ownerRaw := marshal(nativeidentity.DirProcessRetirementEnvelope{Statement: exec, Signature: sign(owner, exec.Version, exec)})
	if err := s.transaction(t.Context(), func(tx *sql.Tx) error {
		if err := initGuardedDirCatalog(tx); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO guarded_dir_charges VALUES(?,?,?,?,?,?)", a.RequestKey, a.ID, a.Digest(), evidenceDigest(marshal(pins)), 1, string(marshal(a))); err != nil {
			return err
		}
		for _, in := range []GuardedDirLifecycleReport{{PreStart: &original.PreStart}, {Started: &original}, {Delete: &deleted, Challenge: challenge, OwnerProof: ownerRaw}} {
			if err := recordGuardedDirLifecycle(tx, pins, in, now); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	release := func(sample nativeidentity.DirStorageRetirement) error {
		st := marshal(nativeidentity.DirStorageRetirementEnvelope{Statement: sample, Signature: sign(keeper, sample.Version, sample)})
		return s.transaction(t.Context(), func(tx *sql.Tx) error {
			_, err := releaseGuardedDirTx(tx, ar, pins, GuardedDirReleaseEvidence{Challenge: challenge, Owner: ownerRaw, Storage: st, Current: head}, time.Now)
			return err
		})
	}
	assertChargePreserved := func(caseName string) {
		t.Helper()
		state, err := s.ReadSnapshot(t.Context())
		if err != nil || state.Allocated.Global.Runners != 1 || state.Allocated.Pools[poolA].Runners != 1 || state.Allocated.Pools[poolB].Runners != 0 {
			t.Fatalf("%s: original charge was not preserved: %+v %v", caseName, state.Allocated, err)
		}
		if _, err := s.Admit(t.Context(), br); err == nil {
			t.Fatalf("%s: second pool bypassed preserved original charge", caseName)
		}
		err = s.readTransaction(t.Context(), func(tx *sql.Tx) error {
			spec := Tier1ActivationSpec{Scopes: []Tier1ScopePin{{PoolID: poolA, StorageBackend: nativeidentity.DirStorageBackend}}}
			rows, err := readGuardedDirPoolStatus(tx, spec, Allocations{}, nil)
			if err != nil {
				return err
			}
			if len(rows) != 1 || rows[0].HeldOriginals != (GuardedDirHeldOriginals{ReleaseProofPending: 1}) {
				t.Fatalf("%s: expected ReleaseProofPending=1, got %+v", caseName, rows)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name   string
		mutate func(*nativeidentity.DirStorageRetirement)
	}{
		{"missing_both_policy_pins", func(s *nativeidentity.DirStorageRetirement) {
			s.PolicyGeneration = 0
			s.ExclusionPolicySHA = ""
		}},
		{"missing_policy_generation", func(s *nativeidentity.DirStorageRetirement) {
			s.PolicyGeneration = 0
		}},
		{"stale_policy_generation", func(s *nativeidentity.DirStorageRetirement) {
			s.PolicyGeneration = wantPolicyGen - 1
		}},
		{"ahead_policy_generation", func(s *nativeidentity.DirStorageRetirement) {
			s.PolicyGeneration = wantPolicyGen + 1
		}},
		{"missing_exclusion_policy_sha256", func(s *nativeidentity.DirStorageRetirement) {
			s.ExclusionPolicySHA = ""
		}},
		{"all_zero_exclusion_policy_sha256", func(s *nativeidentity.DirStorageRetirement) {
			s.ExclusionPolicySHA = h('0')
		}},
		{"mismatched_exclusion_policy_sha256", func(s *nativeidentity.DirStorageRetirement) {
			s.ExclusionPolicySHA = h('d')
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sample := storage
			tc.mutate(&sample)
			if err := release(sample); !errors.Is(err, ErrGuardedDirLifecycle) {
				t.Fatalf("%s: expected ErrGuardedDirLifecycle, got %v", tc.name, err)
			}
			assertChargePreserved(tc.name)
		})
	}

	// Positive case: signed storage receipt matching both configured pins releases
	// the charge exactly once and allows the successor pool to admit.
	if err := release(storage); err != nil {
		t.Fatalf("correctly pinned storage receipt rejected: %v", err)
	}
	if _, err := s.Admit(t.Context(), br); err != nil {
		t.Fatalf("successor remained blocked after pinned release: %v", err)
	}
	if err := release(storage); err != nil {
		t.Fatalf("idempotent replay of pinned release failed: %v", err)
	}
	state, err := s.ReadSnapshot(t.Context())
	if err != nil || state.Allocated.Global.Runners != 1 || state.Allocated.Pools[poolA].Runners != 0 || state.Allocated.Pools[poolB].Runners != 1 {
		t.Fatalf("unexpected post-release allocation state: %+v %v", state.Allocated, err)
	}
}
