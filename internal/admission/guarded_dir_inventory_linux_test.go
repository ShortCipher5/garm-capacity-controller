//go:build linux

package admission

import (
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestGuardedDirInventoryRetainsOccupiedAndWithdrawnChargeThroughRelease(t *testing.T) {
	ctx := t.Context()
	h := func(c string) string { return strings.Repeat(c, 64) }
	const pool = "11111111-1111-4111-8111-111111111111"
	const repo = "22222222-2222-4222-8222-222222222222"
	const group = "33333333-3333-4333-8333-333333333333"
	const controller = "44444444-4444-4444-8444-444444444444"
	const boot = "55555555-5555-4555-8555-555555555555"
	size := Resources{CPU: 1000, RAM: 512, Disk: 1024, Runners: 1}
	cfg := Config{Global: size, MaxObservationAge: time.Minute,
		Hosts: map[string]Host{"host": {Mode: "enabled", Budget: size, Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]Pool{pool: {Budget: size, Hosts: []string{"host"}}}}
	path := filepath.Join(t.TempDir(), "inventory.db")
	store, err := OpenSQLite(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	reconcileSQLite(t, store, nil)
	execution := ExecutionImage{Controller: controller, Name: "runner-original", Flavor: "small",
		Image: "approved", Fingerprint: h("a"), Profiles: []string{"runner"}, Type: "container", Arch: "amd64"}
	key := executionKey(execution, pool)
	request := Request{Key: key, Pool: pool, Host: "host", Resources: size}
	if _, err := store.Admit(ctx, request); err != nil {
		t.Fatal(err)
	}
	a := nativeidentity.DirAllocation{Version: nativeidentity.DirStagedAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend,
		StorageLayout: nativeidentity.DirCapsuleLayout, ID: h("b"), RequestKey: h("b"), Controller: controller,
		Host: "host", GARMPoolID: pool, RepositoryID: repo, GroupID: group, NativeProject: "default", NativePool: "capsule",
		NativeServerKey: h("c"), NativeOrigin: h("d"), NativeScope: h("e"), DomainID: h("f"), PolicyDigest: h("1"),
		OwnerIncarnation: h("2"), OwnerScopeSHA256: h("3"), BootID: boot, KernelRelease: "6.12.117+deb13-cloud-amd64",
		MountNamespaceInode: 10, BackingDirectory: nativeidentity.DirMount{MountID: 20, Inode: 30, DeviceMajor: 253},
		BackingFile:     nativeidentity.DirMount{MountID: 20, Inode: 31, DeviceMajor: 253},
		SourceDirectory: nativeidentity.DirMount{MountID: 21, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		LoopIndex:       9, DiskSequence: 15, FilesystemUUID: "66666666-6666-4666-8666-666666666666", AllocatedBytes: 1 << 30}
	root := a.SourceDirectory
	root.Inode++
	pre := nativeidentity.DirPreStart{Allocation: a, NativeName: execution.Name, Root: root, ParentClaim: h("4"), CreateClaim: h("5"),
		CreateOperation: "77777777-7777-4777-8777-777777777777", ResourceID: "88888888-8888-4888-8888-888888888888"}
	started := nativeidentity.DirIncarnation{PreStart: pre, StartClaim: h("6"), StartOperation: "99999999-9999-4999-8999-999999999999",
		RootGeneration: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", PIDNamespaceInode: 111, CgroupInode: 222}
	if !started.Valid() || a.RequestKey == request.Key {
		t.Fatal("bad original fixture")
	}
	now := time.Now().UTC()
	raw := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if err := store.transaction(ctx, func(tx *sql.Tx) error {
		if err := initGuardedDirCatalog(tx); err != nil {
			return err
		}
		var seq int64
		if err := tx.QueryRow("SELECT MAX(sequence) FROM audit").Scan(&seq); err != nil {
			return err
		}
		plan := raw(ExecutionPlan{Request: request, Execution: execution, CreatedAt: now, HostBindingSequence: seq})
		if _, err := tx.Exec("INSERT INTO execution_plans VALUES(?,?,?,?,?)", key, string(plan), evidenceDigest(plan), seq, now.Format(time.RFC3339Nano)); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO guarded_dir_charges VALUES(?,?,?,?,1,?)", key, a.ID, a.Digest(), h("7"), string(raw(a))); err != nil {
			return err
		}
		if err := dirEvent(tx, key, "pre_start", pre); err != nil {
			return err
		}
		return dirEvent(tx, key, "started", started)
	}); err != nil {
		t.Fatal(err)
	}
	active := Tier1ActivationRecord{Spec: Tier1ActivationSpec{ControllerID: controller, Scopes: []Tier1ScopePin{{
		Host: a.Host, GroupID: group, PoolID: pool, RepositoryID: repo, StorageBackend: nativeidentity.DirStorageBackend}}}}
	host := dirinventory.Observation{Host: a.Host, HostIdentitySHA256: h("8"), BootID: boot}
	occupied := dirinventory.Generation{Allocation: a, State: "allocated", Instances: []dirinventory.Instance{{
		Name: pre.NativeName, ResourceID: pre.ResourceID, Running: true}}, Operations: []dirinventory.Operation{{ID: pre.CreateOperation, Status: 200, Instances: []string{pre.NativeName}}}}
	refresh := func(generations ...dirinventory.Generation) error {
		t.Helper()
		fence, err := store.BeginReconciliation(ctx)
		if err != nil {
			return err
		}
		at := time.Now().UTC()
		seen := host
		seen.ObservedAt = at
		seen.Generations = append([]dirinventory.Generation{}, generations...)
		return store.completeReconciliation(ctx, fence, func(tx *sql.Tx, cfg Config, now time.Time) (InventorySnapshot, error) {
			return joinGuardedDirInventory(tx, cfg, now, active, GuardedDirInventory{
				StockSource: h("9"), StockObservedAt: at, Stock: []GuardedDirInventoryStock{}, Hosts: []GuardedDirInventoryHost{seen},
			})
		})
	}
	check := func(ready bool, runners int64) {
		t.Helper()
		s := sqliteSnapshot(t, store)
		if s.Ready != ready || s.Allocated.Global.Runners != runners || len(s.Inventory) != 0 {
			t.Fatalf("ready=%t charge=%+v generic inventory=%+v", s.Ready, s.Allocated.Global, s.Inventory)
		}
	}
	if err := refresh(occupied); err != nil {
		t.Fatalf("occupied inventory was held: %v", err)
	}
	check(true, 1)
	foreign := occupied
	foreign.Instances = []dirinventory.Instance{{Name: pre.NativeName, ResourceID: boot, Running: true}}
	if err := refresh(foreign); !errors.Is(err, ErrReconciliation) {
		t.Fatalf("foreign same-name instance accepted: %v", err)
	}
	check(false, 1)

	claim, deletion := h("a"), "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	withdrawn := dirinventory.Generation{Allocation: a, State: "withdrawn", OriginalSHA256: started.Digest(), DeleteClaim: claim, DeleteID: deletion,
		Instances: []dirinventory.Instance{}, Operations: []dirinventory.Operation{}}
	if err := refresh(withdrawn); !errors.Is(err, ErrReconciliation) {
		t.Fatalf("withdrawn before exact retained DELETE: %v", err)
	}
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	custodian := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	sign := func(k ed25519.PrivateKey, version string, message any) string {
		return hex.EncodeToString(ed25519.Sign(k, append([]byte(version+"\x00"), raw(message)...)))
	}
	completed := time.Now().UTC().Add(-time.Second)
	retained := nativeidentity.DirRetainedProcess{Version: nativeidentity.DirRetainedProcessVersion, OriginalSHA256: started.Digest(),
		DeleteClaim: claim, DeleteID: deletion, CompletedAt: completed}
	saved := DirDeleteRecord{Claim: claim, Operation: deletion, ProcessRecord: retained.TerminalRecord(),
		RetainedProcess: raw(nativeidentity.DirRetainedProcessEnvelope{Statement: retained, Signature: sign(owner, retained.Version, retained)})}
	if err := store.transaction(ctx, func(tx *sql.Tx) error { return dirEvent(tx, key, "delete", saved) }); err != nil {
		t.Fatal(err)
	}
	otherDelete := withdrawn
	otherDelete.DeleteClaim = h("c")
	if err := refresh(otherDelete); !errors.Is(err, ErrReconciliation) {
		t.Fatalf("different withdrawal claim accepted: %v", err)
	}
	if err := refresh(withdrawn); err != nil {
		t.Fatalf("exact pre-release withdrawal did not open the reconciliation barrier: %v", err)
	}
	check(true, 1)

	head := writeranchor.Head{Epoch: 3, CheckpointSHA256: h("b")}
	at := time.Now().UTC()
	challenge := h("d")
	process := nativeidentity.DirProcessRetirement{Version: nativeidentity.DirProcessRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
		OriginalSHA256: started.Digest(), DeleteClaim: claim, DeleteOperation: deletion, DeleteOutcome: "succeeded", ResourceID: pre.ResourceID,
		CgroupInode: started.CgroupInode, PIDNamespaceInode: started.PIDNamespaceInode, CgroupRemoved: true, NamespaceEnded: true,
		TerminalRecord: saved.ProcessRecord, Challenge: challenge, CompletedAt: completed, ObservedAt: at, ExpiresAt: at.Add(8 * time.Second)}
	storage := nativeidentity.DirStorageRetirement{Version: nativeidentity.DirStorageRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
		OriginalSHA256: started.Digest(), AllocationSHA256: a.Digest(), DeleteClaim: claim, DeleteOperation: deletion,
		LoopIndex: a.LoopIndex, OriginalDiskSeq: a.DiskSequence, LoopResult: nativeidentity.DirLoopWithdrawn, BackingResult: nativeidentity.DirBackingRetired,
		SurvivingReferences: nativeidentity.DirSurvivingReferencesNone, TerminalRecord: h("e"), CheckpointEpoch: head.Epoch,
		CheckpointSHA256: head.CheckpointSHA256, Challenge: challenge, CompletedAt: completed, ObservedAt: at, ExpiresAt: at.Add(8 * time.Second)}
	pins := GuardedDirRoute{Allocation: a, OwnerKey: hex.EncodeToString(owner.Public().(ed25519.PublicKey)),
		StorageKey: hex.EncodeToString(custodian.Public().(ed25519.PublicKey)), FreeFloor: 1 << 20}
	evidence := GuardedDirReleaseEvidence{Challenge: challenge, Current: head,
		Owner:   raw(nativeidentity.DirProcessRetirementEnvelope{Statement: process, Signature: sign(owner, process.Version, process)}),
		Storage: raw(nativeidentity.DirStorageRetirementEnvelope{Statement: storage, Signature: sign(custodian, storage.Version, storage)})}
	var first Release
	for i := range 2 {
		err := store.transaction(ctx, func(tx *sql.Tx) error {
			got, err := releaseGuardedDirTx(tx, request, pins, evidence, time.Now)
			if err == nil {
				if i == 0 {
					first = got
				} else if got != first {
					t.Fatal("replay changed the original release")
				}
			}
			return err
		})
		if err != nil {
			t.Fatalf("canonical guarded-dir release attempt %d: %v", i, err)
		}
	}
	retired := dirinventory.Generation{Allocation: a, State: "retired", Instances: []dirinventory.Instance{}, Operations: []dirinventory.Operation{}}
	if err := refresh(retired); err != nil {
		t.Fatalf("released host inventory did not reconcile: %v", err)
	}
	check(true, 0)
	// The collector still includes this terminal journal after detachment
	// while a sibling keeps the physical host in the active inventory.
	sibling := active.Spec.Scopes[0]
	sibling.PoolID = "99999999-9999-4999-8999-999999999999"
	active.Spec.Scopes = append(active.Spec.Scopes, sibling)
	active.Spec.detachedPools = map[string]bool{pool: true}
	changed := retired
	changed.Allocation.BackingFile.Inode++
	for _, bad := range []dirinventory.Generation{withdrawn, changed} {
		if err := refresh(bad); !errors.Is(err, ErrReconciliation) {
			t.Fatalf("accepted nonterminal or altered detached original: %v", err)
		}
		check(false, 0)
	}
	if err := refresh(retired); err != nil {
		t.Fatalf("detached terminal journal blocked sibling inventory: %v", err)
	}
	check(true, 0)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenSQLite(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := refresh(); err != nil {
		t.Fatalf("cold inventory after original release and restart did not reconcile: %v", err)
	}
	check(true, 0)
}
