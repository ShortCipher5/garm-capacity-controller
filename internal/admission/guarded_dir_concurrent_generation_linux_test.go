package admission

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestConcurrentDirGenerationRequiresIndependentReservedOriginal(t *testing.T) {
	store, _ := openDirLaneReservationStore(t)
	h := func(c string) string { return strings.Repeat(c, 64) }
	a := nativeidentity.DirAllocation{
		Version: nativeidentity.DirStagedAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend,
		StorageLayout: nativeidentity.DirCapsuleLayout, Controller: "controller",
		Host: "a", GARMPoolID: profilePool, RepositoryID: "22222222-2222-4222-8222-222222222222",
		GroupID: "88888888-8888-4888-8888-888888888888", NativeProject: "default", NativePool: "capsule",
		NativeServerKey: h("c"), NativeOrigin: h("d"), NativeScope: h("e"), DomainID: h("f"), PolicyDigest: h("1"),
		OwnerIncarnation: h("2"), OwnerScopeSHA256: h("3"), BootID: "55555555-5555-4555-8555-555555555555",
		KernelRelease: "6.12.1-fixture", MountNamespaceInode: 10,
		BackingDirectory: nativeidentity.DirMount{MountID: 20, Inode: 30, DeviceMajor: 253},
		BackingFile:      nativeidentity.DirMount{MountID: 20, Inode: 31, DeviceMajor: 253},
		SourceDirectory:  nativeidentity.DirMount{MountID: 21, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		LoopIndex:        9, DiskSequence: 15, FilesystemUUID: "66666666-6666-4666-8666-666666666666", AllocatedBytes: 1 << 30,
	}
	b := a
	b.GARMPoolID = "33333333-3333-4333-8333-333333333333"
	b.DomainID, b.NativeServerKey, b.OwnerIncarnation, b.OwnerScopeSHA256 = h("4"), h("5"), h("6"), h("7")
	b.BackingFile.Inode++
	b.SourceDirectory.MountID++
	b.SourceDirectory.DeviceMinor++
	b.LoopIndex++
	b.DiskSequence++
	b.FilesystemUUID = "77777777-7777-4777-8777-777777777777"
	lane := func(x nativeidentity.DirAllocation) DirLaneIdentity {
		return DirLaneIdentity{Controller: x.Controller, Host: x.Host, Pool: x.GARMPoolID, GroupID: x.GroupID, Epoch: 1}
	}
	for _, x := range []*nativeidentity.DirAllocation{&a, &b} {
		x.ID = lane(*x).AllocationID()
		x.RequestKey = x.ID
	}
	pin := GuardedDirRoute{Allocation: b, OwnerKey: h("1"), StorageKey: h("2"), FreeFloor: 1 << 20}
	if !a.Valid() || !pin.Valid() {
		t.Fatal("invalid concurrent allocation fixture")
	}
	peer := h("8")
	spec := Tier1ActivationSpec{ConcurrentDirPools: true, BirthScopes: []Tier1BirthScope{{
		Scope:           dircommission.Scope{Controller: a.Controller, GroupID: a.GroupID, PoolID: a.GARMPoolID, Host: a.Host, RepositoryID: a.RepositoryID, RepositoryNumericID: 101},
		BirthClientLeaf: peer, BootID: a.BootID,
	}}}
	size := Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}
	err := store.transaction(t.Context(), func(tx *sql.Tx) error {
		if err := consumeDirLaneReservation(tx, a, size, 1); !errors.Is(err, ErrGuardedDirLifecycle) {
			t.Fatalf("granted without lane catalog: %v", err)
		}
		if err := initDirLaneReservations(tx, true); err != nil {
			return err
		}
		if _, err := dirGenerationSchema(tx, true); err != nil {
			return err
		}
		if err := consumeDirLaneReservation(tx, a, size, 1); !errors.Is(err, ErrGuardedDirLifecycle) {
			t.Fatalf("granted without reservation: %v", err)
		}
		for i, original := range []nativeidentity.DirAllocation{a, b} {
			if _, err := tx.Exec(`INSERT INTO guarded_dir_lane_reservations VALUES(?,?,?,?,1,101,9001,?,?,?,'reserved',1,1)`,
				lane(original).Digest(), original.Controller, original.GroupID, original.Host, 7001+i, original.GARMPoolID, original.RequestKey); err != nil {
				return err
			}
			if _, err := tx.Exec("INSERT INTO guarded_dir_lane_resources VALUES(?,?,?,?,1)", lane(original).Digest(), size.CPU, size.RAM, size.Disk); err != nil {
				return err
			}
		}
		raw, err := json.Marshal(pin)
		if err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO guarded_dir_generations VALUES(?,?,?,?,?)", dirGenerationScope(b), 1, b.Digest(), string(raw), evidenceDigest(raw)); err != nil {
			return err
		}
		check := func(candidate nativeidentity.DirAllocation, generation uint64, caller string) error {
			return checkConcurrentDirGeneration(tx, spec, candidate, generation, caller, GuardedDirRoute{}, 0)
		}
		if err := check(a, 1, peer); err != nil {
			t.Fatalf("independent lane: %v", err)
		}
		if check(a, 0, "") == nil || check(a, 2, peer) == nil || check(a, 1, h("9")) == nil {
			t.Fatal("accepted static, stale or foreign enrollment")
		}
		for name, collide := range map[string]func(*nativeidentity.DirAllocation){
			"oversize backing":  func(x *nativeidentity.DirAllocation) { x.AllocatedBytes = 5 << 30 },
			"boot":              func(x *nativeidentity.DirAllocation) { x.BootID = b.FilesystemUUID },
			"owner":             func(x *nativeidentity.DirAllocation) { x.OwnerIncarnation = b.OwnerIncarnation },
			"domain":            func(x *nativeidentity.DirAllocation) { x.DomainID = b.DomainID },
			"backing directory": func(x *nativeidentity.DirAllocation) { x.BackingDirectory.Inode += 2 },
			"backing inode":     func(x *nativeidentity.DirAllocation) { x.BackingFile.Inode = b.BackingFile.Inode },
			"source mount":      func(x *nativeidentity.DirAllocation) { x.SourceDirectory.MountID = b.SourceDirectory.MountID },
			"loop": func(x *nativeidentity.DirAllocation) {
				x.LoopIndex = b.LoopIndex
				x.SourceDirectory.DeviceMinor = b.LoopIndex
			},
			"disk sequence": func(x *nativeidentity.DirAllocation) { x.DiskSequence = b.DiskSequence },
			"filesystem":    func(x *nativeidentity.DirAllocation) { x.FilesystemUUID = b.FilesystemUUID },
		} {
			candidate := a
			collide(&candidate)
			if !candidate.Valid() || !errors.Is(check(candidate, 1, peer), ErrGuardedDirLifecycle) {
				t.Fatalf("invalid fixture or allowed %s collision", name)
			}
		}
		wrongSize := size
		wrongSize.RAM++
		if err := consumeDirLaneReservation(tx, a, wrongSize, 1); !errors.Is(err, ErrGuardedDirLifecycle) {
			t.Fatalf("granted with different resource charge: %v", err)
		}
		if err := consumeDirLaneReservation(tx, a, size, 2); !errors.Is(err, ErrGuardedDirLifecycle) {
			t.Fatalf("granted under stale generation: %v", err)
		}
		if err := consumeDirLaneReservation(tx, a, size, 1); err != nil {
			return err
		}
		if check(a, 1, peer) == nil || consumeDirLaneReservation(tx, a, size, 1) == nil {
			t.Fatal("consumed reservation authorized second effect")
		}
		var state string
		if err := tx.QueryRow("SELECT state FROM guarded_dir_lane_reservations WHERE request_key=?", b.RequestKey).Scan(&state); err != nil || state != "reserved" {
			t.Fatalf("sibling lost reserved charge: %q %v", state, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
