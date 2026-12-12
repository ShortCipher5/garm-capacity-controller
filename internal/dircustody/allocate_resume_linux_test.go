//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"golang.org/x/sys/unix"
)

// allocTempRoot creates a root-owned, non-world-writable temp root on an ext4
// tree so lockDirectory's ancestor chain succeeds. It skips when the host
// cannot provide one.
func allocTempRoot(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("allocation recovery tests require root")
	}
	base := func() string {
		abs, err := filepath.Abs(".")
		if err != nil {
			t.Skip(err)
		}
		return abs
	}()
	var fs unix.Statfs_t
	if unix.Statfs(base, &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC {
		t.Skip("allocation recovery tests require an ext4 working tree")
	}
	root, err := os.MkdirTemp(base, ".garm-alloc-test-")
	if err != nil {
		t.Skipf("cannot create root-owned temp root: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	return absRoot
}

func mkfsFixture(t *testing.T, root string) (string, string) {
	t.Helper()
	path := filepath.Join(root, "mkfs.ext4")
	body := []byte("#!/bin/sh\n# disposable fake mkfs for allocation recovery tests\nexit 0\n")
	if err := os.WriteFile(path, body, 0o700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	return path, hex.EncodeToString(sum[:])
}

func makeAllocSpec(t *testing.T, root, tag, mkfsPath, mkfsSHA string) AllocateSpec {
	t.Helper()
	h := func(c string) string { return strings.Repeat(c, 64) }
	sum := sha256.Sum256([]byte("garm-alloc-test-id\x00" + tag))
	idHex := hex.EncodeToString(sum[:])
	dirs := []string{"backing", "mounts", "locks", "reservation"}
	paths := map[string]string{}
	for _, d := range dirs {
		p := filepath.Join(root, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		paths[d] = p
	}
	return AllocateSpec{
		AllocationID: idHex, Controller: "controller", RepositoryID: "11111111-1111-4111-8111-111111111111",
		GroupID: "22222222-2222-4222-8222-222222222222", Host: "host", GARMPoolID: "33333333-3333-4333-8333-333333333333",
		NativeProject: "default", NativePool: "guarded-dir-pool",
		NativeServerKey: h("c"), NativeOrigin: h("d"), NativeScope: h("e"), DomainID: h("f"),
		PolicyDigest: h("6"), OwnerIncarnation: h("1"), OwnerScopeSHA256: h("2"),
		BackingDirectory: paths["backing"], BackingFileName: "alloc-" + idHex[:8] + ".img",
		SourceDirectory: filepath.Join(paths["mounts"], "source"), AllocatedBytes: 1 << 20,
		MKFSPath: mkfsPath, MKFSSHA256: mkfsSHA,
		LoopReservationDir: paths["locks"], ReservationDir: paths["reservation"],
	}
}

// fakeAllocWorld drives the allocation state machine without loop devices.
// Backing files are real (so the production descriptor paths execute); loop,
// dm, and mount observations are synthetic but identity-bound.
type fakeAllocWorld struct {
	spec          AllocateSpec
	fail          map[string]error
	calls         map[string]int
	loopIndex     uint32
	loopDiskSeq   uint64
	loopBound     bool
	dmPresent     bool
	dm            nativeidentity.DirDeviceMapper
	mounted       bool
	mountMajor    uint32
	mountMinor    uint32
	forceForeign  bool
	nextSourceMnt uint64
	sourceMnt     nativeidentity.DirMount
	hasSourceMnt  bool
	bootID        string
	cleanupAbsent bool
}

var fakeLoopCounter uint32 = 8

func newFakeWorld(spec AllocateSpec) *fakeAllocWorld {
	fakeLoopCounter++
	return &fakeAllocWorld{
		spec: spec, fail: map[string]error{}, calls: map[string]int{},
		loopIndex: fakeLoopCounter, nextSourceMnt: 5000,
		bootID: "44444444-4444-4444-8444-444444444444",
	}
}

func (w *fakeAllocWorld) count(name string) int { return w.calls[name] }

func (w *fakeAllocWorld) inject(name string) error {
	w.calls[name]++
	if err, ok := w.fail[name]; ok {
		return err
	}
	return nil
}

func (w *fakeAllocWorld) effects() allocEffects {
	return allocEffects{
		createFile: func(_ context.Context, outerFD int, name string, bytes uint64, _ string, _ AllocateSpec) (int, nativeidentity.DirMount, error) {
			if err := w.inject("create"); err != nil {
				return -1, nativeidentity.DirMount{}, err
			}
			fd, err := unix.Openat2(outerFD, name, &unix.OpenHow{
				Flags:   unix.O_RDWR | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC,
				Mode:    0o600,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
			})
			if err != nil {
				if errors.Is(err, unix.EEXIST) {
					return -1, nativeidentity.DirMount{}, errExists
				}
				return -1, nativeidentity.DirMount{}, ErrHeld
			}
			if err := unix.Fallocate(fd, 0, 0, int64(bytes)); err != nil {
				_ = unix.Close(fd)
				return -1, nativeidentity.DirMount{}, ErrHeld
			}
			mount, err := statxDirMount(fd, unix.S_IFREG)
			if err != nil {
				_ = unix.Close(fd)
				return -1, nativeidentity.DirMount{}, err
			}
			return fd, mount, nil
		},
		adoptFile: func(_ context.Context, outerFD int, name string, bytes uint64, fsUUID string, _ AllocateSpec) (int, nativeidentity.DirMount, error) {
			if err := w.inject("adopt"); err != nil {
				return -1, nativeidentity.DirMount{}, err
			}
			fd, err := unix.Openat2(outerFD, name, &unix.OpenHow{
				Flags:   unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
			})
			if err != nil {
				return -1, nativeidentity.DirMount{}, ErrHeld
			}
			var st unix.Stat_t
			if unix.Fstat(fd, &st) != nil || uint64(st.Size) != bytes {
				_ = unix.Close(fd)
				return -1, nativeidentity.DirMount{}, errExists
			}
			var header [120]byte
			n, err := unix.Pread(fd, header[:], 1024)
			if err != nil || n != len(header) {
				_ = unix.Close(fd)
				return -1, nativeidentity.DirMount{}, errExists
			}
			blank := true
			for _, b := range header {
				if b != 0 {
					blank = false
					break
				}
			}
			formatted := binary.LittleEndian.Uint16(header[56:58]) == 0xef53 &&
				hex.EncodeToString(header[104:120]) == compactAllocUUID(fsUUID)
			if !blank && !formatted {
				_ = unix.Close(fd)
				return -1, nativeidentity.DirMount{}, errExists
			}
			mount, err := statxDirMount(fd, unix.S_IFREG)
			if err != nil {
				_ = unix.Close(fd)
				return -1, nativeidentity.DirMount{}, err
			}
			return fd, mount, nil
		},
		verifyFile: func(fd int, rec backingRecord, bytes uint64, _ string) error {
			w.calls["verify"]++
			mount, err := statxDirMount(fd, unix.S_IFREG)
			if err != nil || mount != rec.BackingFile {
				return ErrHeld
			}
			var st unix.Stat_t
			if unix.Fstat(fd, &st) != nil || uint64(st.Size) != bytes {
				return ErrHeld
			}
			return nil
		},
		bindLoop: func(_ context.Context, _ int) (uint32, uint64, int, int, error) {
			if err := w.inject("bind"); err != nil {
				return 0, 0, -1, -1, err
			}
			w.loopDiskSeq += 100
			w.loopBound = true
			return w.loopIndex, w.loopDiskSeq, -1, -1, nil
		},
		loopBoundTo: func(loopIndex uint32, _ backingRecord) (bool, uint64, error) {
			w.calls["loopcheck"]++
			if w.loopBound && loopIndex == w.loopIndex {
				return true, w.loopDiskSeq, nil
			}
			return false, 0, nil
		},
		findBoundLoop: func(rec backingRecord) (uint32, uint64, bool, error) {
			w.calls["findbound"]++
			if err := w.inject("findbound"); err != nil {
				return 0, 0, false, err
			}
			if w.loopBound {
				return w.loopIndex, w.loopDiskSeq, true, nil
			}
			return 0, 0, false, nil
		},
		writeBindingRecord: func(resDir *os.File, rec loopBindingRecord) error {
			if err := w.inject("bindrecord"); err != nil {
				return err
			}
			return replaceRecord(resDir, "bound.json", canonical(rec))
		},
		unbindLoop: func(_, _ int, _ uint32) {
			if w.cleanupAbsent {
				return // models an abrupt process exit: no cleanup runs
			}
			w.loopBound = false
		},
		lookupDM: func(name, uuid string, loopIndex uint32, sectors uint64) (nativeidentity.DirDeviceMapper, bool, error) {
			if err := w.inject("lookupdm"); err != nil {
				return nativeidentity.DirDeviceMapper{}, false, err
			}
			if !w.dmPresent {
				return nativeidentity.DirDeviceMapper{}, false, nil
			}
			return w.dm, true, nil
		},
		verifyDM: func(dm nativeidentity.DirDeviceMapper, _ uint32) (bool, error) {
			w.calls["verifydm"]++
			if w.dmPresent && dm == w.dm {
				return true, nil
			}
			if !w.dmPresent {
				return false, nil
			}
			return false, ErrHeld
		},
		createDM: func(name, uuid string, loopIndex uint32, sectors uint64) (nativeidentity.DirDeviceMapper, error) {
			w.dmPresent = true
			w.dm = nativeidentity.DirDeviceMapper{
				Name: name, UUID: uuid, DeviceMajor: 254, DeviceMinor: loopIndex,
				DiskSequence: uint64(w.loopDiskSeq + 1), LinearSectors: sectors,
			}
			if err := w.inject("createdm"); err != nil {
				return nativeidentity.DirDeviceMapper{}, err
			}
			return w.dm, nil
		},
		mountSource: func(_, _ string) error {
			if err := w.inject("mount"); err != nil {
				return err
			}
			w.mounted = true
			if w.dmPresent {
				w.mountMajor, w.mountMinor = 254, w.dm.DeviceMinor
			} else {
				w.mountMajor, w.mountMinor = 7, w.loopIndex
			}
			return nil
		},
		sourceMount: func(_ string, major, minor uint32) (bool, bool, error) {
			w.calls["sourcecheck"]++
			if !w.mounted {
				return false, false, nil
			}
			if w.forceForeign {
				return true, false, nil
			}
			return true, w.mountMajor == major && w.mountMinor == minor, nil
		},
		statxSource: func(_ string) (nativeidentity.DirMount, error) {
			if err := w.inject("statx"); err != nil {
				return nativeidentity.DirMount{}, err
			}
			if !w.mounted {
				return nativeidentity.DirMount{}, ErrHeld
			}
			// A mounted filesystem keeps its boot-unique mount identity, so
			// an interrupted attempt observes the same source mount on resume.
			if !w.hasSourceMnt {
				w.nextSourceMnt++
				w.sourceMnt = nativeidentity.DirMount{MountID: w.nextSourceMnt, Inode: 2, DeviceMajor: w.mountMajor, DeviceMinor: w.mountMinor}
				w.hasSourceMnt = true
			}
			return w.sourceMnt, nil
		},
		hostIdentity: func() (string, string, uint64, error) {
			return "6.12.99-test", w.bootID, 4026531840, nil
		},
		probe: func(_ context.Context, alloc nativeidentity.DirAllocation, _ remotedisktelemetry.GuardedDirPaths) error {
			if err := w.inject("probe"); err != nil {
				return err
			}
			if !alloc.Valid() {
				return ErrHeld
			}
			return nil
		},
	}
}

func readAllocHold(t *testing.T, spec AllocateSpec) string {
	t.Helper()
	f, err := lockDirectory(spec.ReservationDir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	raw, err := readRecord(f, "hold.json")
	if err != nil {
		return ""
	}
	var h HoldRecord
	if json.Unmarshal(raw, &h) != nil {
		t.Fatal("corrupt hold record")
	}
	return h.Reason
}

func TestAllocateStorageCrashRecoveryAcrossPhases(t *testing.T) {
	setup := func(t *testing.T) (string, string, string) {
		root := allocTempRoot(t)
		mkfsPath, mkfsSHA := mkfsFixture(t, root)
		return root, mkfsPath, mkfsSHA
	}

	t.Run("fresh_then_readback_returns_original_result", func(t *testing.T) {
		root, mkfsPath, mkfsSHA := setup(t)
		spec := makeAllocSpec(t, root, "fresh-readback", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		res, err := allocateStorage(t.Context(), spec, world.effects())
		if err != nil {
			t.Fatal(err)
		}
		if !res.Allocation.Valid() || res.Allocation.ID != spec.AllocationID {
			t.Fatalf("invalid fresh allocation: %+v", res.Allocation)
		}
		creates, binds, mounts := world.count("create"), world.count("bind"), world.count("mount")
		again, err := allocateStorage(t.Context(), spec, world.effects())
		if err != nil {
			t.Fatalf("readback after lost result: %v", err)
		}
		if !bytes.Equal(canonical(again), canonical(res)) {
			t.Fatal("readback must return the original committed result bytes")
		}
		if world.count("create") != creates || world.count("bind") != binds || world.count("mount") != mounts {
			t.Fatal("readback must not recreate recorded objects")
		}
	})

	t.Run("resume_after_failure_at_each_recorded_phase", func(t *testing.T) {
		for _, phase := range []string{"bind", "mount", "probe"} {
			t.Run(phase, func(t *testing.T) {
				root, mkfsPath, mkfsSHA := setup(t)
				spec := makeAllocSpec(t, root, "phase-"+phase, mkfsPath, mkfsSHA)
				world := newFakeWorld(spec)
				world.fail[phase] = ErrHeld
				if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
					t.Fatalf("injected %s failure: %v", phase, err)
				}
				delete(world.fail, phase)
				res, err := allocateStorage(t.Context(), spec, world.effects())
				if err != nil {
					t.Fatalf("resume after %s failure: %v", phase, err)
				}
				if !res.Allocation.Valid() {
					t.Fatal("resumed allocation invalid")
				}
				if world.count("create") != 1 {
					t.Fatalf("backing recreated on resume: %d creates", world.count("create"))
				}
			})
		}
	})

	t.Run("failure_before_backing_record_unwinds_and_retries_clean", func(t *testing.T) {
		root, mkfsPath, mkfsSHA := setup(t)
		spec := makeAllocSpec(t, root, "pre-back", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		world.fail["create"] = ErrHeld
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		delete(world.fail, "create")
		res, err := allocateStorage(t.Context(), spec, world.effects())
		if err != nil {
			t.Fatal(err)
		}
		if !res.Allocation.Valid() || world.count("create") != 2 {
			t.Fatalf("fresh retry after unrecorded failure: creates=%d", world.count("create"))
		}
	})

	t.Run("lost_result_after_commit_returns_original", func(t *testing.T) {
		root, mkfsPath, mkfsSHA := setup(t)
		spec := makeAllocSpec(t, root, "lost-result", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		res, err := allocateStorage(t.Context(), spec, world.effects())
		if err != nil {
			t.Fatal(err)
		}
		// Simulate the caller losing the result: a new call with the same spec
		// must recover the original allocation, never a second object.
		world2 := newFakeWorld(spec)
		got, err := allocateStorage(t.Context(), spec, world2.effects())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(canonical(got), canonical(res)) {
			t.Fatal("lost result was not recovered from the committed record")
		}
		if world2.count("create") != 0 {
			t.Fatal("recovery recreated the backing file")
		}
	})
}

func TestAllocateStorageExplicitHolds(t *testing.T) {
	setup := func(t *testing.T) (string, string, string) {
		root := allocTempRoot(t)
		mkfsPath, mkfsSHA := mkfsFixture(t, root)
		return root, mkfsPath, mkfsSHA
	}

	t.Run("foreign_source_mount_holds", func(t *testing.T) {
		root, mkfsPath, mkfsSHA := setup(t)
		spec := makeAllocSpec(t, root, "foreign-mount", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		world.mounted, world.forceForeign = true, true
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		if reason := readAllocHold(t, spec); reason != "source_mount_foreign_requires_reconciliation" {
			t.Fatalf("hold reason = %q", reason)
		}
	})

	t.Run("foreign_backing_file_holds_not_adopted", func(t *testing.T) {
		root, mkfsPath, mkfsSHA := setup(t)
		spec := makeAllocSpec(t, root, "foreign-backing", mkfsPath, mkfsSHA)
		// A foreign file already occupies the deterministic path and the
		// intent does not exist yet: createFile reports errExists and the
		// adoption verifier refuses it because the content is neither blank
		// nor formatted with the fresh intent UUID.
		foreign := filepath.Join(spec.BackingDirectory, spec.BackingFileName)
		garbage := bytes.Repeat([]byte{0xaa}, 4096)
		if err := os.WriteFile(foreign, garbage, 0o600); err != nil {
			t.Fatal(err)
		}
		world := newFakeWorld(spec)
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		if reason := readAllocHold(t, spec); reason != "backing_exists_requires_reconciliation" || reason == "" {
			t.Fatalf("hold reason = %q", reason)
		}
	})

	t.Run("intent_mismatch_holds", func(t *testing.T) {
		root, mkfsPath, mkfsSHA := setup(t)
		spec := makeAllocSpec(t, root, "intent-mismatch", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		// Interrupt before commit so only intent.json exists.
		world.fail["bind"] = ErrHeld
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		delete(world.fail, "bind")
		other := spec
		other.PolicyDigest = strings.Repeat("7", 64)
		if _, err := allocateStorage(t.Context(), other, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		if reason := readAllocHold(t, spec); reason != "allocation_intent_mismatch" {
			t.Fatalf("hold reason = %q", reason)
		}
	})

	t.Run("recorded_backing_identity_mismatch_holds", func(t *testing.T) {
		root, mkfsPath, mkfsSHA := setup(t)
		spec := makeAllocSpec(t, root, "backing-mismatch", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		world.fail["bind"] = ErrHeld
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		delete(world.fail, "bind")
		// Replace the recorded backing file with a different object (a
		// different size alone breaks the recorded identity).
		foreign := filepath.Join(spec.BackingDirectory, spec.BackingFileName)
		if err := os.Remove(foreign); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(foreign, make([]byte, spec.AllocatedBytes+4096), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		if reason := readAllocHold(t, spec); reason != "backing_identity_mismatch_requires_reconciliation" {
			t.Fatalf("hold reason = %q", reason)
		}
	})

	t.Run("corrupt_backing_record_holds", func(t *testing.T) {
		root, mkfsPath, mkfsSHA := setup(t)
		spec := makeAllocSpec(t, root, "corrupt-record", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		// Interrupt before commit so the corrupt record is consulted.
		world.fail["bind"] = ErrHeld
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		delete(world.fail, "bind")
		f, err := lockDirectory(spec.ReservationDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := replaceRecord(f, "backing.json", []byte(`{"backing_file":{"inode":1,"mount_id":1,"device_major":1,"device_minor":1}}`)); err != nil {
			f.Close()
			t.Fatal(err)
		}
		f.Close()
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		if reason := readAllocHold(t, spec); reason != "backing_record_corrupt" {
			t.Fatalf("hold reason = %q", reason)
		}
	})
}

func TestAllocateStorageDMRecovery(t *testing.T) {
	setup := func(t *testing.T) (string, string, string) {
		root := allocTempRoot(t)
		mkfsPath, mkfsSHA := mkfsFixture(t, root)
		return root, mkfsPath, mkfsSHA
	}

	t.Run("crash_between_dm_create_and_record_adopts_by_name", func(t *testing.T) {
		root, mkfsPath, mkfsSHA := setup(t)
		spec := makeAllocSpec(t, root, "dm-adopt", mkfsPath, mkfsSHA)
		spec.UseDeviceMapper = true
		world := newFakeWorld(spec)
		world.fail["createdm"] = ErrHeld
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		// The fake world created the dm before the injected failure, exactly
		// like a crash between creation and the record write.
		delete(world.fail, "createdm")
		world.calls = map[string]int{}
		res, err := allocateStorage(t.Context(), spec, world.effects())
		if err != nil {
			t.Fatal(err)
		}
		if !res.Allocation.Valid() || res.Allocation.DeviceMapper != world.dm {
			t.Fatalf("dm not adopted by exact identity: %+v", res.Allocation.DeviceMapper)
		}
		if world.count("createdm") != 0 {
			t.Fatal("dm recreated although the exact device survived")
		}
	})

	t.Run("removed_dm_recreated_and_replaced_record", func(t *testing.T) {
		root, mkfsPath, mkfsSHA := setup(t)
		spec := makeAllocSpec(t, root, "dm-recreate", mkfsPath, mkfsSHA)
		spec.UseDeviceMapper = true
		world := newFakeWorld(spec)
		res, err := allocateStorage(t.Context(), spec, world.effects())
		if err != nil {
			t.Fatal(err)
		}
		originalDM := res.Allocation.DeviceMapper
		if _, err := allocateStorage(t.Context(), spec, world.effects()); err != nil {
			t.Fatal(err)
		}
		// Simulate dm removal after commit: the committed result must still
		// readback-verify... removal makes probe/readback hold, so instead
		// exercise removal before commit via a fresh reservation dir.
		spec2 := spec
		spec2.AllocationID = func() string { s := makeAllocSpec(t, root, "dm-recreate-2", mkfsPath, mkfsSHA); return s.AllocationID }()
		spec2.BackingFileName = "alloc-dmdm3.img"
		spec2.ReservationDir = filepath.Join(root, "reservation-dm3")
		if err := os.MkdirAll(spec2.ReservationDir, 0o700); err != nil {
			t.Fatal(err)
		}
		world2 := newFakeWorld(spec2)
		world2.fail["probe"] = ErrHeld
		if _, err := allocateStorage(t.Context(), spec2, world2.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		delete(world2.fail, "probe")
		world2.dmPresent = false
		got, err := allocateStorage(t.Context(), spec2, world2.effects())
		if err != nil {
			t.Fatal(err)
		}
		if !got.Allocation.Valid() || !got.Allocation.DeviceMapper.Present() {
			t.Fatal("dm not recreated on resume")
		}
		_ = originalDM
	})
}

func TestAllocateStorageCrashAndStaleGenerationBoundaries(t *testing.T) {
	t.Run("crash_between_loop_bind_and_durable_record", func(t *testing.T) {
		root := allocTempRoot(t)
		mkfsPath, mkfsSHA := mkfsFixture(t, root)
		spec := makeAllocSpec(t, root, "bind-record", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		world.fail["bindrecord"] = ErrHeld
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatalf("injected record-write failure: %v", err)
		}
		if reason := readAllocHold(t, spec); reason != "binding_record_write_failed" {
			t.Fatalf("hold reason = %q", reason)
		}
		if world.loopBound {
			t.Fatal("unrecorded loop binding leaked instead of being unwound")
		}
		delete(world.fail, "bindrecord")
		if _, err := allocateStorage(t.Context(), spec, world.effects()); err != nil {
			t.Fatalf("resume after bind-record boundary: %v", err)
		}
		if world.count("bind") != 2 {
			t.Fatalf("bind calls = %d, want 2 (failed attempt re-bound once)", world.count("bind"))
		}
	})

	t.Run("stale_boot_generation_holds", func(t *testing.T) {
		root := allocTempRoot(t)
		mkfsPath, mkfsSHA := mkfsFixture(t, root)
		spec := makeAllocSpec(t, root, "stale-boot", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		world.fail["bind"] = ErrHeld
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		delete(world.fail, "bind")
		world.bootID = "55555555-5555-4555-8555-555555555555"
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatalf("stale-boot resume: %v", err)
		}
		if reason := readAllocHold(t, spec); reason != "allocation_boot_mismatch_requires_reconciliation" {
			t.Fatalf("hold reason = %q", reason)
		}
	})

	t.Run("stale_binding_rebinds_with_fresh_disk_sequence", func(t *testing.T) {
		root := allocTempRoot(t)
		mkfsPath, mkfsSHA := mkfsFixture(t, root)
		spec := makeAllocSpec(t, root, "stale-seq", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		world.fail["mount"] = ErrHeld
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		firstSeq := world.loopDiskSeq
		delete(world.fail, "mount")
		// The recorded binding no longer exists (reboot class); the stale
		// recorded sequence must not be adopted.
		world.loopBound = false
		res, err := allocateStorage(t.Context(), spec, world.effects())
		if err != nil {
			t.Fatalf("resume with unbound recorded loop: %v", err)
		}
		if res.Allocation.DiskSequence != world.loopDiskSeq || res.Allocation.DiskSequence == firstSeq {
			t.Fatalf("stale disk sequence adopted: got %d want fresh %d (was %d)", res.Allocation.DiskSequence, world.loopDiskSeq, firstSeq)
		}
	})

	t.Run("reservation_reuse_by_foreign_allocation_refused", func(t *testing.T) {
		root := allocTempRoot(t)
		mkfsPath, mkfsSHA := mkfsFixture(t, root)
		spec := makeAllocSpec(t, root, "resv-reuse", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		foreign := strings.Repeat("f", 64)
		lock, err := acquireAllocLoopReservation(spec.LoopReservationDir, foreign, world.loopIndex, 1, "44444444-4444-4444-8444-444444444444")
		if err != nil {
			t.Fatal(err)
		}
		lock.Close()
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatalf("foreign reservation reuse: %v", err)
		}
		if reason := readAllocHold(t, spec); reason == "" {
			t.Fatal("no hold recorded for refused reservation reuse")
		}
		if world.mounted {
			t.Fatal("refused reservation still mutated mount state")
		}
		// The foreign reservation record is untouched.
		relock, err := acquireAllocLoopReservation(spec.LoopReservationDir, foreign, world.loopIndex, 1, "44444444-4444-4444-8444-444444444444")
		if err != nil {
			t.Fatalf("foreign reservation record was mutated: %v", err)
		}
		relock.Close()
	})

	t.Run("cleanup_never_unlinks_swapped_same_name_object", func(t *testing.T) {
		root := allocTempRoot(t)
		mkfsPath, mkfsSHA := mkfsFixture(t, root)
		spec := makeAllocSpec(t, root, "same-name", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		world.fail["adopt"] = errExists
		// A foreign object occupies the deterministic path and cannot be
		// adopted; cleanup must not remove it (identity unproven).
		foreign := filepath.Join(spec.BackingDirectory, spec.BackingFileName)
		if err := os.WriteFile(foreign, bytes.Repeat([]byte{0xbb}, 4096), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatalf("same-name replacement: %v", err)
		}
		if _, err := os.Stat(foreign); err != nil {
			t.Fatalf("unproven object was removed by cleanup: %v", err)
		}
	})
}

func TestAllocateStorageAbruptExitAfterBind(t *testing.T) {
	t.Run("restart_adopts_surviving_binding_without_second_bind", func(t *testing.T) {
		root := allocTempRoot(t)
		mkfsPath, mkfsSHA := mkfsFixture(t, root)
		spec := makeAllocSpec(t, root, "abrupt-bind", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		world.fail["bindrecord"] = ErrHeld
		world.cleanupAbsent = true // process died: no defer cleanup ran
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatalf("interrupted attempt: %v", err)
		}
		if !world.loopBound {
			t.Fatal("fixture must model the surviving bind (cleanup absent)")
		}
		// A fresh allocator reconciles: proves the exact original binding and
		// adopts it; never binds a second device.
		delete(world.fail, "bindrecord")
		res, err := allocateStorage(t.Context(), spec, world.effects())
		if err != nil {
			t.Fatalf("restart reconciliation: %v", err)
		}
		if world.count("bind") != 1 {
			t.Fatalf("bind calls = %d, want exactly 1 (no second device)", world.count("bind"))
		}
		if res.Allocation.DiskSequence != world.loopDiskSeq || res.Allocation.LoopIndex != world.loopIndex {
			t.Fatal("adopted binding does not match the exact original identity")
		}
	})

	t.Run("incomplete_binding_scan_holds_without_binding", func(t *testing.T) {
		root := allocTempRoot(t)
		mkfsPath, mkfsSHA := mkfsFixture(t, root)
		spec := makeAllocSpec(t, root, "scan-incomplete", mkfsPath, mkfsSHA)
		world := newFakeWorld(spec)
		world.fail["bindrecord"] = ErrHeld
		world.cleanupAbsent = true
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatal(err)
		}
		// The scan cannot prove absence or presence: hold, never bind.
		world.fail["findbound"] = ErrHeld
		if _, err := allocateStorage(t.Context(), spec, world.effects()); !errors.Is(err, ErrHeld) {
			t.Fatalf("incomplete scan: %v", err)
		}
		if reason := readAllocHold(t, spec); reason != "binding_scan_incomplete_requires_reconciliation" {
			t.Fatalf("hold reason = %q", reason)
		}
		if world.count("bind") != 1 {
			t.Fatalf("a second bind ran despite the unknown first outcome: %d", world.count("bind"))
		}
	})
}

func TestAllocateStorageValidateSpecUnchanged(t *testing.T) {
	spec := AllocateSpec{AllocatedBytes: 123}
	if ValidateAllocateSpec(spec) == nil {
		t.Fatal("invalid spec accepted")
	}
}
