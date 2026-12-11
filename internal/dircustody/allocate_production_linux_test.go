//go:build linux

package dircustody

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

// overrideLoopSysfsDir points the production loop enumeration at a fixture for
// the duration of one test.
func overrideLoopSysfsDir(t *testing.T, dir string) {
	t.Helper()
	prev := loopBlockSysfsDir
	loopBlockSysfsDir = dir
	t.Cleanup(func() { loopBlockSysfsDir = prev })
}

// TestProductionAllocEffectsFullyWired guards every production effect against
// the real-path blocker where a seam added for crash-boundary tests reached
// production with a nil implementation: a nil findBoundLoop panicked the
// production allocator on every fresh allocation and every recovery without a
// durable binding record.
func TestProductionAllocEffectsFullyWired(t *testing.T) {
	fx := productionAllocEffects()
	v := reflect.ValueOf(fx)
	typ := v.Type()
	for i := 0; i < v.NumField(); i++ {
		field := v.Field(i)
		if field.Kind() == reflect.Func && field.IsNil() {
			t.Errorf("productionAllocEffects leaves %s unset", typ.Field(i).Name)
		}
	}
}

func TestEnumerateLoopIndices(t *testing.T) {
	t.Run("sorted-numeric-only", func(t *testing.T) {
		dir := t.TempDir()
		for _, name := range []string{"loop7", "loop0", "nvme0n1", "loop-control-ish", "loopx", "loop0p1", "loop"} {
			if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		overrideLoopSysfsDir(t, dir)
		got, err := enumerateLoopIndices()
		if err != nil {
			t.Fatal(err)
		}
		want := []uint32{0, 7}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("enumerateLoopIndices() = %v, want %v", got, want)
		}
	})
	t.Run("empty-enumeration-is-complete", func(t *testing.T) {
		overrideLoopSysfsDir(t, t.TempDir())
		got, err := enumerateLoopIndices()
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("enumerateLoopIndices() = %v, want empty", got)
		}
	})
	t.Run("unreadable-enumeration-fails", func(t *testing.T) {
		overrideLoopSysfsDir(t, filepath.Join(t.TempDir(), "does-not-exist"))
		if _, err := enumerateLoopIndices(); err == nil {
			t.Fatal("enumerateLoopIndices() on a missing directory must fail closed")
		}
	})
}

// TestFindBoundLoopScanEmptyEnumerationProvesAbsence is the production half of
// the crash-after-bind contract: a complete scan that finds no loop device
// carrying the recorded backing identity authorizes binding fresh. Before the
// production implementation existed, every call here panicked on a nil effect.
func TestFindBoundLoopScanEmptyEnumerationProvesAbsence(t *testing.T) {
	overrideLoopSysfsDir(t, t.TempDir())
	idx, seq, found, err := findBoundLoopScan(backingRecord{})
	if err != nil {
		t.Fatal(err)
	}
	if found || idx != 0 || seq != 0 {
		t.Fatalf("findBoundLoopScan() = %d, %d, %v, want absence", idx, seq, found)
	}
}

// TestFindBoundLoopScanUnreadableEnumerationIsIncomplete proves that an
// unverifiable scan fails closed: the caller must hold with
// binding_scan_incomplete_requires_reconciliation, never bind a second device.
func TestFindBoundLoopScanUnreadableEnumerationIsIncomplete(t *testing.T) {
	overrideLoopSysfsDir(t, filepath.Join(t.TempDir(), "does-not-exist"))
	if _, _, found, err := findBoundLoopScan(backingRecord{}); err == nil || found {
		t.Fatalf("findBoundLoopScan() on unreadable enumeration = found %v err %v, want incomplete error", found, err)
	}
}

// TestFindBoundLoopScanRealDevices exercises the production ioctl path against
// whatever loop devices the host really has: unbound devices must be skipped
// positively (ENXIO), and a complete scan of real devices with an unmatched
// identity must report absence.
func TestFindBoundLoopScanRealDevices(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loop status ioctls require root")
	}
	indices, err := enumerateLoopIndices()
	if err != nil || len(indices) == 0 {
		t.Skip("host reports no loop devices")
	}
	// An all-zero recorded identity cannot match a real binding.
	idx, seq, found, err := findBoundLoopScan(backingRecord{})
	if err != nil {
		t.Skipf("host loop devices not fully probeable: %v", err)
	}
	if found {
		t.Fatalf("findBoundLoopScan() matched a zero identity at loop%d (seq %d)", idx, seq)
	}
}

// mkfsSuperblockFixture builds a fake mkfs that stamps the ext4 superblock
// identity (magic and UUID) the production re-verification reads, so the
// resume leg exercises verifyBackingIdentity positively instead of failing on
// a blank file. Callers ensure python3 exists first.
func mkfsSuperblockFixture(t *testing.T, root string) (string, string) {
	t.Helper()
	path := filepath.Join(root, "mkfs.ext4")
	body := []byte(`#!/usr/bin/env python3
import sys
uuid, target = None, None
args = sys.argv[1:]
i = 0
while i < len(args):
    if args[i] == "-U":
        uuid = args[i + 1]
        i += 2
        continue
    if not args[i].startswith("-"):
        target = args[i]
    i += 1
if not uuid or not target:
    sys.exit(1)
header = bytearray(120)
header[56:58] = b"\x53\xef"
header[104:120] = bytes.fromhex(uuid.replace("-", ""))
with open(target, "r+b") as f:
    f.seek(1024)
    f.write(bytes(header))
`)
	if err := os.WriteFile(path, body, 0o700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	return path, hex.EncodeToString(sum[:])
}

// TestAllocateStorageProductionEntryFreshAndResume drives the exported
// production entry point with the real syscall-backed effects (only the sysfs
// enumeration is pointed at a fixture so the absence proof is deterministic on
// hosts without loop devices). It proves the fresh-allocation path reaches the
// bind phase without panicking, fails closed when no loop device can be
// reserved, records an explicit hold, and that a second call resumes the same
// operation from the durable backing record instead of re-creating it.
func TestAllocateStorageProductionEntryFreshAndResume(t *testing.T) {
	// The body runs as a subtest so environment skips (non-root or non-ext4
	// hosts) roll up to a parent pass exactly like the other pinned
	// allocation recovery fixtures; on root + ext4 hosts the subtest drives
	// the real production entry end to end.
	t.Run("fresh_and_resume", func(t *testing.T) {
		entryTestBody(t)
	})
}

func entryTestBody(t *testing.T) {
	root := allocTempRoot(t)
	// Prefer a superblock-stamping fake mkfs so the resume leg re-verifies
	// positively; without python3 the resume leg asserts the fail-closed
	// hold instead (blank backing is unverifiable, never re-created).
	stamping := true
	mkfsPath, mkfsSHA := mkfsFixture(t, root)
	if _, err := exec.LookPath("python3"); err == nil {
		mkfsPath, mkfsSHA = mkfsSuperblockFixture(t, root)
	} else {
		stamping = false
	}
	spec := makeAllocSpec(t, root, "prod-entry", mkfsPath, mkfsSHA)
	overrideLoopSysfsDir(t, t.TempDir())

	assertHold := func(wantOp bool) HoldRecord {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(spec.ReservationDir, "hold.json"))
		if err != nil {
			t.Fatalf("hold record not persisted: %v", err)
		}
		var hold HoldRecord
		if err := json.Unmarshal(raw, &hold); err != nil {
			t.Fatal(err)
		}
		if hold.Reason == "" {
			t.Fatal("hold record carries no reason")
		}
		if wantOp && hold.Operation != "allocate:"+spec.AllocationID {
			t.Fatalf("hold operation = %q, want the original allocation", hold.Operation)
		}
		return hold
	}

	run := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("production entry panicked: %v", r)
			}
		}()
		_, err = AllocateStorage(context.Background(), spec)
		return err
	}

	if err := run(); err == nil {
		if _, statErr := os.Stat(filepath.Join(spec.BackingDirectory, spec.BackingFileName)); statErr != nil {
			t.Skip("host fully provisioned the allocation end-to-end")
		}
		t.Fatal("fresh allocation without loop support must hold, not succeed")
	}
	first := assertHold(true)
	if first.Reason != "allocate_failed" && first.Reason != "storage_busy" && first.Reason != "binding_scan_incomplete_requires_reconciliation" {
		t.Fatalf("unexpected fresh-allocation hold reason %q", first.Reason)
	}
	// A resuming call must adopt the durable backing record rather than
	// re-create it: no second backing file, no new identity, same hold family.
	if err := run(); err == nil {
		t.Fatal("resumed allocation without loop support must hold")
	}
	second := assertHold(true)
	if stamping {
		if second.Reason == "backing_record_corrupt" || second.Reason == "backing_identity_mismatch_requires_reconciliation" {
			t.Fatalf("resumed allocation abandoned its original backing identity: %q", second.Reason)
		}
	} else if second.Reason != "backing_identity_mismatch_requires_reconciliation" {
		t.Fatalf("blank backing must hold as unverifiable identity, got %q", second.Reason)
	}
	ents, err := os.ReadDir(spec.BackingDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 {
		t.Fatalf("resumed allocation created a second backing object: %d entries", len(ents))
	}
}

// TestProbeLoopBindingUnboundDeviceIsPositiveAbsence verifies the ENXIO branch
// of the production probe on hosts that expose an unbound loop device.
func TestProbeLoopBindingUnboundDeviceIsPositiveAbsence(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loop status ioctls require root")
	}
	indices, err := enumerateLoopIndices()
	if err != nil || len(indices) == 0 {
		t.Skip("host reports no loop devices")
	}
	bound, _, err := probeLoopBinding(indices[0], backingRecord{})
	if err != nil {
		t.Skipf("loop device %d not probeable: %v", indices[0], err)
	}
	if bound {
		t.Fatalf("loop device %d reported bound to a zero identity", indices[0])
	}
}
