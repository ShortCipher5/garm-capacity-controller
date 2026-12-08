package remotedisktelemetry

import (
	"math"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

func TestGuardedDirKernelFactsRejectAliasedMountAndReboundLoop(t *testing.T) {
	review := localReview{scope: hostinventory.DirFilesystemScope{DeviceMajor: 7, DeviceMinor: 9}, privateMountRoot: true}
	for _, tc := range []struct {
		line    string
		allowed bool
	}{
		{"1 2 7:9 / /scope rw - ext4 /dev/loop9 rw\n", true},
		{"1 2 7:9 / /scope rw shared:1 - ext4 /dev/loop9 rw\n", false},
		{"1 2 7:9 /other /scope rw - ext4 /dev/loop9 rw\n", false},
		{"1 2 7:10 / /scope rw - ext4 /dev/loop10 rw\n", false},
	} {
		if localMountInfoCrosswalk([]byte(tc.line), 1, review) != tc.allowed {
			t.Fatalf("unexpected mount result for %q", tc.line)
		}
	}
	a := nativeidentity.DirAllocation{LoopIndex: 9, DiskSequence: 33, BackingFile: nativeidentity.DirMount{Inode: 82, DeviceMajor: 253}}
	info := unix.LoopInfo64{Number: 9, Inode: 82, Device: unix.Mkdev(253, 0)}
	if !guardedLoopMatches(a, &info, 33) || guardedLoopMatches(a, &info, 34) {
		t.Fatal("wrong disk-sequence result")
	}
	for _, flag := range []uint32{unix.LO_FLAGS_AUTOCLEAR, unix.LO_FLAGS_PARTSCAN, unix.LO_FLAGS_READ_ONLY} {
		info.Flags = flag
		if guardedLoopMatches(a, &info, 33) {
			t.Fatalf("unsafe loop mode %d accepted", flag)
		}
	}
}

func TestGuardedDirAvailableUsesOnlyAllocatableBlocks(t *testing.T) {
	fs := unix.Statfs_t{Type: unix.EXT4_SUPER_MAGIC, Frsize: 4096, Blocks: 100, Bfree: 80, Bavail: 2}
	if bytes, ok := guardedDirAvailable(fs); !ok || bytes != 8192 {
		t.Fatalf("wrong filesystem headroom: %d, %v", bytes, ok)
	}
	fs.Bavail = 0
	if bytes, ok := guardedDirAvailable(fs); !ok || bytes != 0 {
		t.Fatalf("zero must remain an observation: %d, %v", bytes, ok)
	}
	fs.Bavail, fs.Bfree, fs.Blocks = math.MaxUint64, math.MaxUint64, math.MaxUint64
	if _, ok := guardedDirAvailable(fs); ok {
		t.Fatal("overflow accepted")
	}
}
