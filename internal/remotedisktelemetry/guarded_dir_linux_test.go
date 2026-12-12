package remotedisktelemetry

import (
	"math"
	"os"
	"path/filepath"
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

func TestGuardedDirPathRefusesSymlinkAndHardlink(t *testing.T) {
	dir := t.TempDir()
	realParent := filepath.Join(dir, "real")
	if err := os.Mkdir(realParent, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(realParent, "backing")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(realParent, alias); err != nil {
		t.Fatal(err)
	}
	if file, err := readGuardedDirPath(filepath.Join(alias, "backing"), unix.O_RDONLY); err == nil {
		file.Close()
		t.Fatal("accepted a symlinked parent")
	}
	path, err := readGuardedDirPath(target, unix.O_PATH)
	if err != nil {
		t.Fatalf("open exact backing path handle: %v", err)
	}
	path.Close()
	file, err := readGuardedDirPath(target, unix.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	fd := int(file.Fd())
	backingMatches := func() bool {
		t.Helper()
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			t.Fatal(err)
		}
		// Keep the actual link count while emulating the commissioned uid in
		// a normal unprivileged test invocation.
		st.Uid = 0
		return guardedBackingMetadataMatches(st, 0)
	}
	if !backingMatches() {
		t.Fatal("rejected the original private inode")
	}
	if err := os.Link(target, filepath.Join(realParent, "other-link")); err != nil {
		t.Fatal(err)
	}
	if backingMatches() {
		t.Fatal("accepted a multiply linked inode")
	}
}
