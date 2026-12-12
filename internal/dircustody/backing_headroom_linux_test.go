package dircustody

import (
	"context"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

func TestBackingFitsExactFloor(t *testing.T) {
	fs := unix.Statfs_t{Type: unix.EXT4_SUPER_MAGIC, Frsize: 4096, Bavail: 10}
	if !backingFits(fs, 4096, 9*4096) || backingFits(fs, 4097, 9*4096) ||
		backingFits(fs, math.MaxUint64, 1) || backingFits(fs, 1, math.MaxUint64) {
		t.Fatal("free floor or candidate arithmetic failed")
	}
	for _, invalid := range []unix.Statfs_t{
		{Type: unix.EXT4_SUPER_MAGIC, Frsize: 4096, Bavail: math.MaxUint64},
		{Type: unix.EXT4_SUPER_MAGIC, Frsize: 4096, Bavail: 10, Flags: unix.ST_RDONLY},
		{Type: unix.EXT4_SUPER_MAGIC, Bavail: 10},
		{Frsize: 4096, Bavail: 10},
	} {
		if backingFits(invalid, 1, 1) {
			t.Fatal("unverified backing available")
		}
	}
}

func TestGenerationBackingBoundToOnboarding(t *testing.T) {
	spec := AllocateSpec{Host: "fixture", BackingDirectory: "/data/images"}
	cfg := OnboardingConfig{Host: spec.Host, BackingDirectory: spec.BackingDirectory, MinFreeBytes: 1}
	if !cfg.CoversBacking(spec) {
		t.Fatal("valid backing rejected")
	}
	for _, change := range []func(*OnboardingConfig){
		func(c *OnboardingConfig) { c.Host = "sibling" },
		func(c *OnboardingConfig) { c.BackingDirectory += "/other" },
		func(c *OnboardingConfig) { c.MinFreeBytes = 0 },
	} {
		other := cfg
		change(&other)
		if other.CoversBacking(spec) {
			t.Fatal("uncommissioned backing policy accepted")
		}
	}
}

func TestConcurrentLaneBackingAndReadback(t *testing.T) {
	root := allocTempRoot(t)
	path, digest := mkfsFixture(t, root)
	first := makeAllocSpec(t, root, "first", path, digest)
	second := makeAllocSpec(t, root, "second", path, digest)
	second.ReservationDir = filepath.Join(root, "other-reservation")
	if err := os.Mkdir(second.ReservationDir, 0700); err != nil {
		t.Fatal(err)
	}
	second.GARMPoolID = "55555555-5555-4555-8555-555555555555"
	second.SourceDirectory += "-second"
	second.AllocatedBytes *= 2
	one, two := newFakeWorld(first), newFakeWorld(second)
	other := func(floor uint64) (AllocationResult, error) {
		return allocateStorageWithFloor(t.Context(), second, two.effects(), floor)
	}
	fx := one.effects()
	create := fx.createFile
	fx.createFile = func(ctx context.Context, dir int, name string, size uint64, uuid string, s AllocateSpec) (int, nativeidentity.DirMount, error) {
		// A sibling with a different reservation journal opens the same
		// physical directory while the first lane holds its allocation lock.
		wait, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()
		if _, err := allocateStorageWithFloor(wait, second, two.effects(), 1); !errors.Is(err, ErrHeld) || two.count("create") != 0 {
			t.Fatalf("sibling reached creation under lock: %v", err)
		}
		return create(ctx, dir, name, size, uuid, s)
	}
	a, err := allocateStorageWithFloor(t.Context(), first, fx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other(math.MaxUint64); !errors.Is(err, ErrHeld) || two.count("create") != 0 {
		t.Fatalf("fresh sibling skipped floor check: %v", err)
	}
	if _, err := os.Stat(filepath.Join(second.BackingDirectory, second.BackingFileName)); !os.IsNotExist(err) {
		t.Fatalf("unexpected sibling backing after refusal: %v", err)
	}
	b, err := other(1)
	if err != nil || b.Allocation.ID != second.AllocationID || b.Allocation.BackingFile == a.Allocation.BackingFile {
		t.Fatalf("sibling failed to recover independently: %v", err)
	}
	replayed, err := allocateStorageWithFloor(t.Context(), first, one.effects(), math.MaxUint64)
	if err != nil || replayed.Allocation != a.Allocation || one.count("create") != 1 || two.count("create") != 1 {
		t.Fatalf("committed identity was charged or created again: %v", err)
	}
}

func TestBackingFormatterUsesExactDescriptor(t *testing.T) {
	root := allocTempRoot(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 required for the isolated mkfs fixture")
	}
	path, digest := mkfsSuperblockFixture(t, root)
	spec := makeAllocSpec(t, root, "format", path, digest)
	dir, err := os.Open(spec.BackingDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	const uuid = "66666666-6666-4666-8666-666666666666"
	var original nativeidentity.DirMount
	for i := 0; i < 2; i++ {
		fd, identity, err := prepareBacking(t.Context(), int(dir.Fd()), spec, uuid, productionAllocEffects(), 1)
		if err != nil {
			t.Fatal(err)
		}
		if i > 0 && identity != original {
			t.Fatal("unrecorded backing replaced on resume")
		}
		original = identity
		err = verifyBackingIdentity(fd, backingRecord{BackingFile: identity}, spec.AllocatedBytes, uuid)
		unix.Close(fd)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := prepareBacking(t.Context(), int(dir.Fd()), spec, "77777777-7777-4777-8777-777777777777", productionAllocEffects(), 1); !errors.Is(err, errExists) {
		t.Fatalf("adopted foreign allocation: %v", err)
	}
}
