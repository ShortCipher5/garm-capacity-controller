//go:build linux

package dircustody

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCommissionMountProbeAtPinsRootAndHoldsOnSymlink(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "preserved")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(root, "symlink")); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	local := defaultOnboardingProbe()
	p := commissionMountProbeAt(local, fd)
	for from, to := range map[string]string{"/": root, "/preserved": dir} {
		snap, err := p.StatMount(from)
		host, hostErr := local.StatMount(to)
		host.Path = from
		if err != nil || hostErr != nil || !snap.Exists || snap.MountID == 0 || snap != host {
			t.Fatalf("snapshot at %s: %+v (%v); host: %+v (%v)", from, snap, err, host, hostErr)
		}
	}
	if s, err := p.StatMount("/absent"); err != nil || s.Exists {
		t.Fatalf("expected positive absent observation: %+v (%v)", s, err)
	}
	for _, path := range []string{"/symlink", "/../preserved", "preserved"} {
		if _, err := p.StatMount(path); err == nil {
			t.Errorf("unexpected mount observation for %q", path)
		}
		if _, ok := p.StatDevice(path); ok {
			t.Errorf("unexpected device observation for %q", path)
		}
		if _, ok := p.CheckExt4RW(path); ok {
			t.Errorf("unexpected headroom for %q", path)
		}
	}
}
