//go:build linux

package observerpressureowner

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestInstalledPressureEpochRequiresOriginalReapAndIndependentContinuity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root is required for a protected installation journal")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var info unix.Stat_t
	if err := unix.Stat(dir, &info); err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	open := func(epoch uint64) (*Installation, error) {
		return OpenInstallation(dir, info.Dev, info.Ino, epoch, digest, digest)
	}
	one, err := open(1)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := open(1); err == nil {
		other.Close()
		t.Fatal("duplicate live supervisor")
	}
	child, err := one.Start([]byte("fixture"), "-test.run=^TestInstalledPressureChildExits$")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-child.Exited():
	case <-time.After(5 * time.Second):
		t.Fatal("original child did not exit")
	}
	reap, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := one.Reap(reap); err != nil {
		t.Fatal(err)
	}
	if err := one.Close(); err != nil {
		t.Fatal(err)
	}
	if old, err := open(1); err == nil {
		old.Close()
		t.Fatal("consumed signed epoch replayed")
	}
	two, err := open(2)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a crash after durable consumption and before a reap record.
	if _, err := two.Start([]byte("fixture"), "-test.run=^TestInstalledPressureChildExits$"); err != nil {
		t.Fatal(err)
	}
	if err := two.Close(); err != nil {
		t.Fatal(err)
	}
	if next, err := open(3); err == nil {
		next.Close()
		t.Fatal("ambiguous prior generation allowed replacement")
	}
	if err := os.Remove(dir + "/" + installationName(2, "started")); err != nil {
		t.Fatal(err)
	}
	if next, err := open(3); err == nil {
		next.Close()
		t.Fatal("restored older journal accepted against advanced epoch pin")
	}
}

func TestInstalledPressureChildExits(t *testing.T) {}
