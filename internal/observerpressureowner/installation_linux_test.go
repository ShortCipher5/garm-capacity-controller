//go:build linux

package observerpressureowner

import (
	"context"
	"os"
	"path/filepath"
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
		return OpenInstallation(dir, info.Dev, info.Ino, epoch, digest, digest, WriterPin{digest, digest, 9})
	}
	one, err := open(1)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := open(1); err == nil {
		other.Close()
		t.Fatal("duplicate live supervisor")
	}
	witnessDir, err := os.MkdirTemp("", "garm-collector-uid-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(witnessDir)
	if err := os.Chown(witnessDir, CollectorUID, CollectorUID); err != nil {
		t.Fatal(err)
	}
	witness := filepath.Join(witnessDir, "identity")
	child, err := one.Start([]byte("fixture"), "-test.run=^TestInstalledPressureChildExits$", "--", "collector-test", witness)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-child.Exited():
	case <-time.After(5 * time.Second):
		t.Fatal("original child did not exit")
	}
	if evidence, err := os.ReadFile(witness); err != nil || string(evidence) != "dedicated identity" {
		t.Fatalf("launcher did not prove the child credential drop: %q %v", evidence, err)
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
	if two.PreviousWriter() != (WriterPin{digest, digest, 9}) {
		t.Fatal("replacement did not retain exact prior writer lineage")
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

func TestInstalledPressureChildExits(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "collector-test" {
		return
	}
	ruid, euid, suid := unix.Getresuid()
	rgid, egid, sgid := unix.Getresgid()
	groups, err := os.Getgroups()
	if ruid != CollectorUID || euid != CollectorUID || suid != CollectorUID ||
		rgid != CollectorUID || egid != CollectorUID || sgid != CollectorUID || err != nil || len(groups) != 0 {
		t.Fatal("collector did not drop the supervisor identity")
	}
	if err := VerifyInheritedSupervisor(5); err != nil {
		t.Fatal("collector did not authenticate the actual root supervisor", err)
	}
	if err := os.WriteFile(os.Args[len(os.Args)-1], []byte("dedicated identity"), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestManagedSiteOwnerStaysExclusiveAfterCutoverLockExits(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root is required for the managed-site lock")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	open := func() *Installation {
		i, err := LockSiteReplacement(dir, st.Dev, st.Ino, 1)
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	first := open()
	owner, err := first.ClaimManagedOwner()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second := open()
	defer second.Close()
	if !second.ManagedOwnerPresent() {
		t.Fatal("active assignment owner lost its independent lock")
	}
	if duplicate, err := second.ClaimManagedOwner(); err == nil {
		duplicate.Close()
		t.Fatal("another process could acquire managed assignment authority")
	}
}
