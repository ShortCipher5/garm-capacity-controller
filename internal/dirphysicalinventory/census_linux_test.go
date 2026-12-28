//go:build linux

package dirphysicalinventory

import (
	"context"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Runs only on the disposable guest in the release harness. The two samples
// use the production process, fd, cgroup, sysfs loop and mountinfo readers.
func TestLinuxInventoryKernelReadback(t *testing.T) {
	if os.Getenv("GARM_TEST_PHYSICAL_INVENTORY_KERNEL") != "1" {
		t.Skip("requires isolated Linux 6.12 dedicated guest")
	}
	ctx := context.Background()
	rules, err := DiscoverServices(ctx)
	if err != nil {
		t.Fatal("discover clean guest", err)
	}
	if len(rules) == 0 {
		t.Fatal("no observed original service")
	}
	if _, err = hostProcesses(ctx, nil, rules); err != nil {
		t.Fatal("re-read enrolled guest", err)
	}
	altered := append([]ProcessPolicy(nil), rules...)
	altered[0].SHA256 = strings.Repeat("e", 64)
	if _, err = hostProcesses(ctx, nil, altered); err == nil {
		t.Fatal("changed service accepted")
	}
	root := t.TempDir()
	back := map[string]bool{root: true}
	if err := (Route{}).verifyStorageCensus(ctx, nil, back, map[string]bool{root: false}); err != nil {
		t.Fatal("cold media census", err)
	}
	if err := os.WriteFile(filepath.Join(root, "unexpected.img"), []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (Route{}).verifyStorageCensus(ctx, nil, back, map[string]bool{root: false}); err == nil {
		t.Fatal("foreign backing reported idle")
	}
}

func TestExactProcessAndCapsuleScope(t *testing.T) {
	slice := "/garmcapsulea.slice"
	original := process{pid: 10, uid: 100000, cgroup: slice + "/original.scope/init.scope", exe: "/usr/libexec/incus/incusd"}
	procs := map[int]process{10: original, 11: {pid: 11, uid: 100001, cgroup: slice + "/original.scope/guest", exe: "/bin/sleep"}}
	got, live, err := originalDaemon(slice, procs)
	if err != nil || !live || got != original {
		t.Fatal(got, live, err)
	}
	procs[12] = process{pid: 12, cgroup: slice + "/foreign.scope", exe: "/bin/sleep"}
	if _, _, err := originalDaemon(slice, procs); err == nil {
		t.Fatal("foreign scope accepted")
	}
	delete(procs, 12)
	delete(procs, 10)
	if _, _, err := originalDaemon(slice, procs); err == nil {
		t.Fatal("orphaned guest accepted")
	}
	if _, live, err := originalDaemon(slice, nil); err != nil || live {
		t.Fatal("empty slice misclassified")
	}
}

func TestInventoryPolicyAndKVMDescriptors(t *testing.T) {
	policy := ProcessPolicy{Cgroup: "/system.slice/approved.service", Executable: "/usr/libexec/svc", SHA256: strings.Repeat("a", 64)}
	if CheckServices([]ProcessPolicy{policy}) != nil {
		t.Fatal("reviewed service rejected")
	}
	for _, bad := range [][]ProcessPolicy{nil, {policy, policy}, {{Cgroup: "/", Executable: "/bin/sh", SHA256: policy.SHA256}}} {
		if CheckServices(bad) == nil {
			t.Fatal("ambiguous host policy admitted")
		}
	}
	fds := t.TempDir()
	if err := os.Symlink("anon_inode:kvm-vm", filepath.Join(fds, "14")); err != nil {
		t.Fatal(err)
	}
	if err := noVirtualMachineFD(fds); err == nil {
		t.Fatal("foreign virtual machine admitted")
	}
}

func TestWithdrawnInventoryRequiresSameNativeAndPhysicalOriginal(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	a := nativeidentity.DirAllocation{
		Version: nativeidentity.DirAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend, ID: h("a"), RequestKey: h("b"),
		RepositoryID: "11111111-1111-4111-8111-111111111111", GroupID: "22222222-2222-4222-8222-222222222222",
		GARMPoolID: "33333333-3333-4333-8333-333333333333", Controller: "controller", Host: "host", NativeProject: "private", NativePool: "isolated",
		NativeServerKey: h("c"), NativeOrigin: h("d"), NativeScope: h("e"), DomainID: h("f"), PolicyDigest: h("6"),
		OwnerIncarnation: h("1"), OwnerScopeSHA256: h("2"), BootID: "44444444-4444-4444-8444-444444444444",
		KernelRelease: "6.12.1-fixture", MountNamespaceInode: 1,
		BackingDirectory: nativeidentity.DirMount{MountID: 19, Inode: 80, DeviceMajor: 253},
		BackingFile:      nativeidentity.DirMount{MountID: 19, Inode: 82, DeviceMajor: 253},
		SourceDirectory:  nativeidentity.DirMount{MountID: 20, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		FilesystemUUID:   "55555555-5555-4555-8555-555555555555", LoopIndex: 9, DiskSequence: 33, AllocatedBytes: 1 << 30,
	}
	a.Version = nativeidentity.DirStagedAllocationVersion
	a.RequestKey = a.ID
	if !a.Valid() {
		t.Fatal("invalid test allocation")
	}
	e := dircustody.HostGenerationEvidence{Result: dircustody.AllocationResult{Allocation: a, ExclusionPolicySHA256: h("a")}}
	op := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	status := dircustody.StatusReport{State: "retired_published", Host: a.Host, BootID: a.BootID, OwnerIncarnation: a.OwnerIncarnation, LoopIndex: a.LoopIndex, DiskSequence: a.DiskSequence, PolicySHA256: h("a"), AllocationSHA256: a.Digest(), WithdrawnProcessRecord: h("1"), WithdrawnOriginal: h("2"), WithdrawnDeleteClaim: h("3"), WithdrawnDeleteID: op, LastOperation: "retire:" + op, TerminalCheckpoint: &writeranchor.Head{Epoch: 2, CheckpointSHA256: h("4")}}
	got, err := withdrawnOriginal(e, h("1"), status)
	if err != nil || got.State != "withdrawn" || got.DeleteID != op || got.Allocation != a || got.OriginalSHA256 != h("2") {
		t.Fatal(got, err)
	}
	for _, mutate := range []func(*dircustody.StatusReport){func(s *dircustody.StatusReport) { s.TerminalCheckpoint = nil }, func(s *dircustody.StatusReport) { s.WithdrawnProcessRecord = h("9") }, func(s *dircustody.StatusReport) { s.State = "held" }, func(s *dircustody.StatusReport) { s.AllocationSHA256 = h("8") }, func(s *dircustody.StatusReport) { s.LastOperation = "retire:other" }} {
		bad := status
		mutate(&bad)
		if _, err := withdrawnOriginal(e, h("1"), bad); err == nil {
			t.Fatal("accepted conflicting native/physical state")
		}
	}
}

// Exercise the actual proc dirfd/pidfd join at the previously failing
// boundary, with a child that exits after enumeration and before its read.
func TestInventoryProcessExitDuringRead(t *testing.T) {
	if os.Getenv("GARM_CENSUS_EXIT_HELPER") == "1" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(executable, "-test.run=^TestInventoryProcessExitDuringRead$")
	child.Env = append(os.Environ(), "GARM_CENSUS_EXIT_HELPER=1")
	pipe, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pipe.Close()
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	})
	info, err := inspectOriginalPID(child.Process.Pid, func(base string) error {
		pipe.Close()
		if err := child.Wait(); err != nil {
			t.Fatal(err)
		}
		_, err := os.Stat(base + "/status")
		if err == nil {
			t.Fatal("proc fd rebound after original exit")
		}
		return err
	})
	if err != nil || info == nil {
		t.Fatal("positively exited original held", info, err)
	}
	_, err = inspectOriginalPID(os.Getpid(), func(base string) error { _, err := os.Stat(base + "/absent-field"); return err })
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("incomplete read of still-live original was not held: %v", err)
	}
	self, err := os.Stat("/proc/self")
	if err != nil {
		t.Fatal(err)
	}
	if sameInspectedPID(info, self) || sameInspectedPID(nil, self) {
		t.Fatal("unseen or different original accepted")
	}
}
