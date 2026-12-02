//go:build linux && garm_disposable_qualification

package nativecapsule

import (
	"context"
	"errors"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOriginalDaemonKernelJoinRefusesAbsentRetainedBirth(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, r := range []*Running{nil, {}, {staged: &Staged{}}} {
		got, err := r.observeOriginalDaemonKernel(ctx)
		if got != (daemonKernelIdentity{}) || err != ErrCapsule {
			t.Fatalf("missing original exposed identity: %#v, %v", got, err)
		}
	}
	cancel()
	if got, err := (&Running{}).observeOriginalDaemonKernel(ctx); got != (daemonKernelIdentity{}) || err != ErrCapsule {
		t.Fatalf("canceled observation exposed identity: %#v, %v", got, err)
	}
	if heldDaemonCgroupMembership(-1, -1, os.Getpid()) || heldDaemonCgroupMembership(0, 0, 0) {
		t.Fatal("missing cgroup descriptor or PID accepted")
	}
}

func TestDaemonCgroupMembershipReadsSelfFromRealKernel(t *testing.T) {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Skipf("current process cgroup is not readable: %v", err)
	}
	self := ""
	for _, line := range strings.Split(string(raw), "\n") {
		if s, ok := strings.CutPrefix(line, "0::"); ok {
			self = s
			break
		}
	}
	if !strings.HasPrefix(self, "/") || self != path.Clean(self) {
		t.Skip("current process has no usable unified cgroup path")
	}
	rel := "." + self
	current, err := openCgroup(rel)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
		t.Skipf("sandbox does not expose read-only cgroup2: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(current)
	if _, ok := readDaemonCgroupIdentity(current); !ok {
		t.Skip("current process cgroup directory is not on cgroup2")
	}
	procs, err := readCgroupAt(current, "cgroup.procs")
	if err != nil {
		t.Skipf("current cgroup membership is unavailable: %v", err)
	}
	if !guestHasPID(procs, os.Getpid()) {
		t.Skip("cgroup.procs is not visible in this test process's PID namespace")
	}
	other, err := openCgroup(rel)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(other)
	if !heldDaemonCgroupMembership(current, other, os.Getpid()) {
		t.Fatal("independently held descriptors for this real cgroup did not prove self membership")
	}
	if heldDaemonCgroupMembership(current, other, -1) {
		t.Fatal("invalid PID passed a real descriptor read")
	}
	proc, err := unix.Open("/proc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(proc)
	if heldDaemonCgroupMembership(current, proc, os.Getpid()) {
		t.Fatal("a non-cgroup replacement descriptor passed")
	}
}

func TestDaemonKernelEpochReadbackBracketsRealSelfPIDFD(t *testing.T) {
	pid := os.Getpid()
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		t.Skipf("sandbox does not expose PIDFD readback: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if !daemonProcUsesSupervisorPIDNamespace() || !pidLive(fd) {
		t.Fatal("original self PIDFD is not live")
	}
	boot, ticks, err := counterGuestEpoch(pid)
	if err != nil || boot == "" || ticks == 0 {
		t.Fatalf("current process epoch readback failed: %v", err)
	}
	after, start, err := counterGuestEpoch(pid)
	if err != nil || boot != after || ticks != start || !pidLive(fd) {
		t.Fatalf("current process epoch did not match across held PIDFD: %v", err)
	}
}
