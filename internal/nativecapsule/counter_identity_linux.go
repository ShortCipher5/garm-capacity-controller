//go:build linux

package nativecapsule

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// CounterIdentity is a read-only, process-local witness derived from the
// retained guest init and workload cgroup. It is not evidence of a GARM
// registration, GitHub assignment, or job window.
type CounterIdentity struct {
	guest      *guestKernel
	bootID     string
	startTicks uint64
}

// ObserveCounterIdentity takes an epoch observation from the original guest
// handle. It does not open a cgroup by caller-supplied PID or path.
func (g GuestKernel) ObserveCounterIdentity(ctx context.Context) (CounterIdentity, error) {
	if g.state == nil || ctx == nil {
		return CounterIdentity{}, ErrCapsule
	}
	s := g.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.owner == nil || s.owner.CheckScope(ctx) != nil || !counterGuestLive(s) {
		return CounterIdentity{}, ErrCapsule
	}
	boot, start, err := counterGuestEpoch(s.pid)
	if err != nil || !counterGuestLive(s) || ctx.Err() != nil {
		return CounterIdentity{}, ErrCapsule
	}
	return CounterIdentity{guest: s, bootID: boot, startTicks: start}, nil
}

func (c CounterIdentity) BootID() string     { return c.bootID }
func (c CounterIdentity) StartTicks() uint64 { return c.startTicks }

// OpenWorkload duplicates the retained read-only directory descriptor. The
// integrating caller owns the returned file and must close it after custody
// is revoked or publication has finished. No action may reopen by path.
func (c CounterIdentity) OpenWorkload() (int, *os.File, error) {
	if c.guest == nil {
		return 0, nil, ErrCapsule
	}
	s := c.guest
	s.mu.Lock()
	defer s.mu.Unlock()
	if !c.currentLocked() {
		return 0, nil, ErrCapsule
	}
	fd, err := unix.FcntlInt(uintptr(s.cgroup), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return 0, nil, ErrCapsule
	}
	if !c.currentLocked() {
		_ = unix.Close(fd)
		return 0, nil, ErrCapsule
	}
	return s.pid, os.NewFile(uintptr(fd), "retained-workload-cgroup"), nil
}

// Current proves only that this workload is still alive in the original
// cgroup and boot/process epoch. It performs no network I/O. A verified
// completion/stop witness must be handled separately by the job owner.
func (c CounterIdentity) Current() bool {
	if c.guest == nil {
		return false
	}
	c.guest.mu.Lock()
	defer c.guest.mu.Unlock()
	return c.currentLocked()
}

func (c CounterIdentity) currentLocked() bool {
	s := c.guest
	if !counterGuestLive(s) {
		return false
	}
	boot, start, err := counterGuestEpoch(s.pid)
	return err == nil && boot == c.bootID && start == c.startTicks && counterGuestLive(s)
}

func counterGuestLive(s *guestKernel) bool {
	if s.closed || s.pid <= 1 || s.pidfd < 0 || s.cgroup < 0 || !pidLive(s.pidfd) {
		return false
	}
	var fs unix.Statfs_t
	var st unix.Stat_t
	if unix.Fstatfs(s.cgroup, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC ||
		unix.Fstat(s.cgroup, &st) != nil || st.Nlink == 0 {
		return false
	}
	procs, err := readCgroupAt(s.cgroup, "cgroup.procs")
	return err == nil && guestHasPID(procs, s.pid) && pidLive(s.pidfd)
}

func counterGuestEpoch(pid int) (string, uint64, error) {
	raw, err := guestRead("/proc/sys/kernel/random/boot_id", 64)
	if err != nil {
		return "", 0, ErrCapsule
	}
	boot := strings.TrimSpace(string(raw))
	if len(boot) != 36 {
		return "", 0, ErrCapsule
	}
	for i, b := range []byte(boot) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if b != '-' {
				return "", 0, ErrCapsule
			}
		} else if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return "", 0, ErrCapsule
		}
	}
	stat, err := guestRead(fmt.Sprintf("/proc/%d/stat", pid), 65536)
	if err != nil {
		return "", 0, ErrCapsule
	}
	start, err := counterProcessStart(pid, string(stat))
	if err != nil {
		return "", 0, ErrCapsule
	}
	return boot, start, nil
}

func counterProcessStart(pid int, stat string) (uint64, error) {
	if !strings.HasPrefix(stat, strconv.Itoa(pid)+" (") {
		return 0, ErrCapsule
	}
	end := strings.LastIndexByte(stat, ')')
	if end < len(strconv.Itoa(pid))+2 {
		return 0, ErrCapsule
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 20 || len(fields[0]) != 1 || fields[0] == "Z" || fields[0] == "X" {
		return 0, ErrCapsule
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || ticks == 0 {
		return 0, ErrCapsule
	}
	return ticks, nil
}
