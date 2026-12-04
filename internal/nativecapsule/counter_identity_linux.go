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
// retained guest init and workload cgroup. It proves no original GARM row,
// exact assignment, exclusive job window, or right to publish measurements.
// Copies share revocation. No caller PID or path is ever accepted.
type CounterIdentity struct{ state *counterIdentityState }

type counterIdentityState struct {
	guest      *guestKernel
	boot       string
	startTicks uint64
	group      counterGroupKey
	revoked    bool // guarded by guest.mu, as are the original descriptors
}

type counterGroupKey struct{ dev, ino uint64 }

// ObserveCounterIdentity derives metadata from the existing guest handle. It
// never reopens the workload cgroup or changes the guest lifetime.
func (g GuestKernel) ObserveCounterIdentity(ctx context.Context) (CounterIdentity, error) {
	if g.state == nil || ctx == nil || ctx.Err() != nil {
		return CounterIdentity{}, ErrCapsule
	}
	s := g.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.closed || s.owner == nil || s.owner.CheckScope(ctx) != nil || ctx.Err() != nil {
		return CounterIdentity{}, ErrCapsule
	}
	key, ok := counterGuestGroup(s)
	if !ok {
		return CounterIdentity{}, ErrCapsule
	}
	boot, ticks, err := counterGuestEpoch(s.pid)
	after, current := counterGuestGroup(s)
	if err != nil || !current || after != key || ctx.Err() != nil {
		return CounterIdentity{}, ErrCapsule
	}
	return CounterIdentity{&counterIdentityState{guest: s, boot: boot, startTicks: ticks, group: key}}, nil
}

func (c CounterIdentity) BootID() string {
	if c.state == nil {
		return ""
	}
	return c.state.boot
}

func (c CounterIdentity) StartTicks() uint64 {
	if c.state == nil {
		return 0
	}
	return c.state.startTicks
}

func (c CounterIdentity) CgroupIdentity() (dev, ino uint64) {
	if c.state == nil {
		return 0, 0
	}
	return c.state.group.dev, c.state.group.ino
}

// OpenWorkload duplicates only the retained read-only descriptor. The caller
// owns the duplicate and must close it after use or loss of Current. Keeping
// the duplicate open does not extend either the guest or the owner's lease.
func (c CounterIdentity) OpenWorkload(ctx context.Context) (int, *os.File, error) {
	if c.state == nil || c.state.guest == nil || ctx == nil || ctx.Err() != nil {
		return 0, nil, ErrCapsule
	}
	s := c.state.guest
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || !c.state.currentLocked() || ctx.Err() != nil {
		return 0, nil, ErrCapsule
	}
	fd, err := unix.FcntlInt(uintptr(s.cgroup), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return 0, nil, ErrCapsule
	}
	key, keyOK := readCounterGroupKey(fd)
	if !keyOK || key != c.state.group {
		c.state.revoked = true
		_ = unix.Close(fd)
		return 0, nil, ErrCapsule
	}
	if !c.state.currentLocked() || ctx.Err() != nil {
		_ = unix.Close(fd)
		return 0, nil, ErrCapsule
	}
	return s.pid, os.NewFile(uintptr(fd), "retained-workload-cgroup"), nil
}

// Current revalidates local kernel custody only, without I/O to Incus, GitHub,
// or GARM. An owner must independently bind its allocation/assignment lease;
// the first observed loss of local custody permanently invalidates this handle.
func (c CounterIdentity) Current() bool {
	if c.state == nil || c.state.guest == nil {
		return false
	}
	c.state.guest.mu.Lock()
	defer c.state.guest.mu.Unlock()
	return c.state.currentLocked()
}

func (c *counterIdentityState) currentLocked() bool {
	if c.revoked {
		return false
	}
	key, ok := counterGuestGroup(c.guest)
	if !ok || key != c.group {
		c.revoked = true
		return false
	}
	boot, ticks, err := counterGuestEpoch(c.guest.pid)
	after, current := counterGuestGroup(c.guest)
	if err != nil || boot != c.boot || ticks != c.startTicks || !current || after != c.group {
		c.revoked = true
		return false
	}
	return true
}

func readCounterGroupKey(fd int) (counterGroupKey, bool) {
	if fd < 0 {
		return counterGroupKey{}, false
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	var fs unix.Statfs_t
	var st unix.Stat_t
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_PATH != 0 ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC ||
		unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Nlink == 0 || st.Ino == 0 {
		return counterGroupKey{}, false
	}
	return counterGroupKey{dev: uint64(st.Dev), ino: st.Ino}, true
}

func counterGuestGroup(s *guestKernel) (counterGroupKey, bool) {
	if s.closed || s.owner == nil || s.pid <= 1 || s.pidfd < 0 || !pidLive(s.pidfd) {
		return counterGroupKey{}, false
	}
	key, ok := readCounterGroupKey(s.cgroup)
	if !ok {
		return counterGroupKey{}, false
	}
	procs, err := readCgroupAt(s.cgroup, "cgroup.procs")
	after, current := readCounterGroupKey(s.cgroup)
	return key, err == nil && current && after == key && guestHasPID(procs, s.pid) && pidLive(s.pidfd)
}

func counterGuestEpoch(pid int) (string, uint64, error) {
	raw, err := guestRead("/proc/sys/kernel/random/boot_id", 37)
	if err != nil {
		return "", 0, ErrCapsule
	}
	boot, err := parseCounterBootID(string(raw))
	if err != nil {
		return "", 0, ErrCapsule
	}
	stat, err := guestRead(fmt.Sprintf("/proc/%d/stat", pid), 65536)
	if err != nil {
		return "", 0, ErrCapsule
	}
	ticks, err := parseCounterProcessStart(pid, string(stat))
	if err != nil {
		return "", 0, ErrCapsule
	}
	return boot, ticks, nil
}

func parseCounterBootID(raw string) (string, error) {
	if len(raw) != 37 || raw[36] != '\n' || raw[:36] == "00000000-0000-0000-0000-000000000000" {
		return "", ErrCapsule
	}
	boot := raw[:36]
	for i := range boot {
		b := boot[i]
		switch i {
		case 8, 13, 18, 23:
			if b != '-' {
				return "", ErrCapsule
			}
		default:
			if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
				return "", ErrCapsule
			}
		}
	}
	return boot, nil
}

func parseCounterProcessStart(pid int, stat string) (uint64, error) {
	prefix := strconv.Itoa(pid) + " ("
	if pid <= 1 || !strings.HasPrefix(stat, prefix) {
		return 0, ErrCapsule
	}
	end := strings.LastIndexByte(stat, ')')
	if end < len(prefix) || end+1 >= len(stat) || stat[end+1] != ' ' {
		return 0, ErrCapsule
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 20 || len(fields[0]) != 1 || !strings.ContainsRune("RSDTtWKPI", rune(fields[0][0])) {
		return 0, ErrCapsule
	}
	raw := fields[19]
	ticks, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || ticks == 0 || strconv.FormatUint(ticks, 10) != raw {
		return 0, ErrCapsule
	}
	return ticks, nil
}
