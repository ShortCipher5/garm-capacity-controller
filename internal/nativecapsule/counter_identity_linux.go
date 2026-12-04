//go:build linux

package nativecapsule

import (
	"context"
	"fmt"
	"io"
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
	procRoot   *os.File
	procKey    counterGroupKey
	revoked    bool // guarded by guest.mu, as are the original descriptors
}

type counterGroupKey struct{ dev, ino uint64 }

// ObserveCounterIdentity derives metadata from the existing guest handle and
// a borrowed procfs root. Before supplying it, production startup must
// independently verify that the root is on the same host and exposes the same
// numeric PID namespace/view used by the retained guest-discovery identity.
// Procfs magic and a matching boot ID alone prove neither relationship. The
// caller must preserve the reviewed root until custody ends. This method never
// falls back to the process's ambient /proc or to a caller-supplied path.
func (g GuestKernel) ObserveCounterIdentity(ctx context.Context, procRoot *os.File) (CounterIdentity, error) {
	if g.state == nil || ctx == nil || ctx.Err() != nil || procRoot == nil {
		return CounterIdentity{}, ErrCapsule
	}
	s := g.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.closed || s.owner == nil || s.owner.CheckScope(ctx) != nil || ctx.Err() != nil {
		return CounterIdentity{}, ErrCapsule
	}
	procKey, procOK := counterProcKey(procRoot)
	key, ok := counterGuestGroup(ctx, s)
	if !ok || !procOK {
		return CounterIdentity{}, ErrCapsule
	}
	boot, ticks, err := counterGuestEpoch(ctx, procRoot, procKey, s.pid)
	after, current := counterGuestGroup(ctx, s)
	if err != nil || !current || after != key || ctx.Err() != nil {
		return CounterIdentity{}, ErrCapsule
	}
	return CounterIdentity{&counterIdentityState{guest: s, boot: boot, startTicks: ticks, group: key, procRoot: procRoot, procKey: procKey}}, nil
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
// the duplicate open does not extend the guest or owner's lease. An O_RDONLY
// directory fd is not a sandbox: it doesn't remove the caller's independent
// ability to write children. No untrusted process should receive it.
func (c CounterIdentity) OpenWorkload(ctx context.Context) (int, *os.File, error) {
	if c.state == nil || c.state.guest == nil || ctx == nil || ctx.Err() != nil {
		return 0, nil, ErrCapsule
	}
	s := c.state.guest
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || !c.state.currentLocked(ctx) || ctx.Err() != nil {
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
	if !c.state.currentLocked(ctx) || ctx.Err() != nil {
		_ = unix.Close(fd)
		return 0, nil, ErrCapsule
	}
	return s.pid, os.NewFile(uintptr(fd), "retained-workload-cgroup"), nil
}

// Current revalidates local kernel custody only, without I/O to Incus, GitHub,
// or GARM. These synchronous bounded local reads cannot be forcibly canceled.
// An owner must independently bind its allocation/assignment lease;
// the first observed loss of local custody permanently invalidates this handle.
func (c CounterIdentity) Current() bool {
	if c.state == nil || c.state.guest == nil {
		return false
	}
	c.state.guest.mu.Lock()
	defer c.state.guest.mu.Unlock()
	return c.state.currentLocked(context.Background())
}

func (c *counterIdentityState) currentLocked(ctx context.Context) bool {
	if c.revoked || ctx.Err() != nil {
		return false
	}
	key, ok := counterGuestGroup(ctx, c.guest)
	if !ok || key != c.group {
		if ctx.Err() == nil {
			c.revoked = true
		}
		return false
	}
	boot, ticks, err := counterGuestEpoch(ctx, c.procRoot, c.procKey, c.guest.pid)
	after, current := counterGuestGroup(ctx, c.guest)
	if err != nil || boot != c.boot || ticks != c.startTicks || !current || after != c.group {
		if ctx.Err() == nil {
			c.revoked = true
		}
		return false
	}
	return ctx.Err() == nil
}

func readCounterGroupKey(fd int) (counterGroupKey, bool) {
	return readCounterDirectoryKey(fd, unix.CGROUP2_SUPER_MAGIC)
}

func readCounterDirectoryKey(fd int, magic int64) (counterGroupKey, bool) {
	if fd < 0 {
		return counterGroupKey{}, false
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	var fs unix.Statfs_t
	var st unix.Stat_t
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_PATH != 0 ||
		unix.Fstatfs(fd, &fs) != nil || int64(fs.Type) != magic ||
		unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Nlink == 0 || st.Ino == 0 {
		return counterGroupKey{}, false
	}
	return counterGroupKey{dev: uint64(st.Dev), ino: st.Ino}, true
}

func counterProcKey(root *os.File) (counterGroupKey, bool) {
	if root == nil {
		return counterGroupKey{}, false
	}
	conn, err := root.SyscallConn()
	if err != nil {
		return counterGroupKey{}, false
	}
	var key counterGroupKey
	var valid bool
	err = conn.Control(func(fd uintptr) { key, valid = readCounterDirectoryKey(int(fd), unix.PROC_SUPER_MAGIC) })
	return key, err == nil && valid
}

func counterGuestGroup(ctx context.Context, s *guestKernel) (counterGroupKey, bool) {
	if ctx.Err() != nil || s.closed || s.owner == nil || s.pid <= 1 || s.pidfd < 0 || !pidLive(s.pidfd) {
		return counterGroupKey{}, false
	}
	key, ok := readCounterGroupKey(s.cgroup)
	if !ok {
		return counterGroupKey{}, false
	}
	procs, err := readCounterFixedFile(ctx, s.cgroup, key, unix.CGROUP2_SUPER_MAGIC, "cgroup.procs", 4096)
	after, current := readCounterGroupKey(s.cgroup)
	return key, err == nil && current && after == key && guestHasPID(procs, s.pid) && pidLive(s.pidfd) && ctx.Err() == nil
}

func counterGuestEpoch(ctx context.Context, root *os.File, key counterGroupKey, pid int) (string, uint64, error) {
	if ctx.Err() != nil || root == nil || pid <= 1 {
		return "", 0, ErrCapsule
	}
	conn, err := root.SyscallConn()
	if err != nil {
		return "", 0, ErrCapsule
	}
	var boot, stat []byte
	var readErr error
	err = conn.Control(func(fd uintptr) {
		boot, readErr = readCounterFixedFile(ctx, int(fd), key, unix.PROC_SUPER_MAGIC, "sys/kernel/random/boot_id", 37)
		if readErr == nil {
			stat, readErr = readCounterFixedFile(ctx, int(fd), key, unix.PROC_SUPER_MAGIC, fmt.Sprintf("%d/stat", pid), 65536)
		}
	})
	if err != nil || readErr != nil || ctx.Err() != nil {
		return "", 0, ErrCapsule
	}
	bootID, err := parseCounterBootID(string(boot))
	if err != nil {
		return "", 0, ErrCapsule
	}
	ticks, err := parseCounterProcessStart(pid, string(stat))
	if err != nil {
		return "", 0, ErrCapsule
	}
	return bootID, ticks, nil
}

// This private helper receives only bounded fixed names from the two custody
// readers. No symlink, magic link, or transition to another mount is allowed,
// even to a bind mount of the same device. openat2 absence is refusal. Context
// is checked around local synchronous I/O; it cannot interrupt a blocked
// kernel read. No file is ever opened for write.
func readCounterFixedFile(ctx context.Context, root int, key counterGroupKey, magic int64, fixed string, limit int64) ([]byte, error) {
	before, ok := readCounterDirectoryKey(root, magic)
	if ctx.Err() != nil || !ok || before != key {
		return nil, ErrCapsule
	}
	fd, err := unix.Openat2(root, fixed, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, ErrCapsule
	}
	f := os.NewFile(uintptr(fd), "held-counter-read")
	defer f.Close()
	var st unix.Stat_t
	var fs unix.Statfs_t
	flags, flagErr := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if flagErr != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_PATH != 0 ||
		unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || uint64(st.Dev) != key.dev ||
		unix.Fstatfs(fd, &fs) != nil || int64(fs.Type) != magic || ctx.Err() != nil {
		return nil, ErrCapsule
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	after, valid := readCounterDirectoryKey(root, magic)
	if err != nil || int64(len(raw)) > limit || !valid || after != key || ctx.Err() != nil {
		return nil, ErrCapsule
	}
	return raw, nil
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
