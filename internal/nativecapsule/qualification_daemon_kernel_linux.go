//go:build linux && garm_disposable_qualification

package nativecapsule

import (
	"context"
	"os"
	"strconv"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeboundary"
	"golang.org/x/sys/unix"
)

// daemonKernelIdentity is only a point-in-time observation of this original
// daemon. It is not an enrolled scope, lease, activation, or cleanup authority.
type daemonKernelIdentity struct {
	bootID                string
	startTicks            uint64
	pid                   int
	parent, birth, daemon daemonCgroupIdentity
}

type daemonCgroupIdentity struct{ device, inode uint64 }

func (r *Running) observeOriginalDaemonKernel(ctx context.Context) (daemonKernelIdentity, error) {
	var none daemonKernelIdentity
	if ctx == nil || ctx.Err() != nil || r == nil || r.staged == nil ||
		r.staged.peer == nil || r.staged.partition == nil || !hash(r.BirthID()) ||
		r.staged.peer.BirthID() != r.BirthID() || !r.staged.limits.Valid() {
		return none, ErrCapsule
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return none, ErrCapsule
	}
	s := r.staged
	pid := s.peer.PID()
	// Executable checks the originally held PIDFD, six namespace identities,
	// mapped credentials, pinned ELF and cgroup path. The path is not used
	// as a substitute for the retained-descriptor membership checks below.
	if pid <= 1 || !daemonProcUsesSupervisorPIDNamespace() || !s.peer.Executable(r.nativeSHA) {
		return none, ErrCapsule
	}
	boot, start, err := counterGuestEpoch(pid)
	if err != nil {
		return none, ErrCapsule
	}
	p := s.partition
	p.mu.Lock()
	defer p.mu.Unlock()
	initScope, held := p.groups["init.scope"]
	if p.failed || p.closed || !held || ctx.Err() != nil {
		return none, ErrCapsule
	}
	first, err := s.readOriginalDaemonPartition(ctx, p, initScope, pid)
	if err != nil {
		return none, ErrCapsule
	}
	// Re-open from the same original parent, never by treating the process
	// cgroup string as a trusted directory path or re-adopting a replacement.
	last, err := s.readOriginalDaemonPartition(ctx, p, initScope, pid)
	if err != nil || last != first {
		return none, ErrCapsule
	}
	endBoot, endStart, err := counterGuestEpoch(pid)
	if err != nil || endBoot != boot || endStart != start || !s.peer.Executable(r.nativeSHA) ||
		!daemonProcUsesSupervisorPIDNamespace() || ctx.Err() != nil {
		return none, ErrCapsule
	}
	return daemonKernelIdentity{bootID: boot, startTicks: start, pid: pid, parent: first[0], birth: first[1], daemon: first[2]}, nil
}

// The process IDs in procfs must use the same numbering space as the
// supervisor's SO_PEERCRED and cgroup.procs read. A foreign procfs mounted by
// the host must not be used to identify an unrelated process at the same PID.
func daemonProcUsesSupervisorPIDNamespace() bool {
	var fs unix.Statfs_t
	if unix.Statfs("/proc", &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return false
	}
	self, err := os.Readlink("/proc/self")
	return err == nil && self == strconv.Itoa(os.Getpid())
}

// readOriginalDaemonPartition runs while the original partition lock is held.
// No path component comes from /proc or a caller: the child is the immutable
// managed birth name and the leaf is the fixed stage-owned init.scope.
func (s *Staged) readOriginalDaemonPartition(ctx context.Context, p *birthPartition, initScope, pid int) ([3]daemonCgroupIdentity, error) {
	var none [3]daemonCgroupIdentity
	if ctx.Err() != nil {
		return none, ErrCapsule
	}
	observation, err := nativeboundary.Observe(s.limits.Limits())
	if err != nil || observation.NamespaceInode() != s.limits.NamespaceInode() ||
		observation.RootInode() != s.limits.RootInode() {
		return none, ErrCapsule
	}
	parent, err := unix.Open("/sys/fs/cgroup", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return none, ErrCapsule
	}
	defer unix.Close(parent)
	if s.devices.VerifyHeldQualificationParent(ctx, parent, observation) != nil {
		return none, ErrCapsule
	}
	parentID, ok := readDaemonCgroupIdentity(parent)
	if !ok {
		return none, ErrCapsule
	}
	birth, err := openDaemonCgroupChild(parent, "capsule-"+s.birth.BirthID)
	if err != nil {
		return none, ErrCapsule
	}
	defer unix.Close(birth)
	birthID, ok := readDaemonCgroupIdentity(birth)
	originalBirth, held := readDaemonCgroupIdentity(p.root)
	if !ok || !held || birthID != originalBirth || birthID.inode != p.inodes[""] || birthID.device != parentID.device {
		return none, ErrCapsule
	}
	leaf, err := openDaemonCgroupChild(birth, "init.scope")
	if err != nil {
		return none, ErrCapsule
	}
	defer unix.Close(leaf)
	leafID, ok := readDaemonCgroupIdentity(leaf)
	if !ok || leafID.inode != p.inodes["init.scope"] || leafID.device != parentID.device ||
		partitionLimits(initScope, p.spec.Daemon) != nil ||
		!heldDaemonCgroupMembership(leaf, initScope, pid) || ctx.Err() != nil {
		return none, ErrCapsule
	}
	return [3]daemonCgroupIdentity{parentID, birthID, leafID}, nil
}

func openDaemonCgroupChild(parent int, child string) (int, error) {
	return unix.Openat2(parent, child, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
}

func readDaemonCgroupIdentity(fd int) (daemonCgroupIdentity, bool) {
	var st unix.Stat_t
	var fs unix.Statfs_t
	if fd < 0 || unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR ||
		st.Nlink == 0 || st.Ino == 0 || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return daemonCgroupIdentity{}, false
	}
	return daemonCgroupIdentity{uint64(st.Dev), st.Ino}, true
}

func heldDaemonCgroupMembership(current, original, pid int) bool {
	if pid <= 0 {
		return false
	}
	now, ok := readDaemonCgroupIdentity(current)
	held, originalOK := readDaemonCgroupIdentity(original)
	if !ok || !originalOK || now != held {
		return false
	}
	// Peer.PID comes from the host supervisor's original SO_PEERCRED;
	// cgroup.procs is read here by the same supervisor in its PID namespace.
	// No guest-reported or namespace-relative guest PID can prove membership.
	raw, err := readCgroupAt(original, "cgroup.procs")
	return err == nil && guestHasPID(raw, pid)
}
