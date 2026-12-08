//go:build linux

package observerview

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
	"github.com/ShortCipher5/garm-capacity-controller/internal/supervisorsender"
	"golang.org/x/sys/unix"
)

const (
	heldMonitorQueryV1         = byte(1)
	heldMonitorReplySize       = 9
	heldMonitorExecutableLimit = 64 << 20
)

// HeldMonitorPeerGrant is supplied by an independently commissioned owner
// at startup, never reconstructed from the query, socket path or dashboard.
// Process is that launch instance's held pidfd. Executable is its reviewed
// protected executable FD and byte pin; this does not measure dependencies or
// fence transient exec. The commissioning boundary must separately control
// runtime/exec, descriptor custody, and the sole recipient of any reply.
type HeldMonitorPeerGrant struct {
	Process, Executable *os.File
	Sender              supervisorsender.Sender
	ExecutableSHA256    [sha256.Size]byte
	Enrollment          enrolledmonitoring.OptIn
	Generation          uint64
}

// HeldMonitorPeerQuery is an unmounted, one-packet read adapter. It never
// opens a listener, sends a packet, finds an owner by metadata, or samples.
type HeldMonitorPeerQuery struct{ state *heldMonitorPeerState }
type heldMonitorPeerState struct {
	mu                  sync.RWMutex
	owner               context.Context
	revoke              context.CancelFunc
	poller              *PressurePoller
	grant               HeldMonitorPeerGrant
	process, executable *os.File
	binary              unix.Stat_t
}

func NewHeldMonitorPeerQuery(owner context.Context, poller *PressurePoller, grant HeldMonitorPeerGrant) (*HeldMonitorPeerQuery, error) {
	return newHeldMonitorPeerQuery(owner, poller, grant, 0)
}

// artifactOwner is zero in production. Synthetic exercises can bind their
// real test executable without writing a root-owned installed file.
func newHeldMonitorPeerQuery(owner context.Context, poller *PressurePoller, grant HeldMonitorPeerGrant, artifactOwner uint32) (*HeldMonitorPeerQuery, error) {
	if !observerlease.Live(owner) || poller == nil || poller.pressurePollState == nil || poller.source == nil ||
		poller.source.config != grant.Enrollment || !grant.Enrollment.Enabled || grant.Generation == 0 ||
		grant.Sender.PID <= 1 || grant.ExecutableSHA256 == ([sha256.Size]byte{}) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	process := dupHeldMonitorFile(grant.Process)
	executable := dupHeldMonitorFile(grant.Executable)
	authority, revoke := context.WithCancel(owner)
	q := &HeldMonitorPeerQuery{state: &heldMonitorPeerState{
		owner: authority, revoke: revoke, poller: poller, grant: grant, process: process, executable: executable,
	}}
	q.state.grant.Process, q.state.grant.Executable = nil, nil
	ok := false
	defer func() {
		if !ok {
			_ = q.Close()
		}
	}()
	if process == nil || executable == nil || !heldMonitorProcCurrent() ||
		unix.Fstat(int(executable.Fd()), &q.state.binary) != nil ||
		!heldMonitorExecutable(q.state.binary, artifactOwner) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(executable, 0, q.state.binary.Size))
	var current unix.Stat_t
	if err != nil || n != q.state.binary.Size || [sha256.Size]byte(hash.Sum(nil)) != grant.ExecutableSHA256 ||
		unix.Fstat(int(executable.Fd()), &current) != nil || !sameHeldMonitorExecutable(current, q.state.binary) ||
		!q.state.matchesProcess() || !observerlease.Live(owner) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	ok = true
	return q, nil
}

func dupHeldMonitorFile(src *os.File) *os.File {
	if src == nil {
		return nil
	}
	raw, err := src.SyscallConn()
	if err != nil {
		return nil
	}
	fd := -1
	var callErr error
	if err = raw.Control(func(handle uintptr) { fd, callErr = unix.FcntlInt(handle, unix.F_DUPFD_CLOEXEC, 0) }); err != nil || callErr != nil || fd < 0 {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return nil
	}
	return os.NewFile(uintptr(fd), "held-monitor-pin")
}

func (q *HeldMonitorPeerQuery) Close() error {
	if q == nil || q.state == nil {
		return nil
	}
	s := q.state
	s.revoke()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, fd := range []*os.File{s.process, s.executable} {
		if fd != nil {
			_ = fd.Close()
		}
	}
	s.process, s.executable = nil, nil
	return nil
}

// Receive expects an exclusively owned, already connected seqpacket whose
// receiver options were prepared by supervisorsender.PrepareEndpoint BEFORE
// any request. It consumes at most one exact one-byte request. Unsupported
// or missing kernel per-message identity never falls back to SO_PEERCRED.
// The 100 ms context is a reply-validity cutoff, not hard mutex latency.
func (q *HeldMonitorPeerQuery) Receive(ctx context.Context, endpoint *os.File) ([heldMonitorReplySize]byte, error) {
	var empty [heldMonitorReplySize]byte
	deny := func() ([heldMonitorReplySize]byte, error) { return empty, enrolledmonitoring.ErrUnavailable }
	if q == nil || q.state == nil || !observerlease.Live(ctx) {
		return deny()
	}
	s := q.state
	ctx, cancel := context.WithTimeout(ctx, heldMonitorReadBudget)
	defer cancel()
	stop := context.AfterFunc(s.owner, cancel)
	defer stop()
	deadline, _ := ctx.Deadline()
	live := func() bool {
		return time.Now().Before(deadline) && observerlease.Live(ctx) && observerlease.Live(s.owner)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !live() || !s.matchesProcess() {
		return deny()
	}
	observation, err := supervisorsender.Observe(ctx, endpoint, 1)
	if err != nil {
		return deny()
	}
	defer observation.Close()
	sender, body, ok := observation.Snapshot()
	if !ok || sender != s.grant.Sender || len(body) != 1 || body[0] != heldMonitorQueryV1 ||
		!live() || !s.matchesProcess() {
		return deny()
	}
	// The independently held pidfd is still live, so its PID cannot have
	// been reused as the kernel's packet sender. No connect-time credential
	// or caller-chosen scope is consulted.
	at, err := s.poller.CurrentHeldMonitorObservation(ctx, s.grant.Enrollment, s.grant.Generation)
	if err != nil || at.UnixNano() <= 0 || !s.matchesProcess() || !live() {
		return deny()
	}
	empty[0] = heldMonitorQueryV1
	binary.BigEndian.PutUint64(empty[1:], uint64(at.UnixNano()))
	return empty, nil
}

// ParseHeldMonitorPeerReply accepts no extensible/auth-bearing fields. A
// future commissioned caller still has to authenticate the response channel.
func ParseHeldMonitorPeerReply(raw []byte, now time.Time) (time.Time, error) {
	fail := func() (time.Time, error) { return time.Time{}, enrolledmonitoring.ErrUnavailable }
	if len(raw) != heldMonitorReplySize || raw[0] != heldMonitorQueryV1 || now.IsZero() {
		return fail()
	}
	ns := int64(binary.BigEndian.Uint64(raw[1:]))
	if ns <= 0 {
		return fail()
	}
	at := time.Unix(0, ns).UTC()
	if at.After(now) || now.Sub(at) >= staleAfter {
		return fail()
	}
	return at, nil
}

func heldMonitorProcCurrent() bool {
	var fs unix.Statfs_t
	self, err := os.Readlink("/proc/self")
	return err == nil && self == strconv.Itoa(os.Getpid()) && unix.Statfs("/proc", &fs) == nil && fs.Type == unix.PROC_SUPER_MAGIC
}

func (s *heldMonitorPeerState) matchesProcess() bool {
	if s.process == nil || s.executable == nil || !heldMonitorProcCurrent() {
		return false
	}
	fd := int(s.process.Fd())
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	live := func() bool { n, e := unix.Poll(poll, 0); return e == nil && n == 0 && poll[0].Revents == 0 }
	if !live() {
		return false
	}
	num := strconv.Itoa(fd)
	link, err := os.Readlink("/proc/self/fd/" + num)
	if err != nil || link != "anon_inode:[pidfd]" {
		return false
	}
	fdinfo, err := os.Open("/proc/self/fdinfo/" + num)
	if err != nil {
		return false
	}
	defer fdinfo.Close()
	raw, err := io.ReadAll(io.LimitReader(fdinfo, 513))
	if err != nil || len(raw) > 512 {
		return false
	}
	pid := strconv.Itoa(int(s.grant.Sender.PID))
	hits := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if tail, found := strings.CutPrefix(line, "Pid:"); found {
			if strings.TrimSpace(tail) != pid {
				return false
			}
			hits++
		}
	}
	var running, pinned unix.Stat_t
	return hits == 1 && unix.Stat("/proc/"+pid+"/exe", &running) == nil &&
		unix.Fstat(int(s.executable.Fd()), &pinned) == nil &&
		sameHeldMonitorExecutable(running, s.binary) && sameHeldMonitorExecutable(pinned, s.binary) && live()
}

func heldMonitorExecutable(st unix.Stat_t, uid uint32) bool {
	return st.Uid == uid && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&07022 == 0 && st.Mode&0111 != 0 &&
		st.Nlink == 1 && st.Size > 0 && st.Size <= heldMonitorExecutableLimit
}

func sameHeldMonitorExecutable(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink &&
		a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
