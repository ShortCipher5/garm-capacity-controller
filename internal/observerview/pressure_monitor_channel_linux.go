//go:build linux

package observerview

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
	"github.com/ShortCipher5/garm-capacity-controller/internal/supervisorsender"
	"golang.org/x/sys/unix"
)

func anonymousHeldMonitorEndpoint(file *os.File) bool {
	raw, err := file.SyscallConn()
	if err != nil {
		return false
	}
	var ok bool
	err = raw.Control(func(fd uintptr) {
		kind, kindErr := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		ok = kindErr == nil && kind == unix.SOCK_SEQPACKET &&
			unnamedHeldMonitorAddress(fd, unix.SYS_GETSOCKNAME) &&
			unnamedHeldMonitorAddress(fd, unix.SYS_GETPEERNAME)
	})
	return err == nil && ok
}

// Linux socklen_t is an unsigned 32-bit count. An unnamed sockaddr_un returns
// only its family prefix; an abstract address (even an empty abstract name)
// includes at least the leading NUL in sun_path. x/sys normalizes both forms
// on some versions, so the converted SockaddrUnix.Name is not a proof.
func unnamedHeldMonitorAddress(fd, operation uintptr) bool {
	var address unix.RawSockaddrUnix
	size := uint32(unsafe.Sizeof(address))
	_, _, err := unix.Syscall(operation, fd, uintptr(unsafe.Pointer(&address)), uintptr(unsafe.Pointer(&size)))
	return err == 0 && address.Family == unix.AF_UNIX && size == uint32(unsafe.Offsetof(address.Path))
}

func liveHeldMonitorChannel(ctx context.Context) bool {
	if !observerlease.Live(ctx) {
		return false
	}
	deadline, bounded := ctx.Deadline()
	return !bounded || time.Now().Before(deadline)
}

func sendHeldMonitorPacket(ctx context.Context, endpoint *os.File, packet []byte) bool {
	raw, err := endpoint.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		if !liveHeldMonitorChannel(ctx) {
			return
		}
		n, sendErr := unix.SendmsgN(int(fd), packet, nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
		ok = sendErr == nil && n == len(packet)
	})
	return err == nil && ok && liveHeldMonitorChannel(ctx)
}

// HeldMonitorResponder is a one-use end of a startup-owned socketpair.
// Copies share consumption and shutdown state.
type HeldMonitorResponder struct{ state *heldMonitorResponderState }

type heldMonitorResponderState struct {
	query *HeldMonitorPeerQuery
	fd    *os.File
	used  atomic.Bool
}

// PrepareResponder checks topology before socket options and before any
// traffic, then captures that descriptor. Linux may autobind an abstract
// name on first send; such mutable names are not packet identity.
func (q *HeldMonitorPeerQuery) PrepareResponder(endpoint *os.File) (*HeldMonitorResponder, error) {
	if q == nil || q.state == nil || !observerlease.Live(q.state.owner) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	fd := dupHeldMonitorFile(endpoint)
	if fd == nil {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	if !anonymousHeldMonitorEndpoint(fd) || supervisorsender.PrepareEndpoint(fd) != nil {
		_ = fd.Close()
		return nil, enrolledmonitoring.ErrUnavailable
	}
	return &HeldMonitorResponder{state: &heldMonitorResponderState{query: q, fd: fd}}, nil
}

func (r *HeldMonitorResponder) Close() error {
	if r != nil && r.state != nil {
		r.state.used.Store(true)
		_ = r.state.fd.Close()
	}
	return nil
}

// ReplyOnce uses the already-validated exclusive endpoint. No listener,
// selection by packet, polling, or retry.
func (r *HeldMonitorResponder) ReplyOnce(ctx context.Context) error {
	if r == nil || r.state == nil || !r.state.used.CompareAndSwap(false, true) {
		return enrolledmonitoring.ErrUnavailable
	}
	defer r.Close()
	if !observerlease.Live(ctx) {
		return enrolledmonitoring.ErrUnavailable
	}
	q, fd := r.state.query, r.state.fd
	ctx, cancel := context.WithTimeout(ctx, heldMonitorReadBudget)
	defer cancel()
	s := q.state
	stop := context.AfterFunc(s.owner, cancel)
	defer stop()
	ctx = observerlease.With(ctx, func() bool { return observerlease.Live(s.owner) })
	packet, err := q.Receive(ctx, fd)
	if err != nil {
		return err
	}
	// Re-use the same held observation rather than emit a superseded receipt
	// or fetch another sample when the generation/owner has changed.
	s.mu.RLock()
	defer s.mu.RUnlock()
	at, err := s.poller.CurrentHeldMonitorObservation(ctx, s.grant.Enrollment, s.grant.Generation)
	requested, parseErr := ParseHeldMonitorPeerReply(packet[:], time.Now())
	if err != nil || parseErr != nil || !at.Equal(requested) || !observerlease.Live(s.owner) ||
		!s.matchesProcess() || !sendHeldMonitorPacket(ctx, fd, packet[:]) {
		return enrolledmonitoring.ErrUnavailable
	}
	return nil
}

// HeldMonitorReplyReader consumes exactly one new, startup-owned private
// socketpair. Startup must retain exclusive fd custody, prepare the responder
// before calling ReadOnce, and release its copy of this endpoint. No fixture,
// caller packet or dash state may establish the grant or current callback.
// Runtime confinement against transient exec remains a commissioning duty.
type HeldMonitorReplyReader struct {
	state   *heldMonitorPeerState
	fd      *os.File
	current func(context.Context, enrolledmonitoring.OptIn, uint64) bool
	used    *atomic.Bool
}

// NewHeldMonitorReplyReader pins the expected reply process, not the request
// process. The independently held review callback must validate the same
// exact observer enrollment and generation locally; it must not perform I/O
// outside the supplied context or manufacture a lease from a reply.
func NewHeldMonitorReplyReader(owner context.Context, endpoint *os.File, grant HeldMonitorPeerGrant,
	current func(context.Context, enrolledmonitoring.OptIn, uint64) bool) (*HeldMonitorReplyReader, error) {
	return newHeldMonitorReplyReader(owner, endpoint, grant, current, 0)
}

func newHeldMonitorReplyReader(owner context.Context, endpoint *os.File, grant HeldMonitorPeerGrant,
	current func(context.Context, enrolledmonitoring.OptIn, uint64) bool, artifactOwner uint32) (*HeldMonitorReplyReader, error) {
	if !observerlease.Live(owner) || current == nil || !grant.Enrollment.Enabled || grant.Generation == 0 ||
		grant.Sender.PID <= 1 || grant.ExecutableSHA256 == ([sha256.Size]byte{}) ||
		grant.Enrollment.Observer.Role != enrolledmonitoring.PressureObserverRole ||
		grant.Enrollment.Observer.Mode != enrolledmonitoring.PressureObserverMode {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	ctx, revoke := context.WithCancel(owner)
	reader := &HeldMonitorReplyReader{fd: dupHeldMonitorFile(endpoint), current: current, used: new(atomic.Bool),
		state: &heldMonitorPeerState{owner: ctx, revoke: revoke, grant: grant,
			process: dupHeldMonitorFile(grant.Process), executable: dupHeldMonitorFile(grant.Executable)}}
	reader.state.grant.Process, reader.state.grant.Executable = nil, nil
	s := reader.state
	if reader.fd == nil || !anonymousHeldMonitorEndpoint(reader.fd) ||
		supervisorsender.PrepareEndpoint(reader.fd) != nil || s.process == nil || s.executable == nil ||
		unix.Fstat(int(s.executable.Fd()), &s.binary) != nil || !heldMonitorExecutable(s.binary, artifactOwner) {
		_ = reader.Close()
		return nil, enrolledmonitoring.ErrUnavailable
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(s.executable, 0, s.binary.Size))
	if err != nil || n != s.binary.Size || [sha256.Size]byte(hash.Sum(nil)) != grant.ExecutableSHA256 ||
		!s.matchesProcess() || !observerlease.Live(ctx) {
		_ = reader.Close()
		return nil, enrolledmonitoring.ErrUnavailable
	}
	return reader, nil
}

func (r *HeldMonitorReplyReader) Close() error {
	if r == nil || r.state == nil {
		return nil
	}
	s := r.state
	s.revoke()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range []*os.File{r.fd, s.process, s.executable} {
		if f != nil {
			_ = f.Close()
		}
	}
	r.fd, s.process, s.executable = nil, nil, nil
	return nil
}

// ReadOnce has one deadline for request and authenticated response. The
// one-shot endpoint prevents queue reuse across requests or generations.
func (r *HeldMonitorReplyReader) ReadOnce(ctx context.Context) (time.Time, error) {
	deny := func() (time.Time, error) { return time.Time{}, enrolledmonitoring.ErrUnavailable }
	if r == nil || r.state == nil || r.used == nil || !r.used.CompareAndSwap(false, true) {
		return deny()
	}
	defer r.Close()
	if !observerlease.Live(ctx) {
		return deny()
	}
	ctx, cancel := context.WithTimeout(ctx, heldMonitorReadBudget)
	defer cancel()
	s := r.state
	stop := context.AfterFunc(s.owner, cancel)
	defer stop()
	ctx = observerlease.With(ctx, func() bool { return observerlease.Live(s.owner) })
	s.mu.RLock()
	defer s.mu.RUnlock()
	current := func() bool {
		return liveHeldMonitorChannel(ctx) && s.matchesProcess() &&
			r.current(ctx, s.grant.Enrollment, s.grant.Generation) &&
			liveHeldMonitorChannel(ctx) && s.matchesProcess()
	}
	if r.fd == nil || !current() {
		return deny()
	}
	poll := []unix.PollFd{{Fd: int32(r.fd.Fd()), Events: unix.POLLIN}}
	if n, err := unix.Poll(poll, 0); n != 0 || err != nil ||
		!sendHeldMonitorPacket(ctx, r.fd, []byte{heldMonitorQueryV1}) {
		return deny()
	}
	observation, err := supervisorsender.Observe(ctx, r.fd, heldMonitorReplySize)
	if err != nil {
		return deny()
	}
	defer observation.Close()
	sender, frame, ok := observation.Snapshot()
	if !ok || sender != s.grant.Sender || !current() {
		return deny()
	}
	at, err := ParseHeldMonitorPeerReply(frame, time.Now())
	if err != nil || !liveHeldMonitorChannel(ctx) {
		return deny()
	}
	return at, nil
}
