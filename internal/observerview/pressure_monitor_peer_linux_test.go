//go:build linux

package observerview

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/supervisorsender"
	"golang.org/x/sys/unix"
)

func ownerMonitorPeerFixture(t *testing.T) (*pressurePollFixture, *enrolledmonitoring.Projection, HeldMonitorPeerGrant) {
	t.Helper()
	f, projection := newPressurePollFixture(t, false, true)
	pid := os.Getpid()
	raw, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Skip("kernel pidfd unavailable")
	}
	fd := os.NewFile(uintptr(raw), "fixture-pidfd")
	t.Cleanup(func() { _ = fd.Close() })
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exe.Close() })
	hash := sha256.New()
	if _, err = io.Copy(hash, exe); err != nil {
		t.Fatal(err)
	}
	return f, projection, HeldMonitorPeerGrant{
		Process: fd, Executable: exe, ExecutableSHA256: [sha256.Size]byte(hash.Sum(nil)),
		Sender:     supervisorsender.Sender{PID: int32(pid), UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())},
		Enrollment: f.p.source.config, Generation: f.p.held.generation,
	}
}

func ownerMonitorSocketpair(t *testing.T, prepare bool) (*os.File, *os.File) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	r, w := os.NewFile(uintptr(fds[0]), "fixture-monitor-receive"), os.NewFile(uintptr(fds[1]), "fixture-monitor-send")
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	if prepare && supervisorsender.PrepareEndpoint(r) != nil {
		t.Skip("kernel Unix credential+pidfd packet facility unavailable")
	}
	return r, w
}

func TestHeldMonitorPeerPinsActualPacketAndReturnsFixedTimestamp(t *testing.T) {
	f, _, grant := ownerMonitorPeerFixture(t)
	q, err := newHeldMonitorPeerQuery(t.Context(), f.p, grant, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Close() })
	r, w := ownerMonitorSocketpair(t, true)
	if _, err = w.Write([]byte{heldMonitorQueryV1}); err != nil {
		t.Fatal(err)
	}
	raw, err := q.Receive(t.Context(), r)
	got, parseErr := ParseHeldMonitorPeerReply(raw[:], time.Now())
	if err != nil || parseErr != nil || !got.Equal(f.p.held.observed) || f.calls.Load() != 1 {
		t.Fatalf("exact packet didn't reuse held sample: %v %v %v (%d polls)", got, err, parseErr, f.calls.Load())
	}
	for _, bad := range [][]byte{{2}, {1, 2}} {
		r, w := ownerMonitorSocketpair(t, true)
		if _, err = w.Write(bad); err != nil {
			t.Fatal(err)
		}
		if out, err := q.Receive(t.Context(), r); !errors.Is(err, enrolledmonitoring.ErrUnavailable) || out != ([heldMonitorReplySize]byte{}) {
			t.Fatal("malformed request selected a scope or got data")
		}
	}
	r, w = ownerMonitorSocketpair(t, false)
	// A packet queued without kernel credential options must not be
	// retroactively treated as authenticated by socket-level credentials.
	if _, err = w.Write([]byte{heldMonitorQueryV1}); err != nil {
		t.Fatal(err)
	}
	if out, err := q.Receive(t.Context(), r); !errors.Is(err, enrolledmonitoring.ErrUnavailable) || out != ([heldMonitorReplySize]byte{}) {
		t.Fatal("missing packet credentials fell back to connect-time identity")
	}
}

func TestHeldMonitorPeerRejectsSameUIDInheritedConnectionSender(t *testing.T) {
	f, _, grant := ownerMonitorPeerFixture(t)
	q, err := newHeldMonitorPeerQuery(t.Context(), f.p, grant, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Close() })
	r, w := ownerMonitorSocketpair(t, true)
	rd, release, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	defer release.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHeldMonitorPeerPacketFixture$")
	cmd.Env = append(os.Environ(), "GARM_HELD_MONITOR_CHILD=1")
	cmd.ExtraFiles = []*os.File{w, rd}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = release.Close(); _ = cmd.Wait() }()
	// Delay the receive deadline until the child has passed the socket send
	// through the kernel; the same-UID process stays live until released.
	p := []unix.PollFd{{Fd: int32(r.Fd()), Events: unix.POLLIN}}
	if n, err := unix.Poll(p, 2000); err != nil || n != 1 {
		t.Fatalf("fixture child did not send: %v", err)
	}
	if out, err := q.Receive(t.Context(), r); !errors.Is(err, enrolledmonitoring.ErrUnavailable) || out != ([heldMonitorReplySize]byte{}) {
		t.Fatal("an inherited endpoint authenticated a different packet sender")
	}
	if f.calls.Load() != 1 {
		t.Fatal("invalid sender caused polling")
	}
}

func TestHeldMonitorPeerPacketFixture(t *testing.T) {
	if os.Getenv("GARM_HELD_MONITOR_CHILD") != "1" {
		return
	}
	w := os.NewFile(3, "fixture-child-send")
	if _, err := w.Write([]byte{heldMonitorQueryV1}); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	release := os.NewFile(4, "fixture-child-release")
	defer release.Close()
	_, _ = io.Copy(io.Discard, release)
}

func TestHeldMonitorPeerWithholdsOutstandingRequestAfterWithdrawalOrRotation(t *testing.T) {
	for _, kind := range []string{"peer-withdrawal", "adapter-closed", "review-withdrawal", "review-rotation"} {
		t.Run(kind, func(t *testing.T) {
			f, review, grant := ownerMonitorPeerFixture(t)
			owner, withdraw := context.WithCancel(t.Context())
			defer withdraw()
			q, err := newHeldMonitorPeerQuery(owner, f.p, grant, uint32(os.Geteuid()))
			if err != nil {
				t.Fatal(err)
			}
			defer q.Close()
			r, w := ownerMonitorSocketpair(t, true)
			if _, err = w.Write([]byte{heldMonitorQueryV1}); err != nil {
				t.Fatal(err)
			}
			// The caller has sent the request; revoke/rotate before the
			// existing owner can use it to release a held timestamp.
			switch kind {
			case "peer-withdrawal":
				withdraw()
			case "adapter-closed":
				_ = q.Close()
			case "review-withdrawal":
				review.Withdraw()
			case "review-rotation":
				f.wake <- struct{}{}
				awaitPressurePoll(t, f.waiting)
				if f.p.held.generation == grant.Generation {
					t.Fatal("fixture generation did not rotate")
				}
			}
			if out, err := q.Receive(t.Context(), r); !errors.Is(err, enrolledmonitoring.ErrUnavailable) || out != ([heldMonitorReplySize]byte{}) {
				t.Fatal("outstanding request outlived authorized generation")
			}
		})
	}
}

func TestHeldMonitorPeerRejectsBadRuntimePinAndReply(t *testing.T) {
	f, _, grant := ownerMonitorPeerFixture(t)
	bad := grant
	bad.ExecutableSHA256[0] ^= 1
	if q, err := newHeldMonitorPeerQuery(t.Context(), f.p, bad, uint32(os.Geteuid())); q != nil || !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
		t.Fatal("unreviewed executable bytes accepted")
	}
	bad = grant
	bad.Sender.PID++
	if q, err := newHeldMonitorPeerQuery(t.Context(), f.p, bad, uint32(os.Geteuid())); q != nil || !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
		t.Fatal("startup pidfd was not bound to its actor")
	}
	now := time.Now()
	frame := func(op byte, t time.Time) []byte {
		data := make([]byte, heldMonitorReplySize)
		data[0] = op
		binary.BigEndian.PutUint64(data[1:], uint64(t.UnixNano()))
		return data
	}
	for _, raw := range [][]byte{
		nil, append(frame(1, now), 0), frame(2, now), frame(1, now.Add(time.Second)), frame(1, now.Add(-staleAfter)), frame(1, time.Unix(0, 0)),
	} {
		if at, err := ParseHeldMonitorPeerReply(raw, now); !at.IsZero() || !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
			t.Fatal("invalid fixed reply accepted")
		}
	}
}
