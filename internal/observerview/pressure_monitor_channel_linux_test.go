//go:build linux

package observerview

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/supervisorsender"
	"golang.org/x/sys/unix"
)

func channelMonitorReceipt(at time.Time) []byte {
	frame := make([]byte, heldMonitorReplySize)
	frame[0] = heldMonitorQueryV1
	binary.BigEndian.PutUint64(frame[1:], uint64(at.UnixNano()))
	return frame
}

func TestHeldMonitorChannelUsesOnlyHeldSampleAndOneRequest(t *testing.T) {
	f, _, grant := ownerMonitorPeerFixture(t)
	_, _ = ownerMonitorSocketpair(t, true)
	receiver, requester := ownerMonitorSocketpair(t, false)
	checks := 0
	reader, err := newHeldMonitorReplyReader(t.Context(), requester, grant, func(ctx context.Context, opt enrolledmonitoring.OptIn, gen uint64) bool {
		checks++
		return ctx.Err() == nil && opt == grant.Enrollment && gen == grant.Generation
	}, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	copied := *reader
	q, err := newHeldMonitorPeerQuery(t.Context(), f.p, grant, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	responder, err := q.PrepareResponder(receiver)
	if err != nil {
		t.Fatal(err)
	}
	defer responder.Close()
	done := make(chan error, 1)
	go func() { done <- responder.ReplyOnce(t.Context()) }()
	got, err := reader.ReadOnce(t.Context())
	if other := <-done; err != nil || other != nil || !got.Equal(f.p.held.observed) || checks != 2 || f.calls.Load() != 1 {
		t.Fatalf("held sample unavailable or polled again: %v %v %v", got, err, other)
	}
	if at, err := copied.ReadOnce(t.Context()); !at.IsZero() || !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
		t.Fatal("copy reused a spent endpoint")
	}
}

func TestHeldMonitorChannelWithholdsMalformedOrWithdrawnReply(t *testing.T) {
	for _, mode := range []string{"truncated", "short", "rights", "rotated", "canceled", "prequeued"} {
		t.Run(mode, func(t *testing.T) {
			_, _, grant := ownerMonitorPeerFixture(t)
			receiver, requester := ownerMonitorSocketpair(t, true)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			checks := 0
			reader, err := newHeldMonitorReplyReader(t.Context(), requester, grant, func(_ context.Context, opt enrolledmonitoring.OptIn, gen uint64) bool {
				checks++
				return opt == grant.Enrollment && gen == grant.Generation && (mode != "rotated" || checks == 1)
			}, uint32(os.Geteuid()))
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			done := make(chan error, 1)
			if mode == "prequeued" {
				if _, err := receiver.Write(channelMonitorReceipt(time.Now())); err != nil {
					t.Fatal(err)
				}
				done <- nil
			} else {
				go func() {
					o, err := supervisorsender.Observe(t.Context(), receiver, 1)
					if err != nil {
						done <- err
						return
					}
					defer o.Close()
					frame := channelMonitorReceipt(time.Now())
					var control []byte
					switch mode {
					case "truncated":
						frame = append(frame, make([]byte, 1024)...)
					case "short":
						frame = frame[:len(frame)-1]
					case "rights":
						control = unix.UnixRights(int(grant.Executable.Fd()))
					case "canceled":
						cancel()
					}
					_, err = unix.SendmsgN(int(receiver.Fd()), frame, control, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
					done <- err
				}()
			}
			at, err := reader.ReadOnce(ctx)
			if e := <-done; e != nil {
				t.Fatal(e)
			}
			if !at.IsZero() || !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
				t.Fatalf("%s yielded an authenticated result", mode)
			}
		})
	}
}

func TestHeldMonitorChannelRefusesDifferentReplyActor(t *testing.T) {
	_, _, grant := ownerMonitorPeerFixture(t)
	receiver, requester := ownerMonitorSocketpair(t, true)
	reader, err := newHeldMonitorReplyReader(t.Context(), requester, grant, func(context.Context, enrolledmonitoring.OptIn, uint64) bool {
		return true
	}, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	child := exec.Command(os.Args[0], "-test.run=^TestHeldMonitorChannelChildFixture$")
	child.Env = append(os.Environ(), "GARM_TEST_HELD_REPLY_ACTOR=1")
	ready, signal, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer ready.Close()
	defer signal.Close()
	child.ExtraFiles = []*os.File{receiver, signal}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _, _ = child.Process.Wait() }()
	_ = signal.Close()
	wait := []unix.PollFd{{Fd: int32(ready.Fd()), Events: unix.POLLIN}}
	var started [1]byte
	if n, err := unix.Poll(wait, 5000); err != nil || n != 1 {
		t.Fatalf("fixture responder did not start: %v", err)
	}
	if n, err := ready.Read(started[:]); err != nil || n != 1 || started[0] != 1 {
		t.Fatalf("fixture responder did not confirm startup: %v", err)
	}
	got, err := reader.ReadOnce(t.Context())
	if e := child.Wait(); e != nil {
		t.Fatal(e)
	}
	if !got.IsZero() || !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
		t.Fatal("reply from a different same-UID process authenticated")
	}
}

func TestHeldMonitorChannelChildFixture(t *testing.T) {
	if os.Getenv("GARM_TEST_HELD_REPLY_ACTOR") != "1" {
		return
	}
	f := os.NewFile(3, "synthetic-held-responder")
	defer f.Close()
	ready := os.NewFile(4, "synthetic-held-responder-ready")
	if _, err := ready.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	_ = ready.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	o, err := supervisorsender.Observe(ctx, f, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	if _, err := f.Write(channelMonitorReceipt(time.Now())); err != nil {
		t.Fatal(err)
	}
}

func TestHeldMonitorChannelQueuedBeforeReplyUsesPreparedDescriptor(t *testing.T) {
	f, _, grant := ownerMonitorPeerFixture(t)
	q, err := newHeldMonitorPeerQuery(t.Context(), f.p, grant, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	// Probe kernel support on a different pair, since the tested pair must
	// start anonymous before either side enables packet credentials.
	_, _ = ownerMonitorSocketpair(t, true)
	receiver, requester := ownerMonitorSocketpair(t, false)
	responder, err := q.PrepareResponder(receiver)
	if err != nil {
		t.Fatal(err)
	}
	defer responder.Close()
	if err := supervisorsender.PrepareEndpoint(requester); err != nil {
		t.Fatal(err)
	}
	_ = receiver.Close() // only the prepared duplicate can answer now.
	if _, err := requester.Write([]byte{heldMonitorQueryV1}); err != nil {
		t.Fatal(err)
	}
	// Request definitely reached sendmsg before any responder call. On
	// kernels where this autobinds a name, later name checks are invalid.
	copyOfResponder := *responder
	if err := responder.ReplyOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	o, err := supervisorsender.Observe(t.Context(), requester, heldMonitorReplySize)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	from, raw, valid := o.Snapshot()
	at, err := ParseHeldMonitorPeerReply(raw, time.Now())
	if !valid || err != nil || from != grant.Sender || !at.Equal(f.p.held.observed) {
		t.Fatalf("response did not match current held sample: %v %v", at, err)
	}
	if err := copyOfResponder.ReplyOnce(t.Context()); !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
		t.Fatal("responder copy reused the descriptor")
	}
}

func TestHeldMonitorChannelUnnamedAddressNotEmptyAbstractAlias(t *testing.T) {
	left, right := ownerMonitorSocketpair(t, false)
	if !anonymousHeldMonitorEndpoint(left) || !anonymousHeldMonitorEndpoint(right) {
		t.Fatal("kernel anonymous sockaddr lengths were not accepted")
	}
	// x/sys interprets "@" as the empty abstract name, whose sockaddr length
	// includes one NUL byte. No listener or filesystem path is created.
	if err := unix.Bind(int(left.Fd()), &unix.SockaddrUnix{Name: "@"}); err != nil {
		if err == unix.EADDRINUSE {
			t.Skip("empty abstract name already occupied in test namespace")
		}
		t.Fatal(err)
	}
	if anonymousHeldMonitorEndpoint(left) || anonymousHeldMonitorEndpoint(right) {
		t.Fatal("an empty abstract address was accepted as unnamed")
	}
}
