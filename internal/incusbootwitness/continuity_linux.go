//go:build linux

package incusbootwitness

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"golang.org/x/sys/unix"
)

const (
	localPressureBudget  = 12 * time.Second
	localPressureRequest = "GET /1.0 HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n\r\n"
	// Even a private test acquisition must not turn into an unbounded return.
	maxLocalSample = 4096
)

// LocalPressureContinuity records only that a single local candidate was read
// while the same pinned Incus socket's recorded listener remained live. It
// cannot establish procfs namespace, daemon descriptor nondelegation, boot
// ownership, remote identity freshness, or enrollment. No live FD escapes.
type LocalPressureContinuity struct {
	incus    Facts
	sample   []byte
	digest   [sha256.Size]byte
	finished time.Time
}

func (c LocalPressureContinuity) Incus() (Facts, bool) {
	if c.finished.IsZero() || len(c.sample) == 0 {
		return Facts{}, false
	}
	return c.incus, true
}

func (c LocalPressureContinuity) LocalSample() (payload []byte, sha256Hex string, finished time.Time, ok bool) {
	if c.finished.IsZero() || len(c.sample) == 0 {
		return nil, "", time.Time{}, false
	}
	return append([]byte(nil), c.sample...), hex.EncodeToString(c.digest[:]), c.finished, true
}

// CaptureLocalPressureContinuity consumes conn exclusively, including on
// refusal. It issues only a fixed local GET /1.0, then runs the existing held
// procfs executor once. Neither gets a new socket/FD, caller arguments, or
// authority from the other. The independently qualified custodian must retain
// its process and namespace evidence separately. Socket activation, proxying,
// and accepted-FD handoff remain unqualified (see ListenerPin).
func CaptureLocalPressureContinuity(ctx context.Context, conn *net.UnixConn, listener ListenerPin, identity IdentityPin,
	pressure *hostinventory.HeldPressureCommandExecutor) (LocalPressureContinuity, error) {
	if pressure == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return LocalPressureContinuity{}, ErrUnavailable
	}
	return captureLocalPressureContinuity(ctx, conn, listener, identity, func(ctx context.Context) ([]byte, error) {
		return pressure.Run(ctx, hostinventory.PressureCommand, nil)
	})
}

type liveLocalListener struct {
	mu    sync.Mutex
	conn  *net.UnixConn
	pidfd int
}

func (l *liveLocalListener) close() {
	l.mu.Lock()
	conn, fd := l.conn, l.pidfd
	l.conn, l.pidfd = nil, -1
	l.mu.Unlock()
	if fd >= 0 {
		_ = unix.Close(fd)
	}
	if conn != nil {
		_ = conn.Close()
	}
}

// alive checks the retained pidfd under the same lock that may close it. No
// reused numeric FD can be polled after cancellation. Socket readability is
// unexpected after the one framed reply; EOF, errors and half-close refuse.
func (l *liveLocalListener) alive(want ListenerPin) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn == nil || l.pidfd < 0 || !pidfdLive(l.pidfd) {
		return false
	}
	sc, err := l.conn.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = sc.Control(func(fd uintptr) {
		peer, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if e != nil || peer == nil || (ListenerPin{peer.Pid, peer.Uid, peer.Gid}) != want {
			return
		}
		check := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLRDHUP}}
		n, e := unix.Poll(check, 0)
		ok = e == nil && n == 0 && check[0].Revents == 0
	})
	return err == nil && ok
}

func captureLocalPressureContinuity(ctx context.Context, conn *net.UnixConn, listener ListenerPin, identity IdentityPin,
	sample func(context.Context) ([]byte, error)) (LocalPressureContinuity, error) {
	fail := func() (LocalPressureContinuity, error) { return LocalPressureContinuity{}, ErrUnavailable }
	if conn == nil {
		return fail()
	}
	l := &liveLocalListener{conn: conn, pidfd: -1}
	defer l.close()
	if ctx == nil || ctx.Err() != nil || listener.PID <= 1 || !identity.valid() || sample == nil {
		return fail()
	}

	ctx, cancel := context.WithTimeout(ctx, localPressureBudget)
	defer cancel()
	// This closes both owned descriptors even if the fixed proc reader is
	// still draining a noninterruptible syscall. No new worker is started here.
	stop := context.AfterFunc(ctx, l.close)
	defer stop()

	deadline, _ := ctx.Deadline()
	start := time.Now()
	if conn.SetDeadline(minTime(start.Add(maxWait), deadline)) != nil {
		return fail()
	}
	if !l.acquire(conn, listener) || ctx.Err() != nil || !l.alive(listener) {
		return fail()
	}
	if n, err := io.WriteString(conn, localPressureRequest); err != nil || n != len(localPressureRequest) {
		return fail()
	}
	if !readReusableIdentity(conn, identity) {
		return fail()
	}
	localReadDone := time.Now()
	if !withinAttempt(ctx, start, localReadDone, deadline) || !l.alive(listener) {
		return fail()
	}

	raw, err := sample(ctx)
	if err != nil || len(raw) == 0 || len(raw) > maxLocalSample {
		return fail()
	}
	out := append([]byte(nil), raw...)
	digest := sha256.Sum256(out)
	finish := time.Now()
	if !withinAttempt(ctx, localReadDone, finish, deadline) || !l.alive(listener) || ctx.Err() != nil {
		return fail()
	}
	return LocalPressureContinuity{incus: Facts{listener, identity, start.UTC(), localReadDone.UTC()},
		sample: out, digest: digest, finished: finish.UTC()}, nil
}

func (l *liveLocalListener) acquire(conn *net.UnixConn, listener ListenerPin) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn != conn || l.pidfd >= 0 {
		return false
	}
	var ok bool
	l.pidfd, ok = pinListener(conn, listener)
	return ok
}

func withinAttempt(ctx context.Context, start, at, deadline time.Time) bool {
	return ctx.Err() == nil && !at.Before(start) && !at.Round(0).Before(start.Round(0)) && at.Before(deadline)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// readReusableIdentity accepts only explicitly framed HTTP/1.1 JSON. The
// original candidate Capture intentionally accepts a closed stream; this
// narrower path requires the exact stream still be usable during the sample.
func readReusableIdentity(conn io.Reader, expected IdentityPin) bool {
	wire := &io.LimitedReader{R: conn, N: maxWire + 1}
	b := bufio.NewReader(wire)
	resp, err := http.ReadResponse(b, &http.Request{Method: http.MethodGet})
	if err != nil || resp.StatusCode != http.StatusOK || resp.ProtoMajor != 1 || resp.ProtoMinor != 1 || resp.Close || resp.Body == nil ||
		resp.ContentLength == 0 || resp.ContentLength > maxBody ||
		(resp.ContentLength < 0 && (len(resp.TransferEncoding) != 1 || resp.TransferEncoding[0] != "chunked")) ||
		len(resp.Header.Values("Content-Type")) != 1 || len(resp.Header.Values("Content-Encoding")) != 0 {
		return false
	}
	kind, params, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" || (len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	return err == nil && len(body) <= maxBody && wire.N > 0 && b.Buffered() == 0 && matchIncusRoot(body, expected)
}
