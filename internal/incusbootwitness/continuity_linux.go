//go:build linux

package incusbootwitness

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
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
	maxLocalSample         = 4096
	maxLocalResponseHeader = 16 << 10
)

// LocalPressureDiagnostic is a local-only explanation for an existing capture.
// It is not deployable authority, remote evidence, or a readiness state.
type LocalPressureDiagnostic uint8

const (
	LocalPressureUnavailable LocalPressureDiagnostic = iota
	// LocalPressureRecordedPeerPID1Unqualified means kernel peer credentials
	// recorded PID 1 on this socket. It does not establish socket activation.
	LocalPressureRecordedPeerPID1Unqualified
	// LocalPressureDirectContinuityCandidate means the existing local capture
	// completed. It does not exclude delegation or prove a service-owned listener.
	LocalPressureDirectContinuityCandidate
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
	continuity, _, err := CaptureLocalPressureContinuityWithDiagnostic(ctx, conn, listener, identity, pressure)
	return continuity, err
}

// CaptureLocalPressureContinuityWithDiagnostic uses the same ownership and
// refusal rules as CaptureLocalPressureContinuity. It adds only a fixed local
// diagnostic kind, with no extra reads, raw credentials, or sample on refusal.
func CaptureLocalPressureContinuityWithDiagnostic(ctx context.Context, conn *net.UnixConn, listener ListenerPin, identity IdentityPin,
	pressure *hostinventory.HeldPressureCommandExecutor) (LocalPressureContinuity, LocalPressureDiagnostic, error) {
	if pressure == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return LocalPressureContinuity{}, LocalPressureUnavailable, ErrUnavailable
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
	sample func(context.Context) ([]byte, error)) (LocalPressureContinuity, LocalPressureDiagnostic, error) {
	fail := func() (LocalPressureContinuity, LocalPressureDiagnostic, error) {
		return LocalPressureContinuity{}, LocalPressureUnavailable, ErrUnavailable
	}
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
	diagnostic, acquired := l.acquire(conn, listener)
	if !acquired {
		if diagnostic == LocalPressureRecordedPeerPID1Unqualified && withinAttempt(ctx, start, time.Now(), deadline) {
			return LocalPressureContinuity{}, diagnostic, ErrUnavailable
		}
		return fail()
	}
	if ctx.Err() != nil || !l.alive(listener) {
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
		sample: out, digest: digest, finished: finish.UTC()}, LocalPressureDirectContinuityCandidate, nil
}

func (l *liveLocalListener) acquire(conn *net.UnixConn, listener ListenerPin) (LocalPressureDiagnostic, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn != conn || l.pidfd >= 0 {
		return LocalPressureUnavailable, false
	}
	fd, diagnostic, ok := pinListener(conn, listener)
	l.pidfd = fd
	return diagnostic, ok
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
	buffered := bufio.NewReaderSize(wire, maxLocalResponseHeader)
	header, length, chunked, ok := exactLocalResponseHeader(buffered)
	if !ok {
		return false
	}
	// Check the original wire names/framing before ReadResponse can collapse
	// duplicate Content-Length headers or discard it in favor of chunked.
	b := bufio.NewReader(io.MultiReader(bytes.NewReader(header), buffered))
	resp, err := http.ReadResponse(b, &http.Request{Method: http.MethodGet})
	if err != nil || resp.StatusCode != http.StatusOK || resp.ProtoMajor != 1 || resp.ProtoMinor != 1 || resp.Close || resp.Body == nil ||
		(!chunked && (resp.ContentLength != length || len(resp.TransferEncoding) != 0)) ||
		(chunked && (resp.ContentLength != -1 || len(resp.TransferEncoding) != 1 || resp.TransferEncoding[0] != "chunked")) ||
		len(resp.Header.Values("Content-Type")) != 1 || len(resp.Header.Values("Content-Encoding")) != 0 || len(resp.Trailer) != 0 {
		return false
	}
	kind, params, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" || (len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	return err == nil && len(body) <= maxBody && wire.N > 0 && len(resp.Trailer) == 0 &&
		b.Buffered() == 0 && buffered.Buffered() == 0 && matchIncusRoot(body, expected)
}

// exactLocalResponseHeader retains the bounded original HTTP/1.1 header while
// validating framing before the standard parser can normalize it. HTTP field
// names and the chunked coding are case-insensitive; duplicate framing, lists,
// leading-zero lengths, obs-fold and any Trailer declaration are not accepted.
func exactLocalResponseHeader(r *bufio.Reader) (header []byte, length int64, chunked, ok bool) {
	length = -1
	for {
		raw, err := r.ReadSlice('\n')
		if err != nil || len(raw) < 2 || !bytes.HasSuffix(raw, []byte("\r\n")) ||
			len(header)+len(raw) > maxLocalResponseHeader {
			return nil, -1, false, false
		}
		line := raw[:len(raw)-2]
		if len(header) == 0 {
			if !bytes.HasPrefix(line, []byte("HTTP/1.1 ")) || !validLocalHeaderValue(line, false) {
				return nil, -1, false, false
			}
		} else if len(line) == 0 {
			if (length >= 0) == chunked {
				return nil, -1, false, false
			}
			return append(header, raw...), length, chunked, true
		} else {
			key, value, found := bytes.Cut(line, []byte{':'})
			if !found || !validLocalHeaderName(key) || !validLocalHeaderValue(value, true) {
				return nil, -1, false, false
			}
			value = bytes.Trim(value, " \t")
			switch strings.ToLower(string(key)) {
			case "content-length":
				if length >= 0 || chunked || len(value) == 0 || value[0] < '1' || value[0] > '9' {
					return nil, -1, false, false
				}
				for _, c := range value[1:] {
					if c < '0' || c > '9' {
						return nil, -1, false, false
					}
				}
				length, err = strconv.ParseInt(string(value), 10, 64)
				if err != nil || length > maxBody {
					return nil, -1, false, false
				}
			case "transfer-encoding":
				if length >= 0 || chunked || !bytes.EqualFold(value, []byte("chunked")) {
					return nil, -1, false, false
				}
				chunked = true
			case "trailer":
				return nil, -1, false, false
			}
		}
		header = append(header, raw...)
	}
}

func validLocalHeaderName(name []byte) bool {
	if len(name) == 0 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^`_|~", rune(c))) {
			return false
		}
	}
	return true
}

func validLocalHeaderValue(value []byte, allowTab bool) bool {
	for _, c := range value {
		if (c < 0x20 || c >= 0x7f) && !(allowTab && c == '\t') {
			return false
		}
	}
	return true
}
