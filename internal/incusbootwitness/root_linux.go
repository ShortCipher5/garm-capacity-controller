//go:build linux

// Package incusbootwitness observes the Incus identity reported on one
// already-connected local Unix stream. It does not establish kernel boot,
// mount namespace, enrollment, or the remote Incus endpoint's physical host.
package incusbootwitness

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

var ErrUnavailable = errors.New("local Incus witness candidate unavailable")

const (
	maxBody     = 128 << 10
	maxWire     = maxBody + (24 << 10)
	maxWait     = 3 * time.Second
	rootRequest = "GET /1.0 HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
)

// ListenerPin must come from the independently approved local Incus unit, not
// from the pressure reader or a PID/UID advertised by the remote endpoint.
// Kernel Unix peer credentials describe the recorded listener owner. They do
// not attest which process handled the accepted FD if it was handed off.
// Socket activation, proxying, and accepted-FD delegation must be excluded
// by the trusted deployment before this component is used as evidence.
type ListenerPin struct {
	PID      int32
	UID, GID uint32
}

// IdentityPin must be supplied by the separate reviewed Incus identity read.
// Matching a certificate and public key does not exclude copies on other hosts.
type IdentityPin struct {
	CertificateSHA256, ServerSPKISHA256 string
	ServerName, ServerVersion           string
}

type Facts struct {
	Listener               ListenerPin
	Identity               IdentityPin
	StartedAt, CompletedAt time.Time
}

// Candidate reports only a matching bounded local identity observation while
// the pinned listener was live. No raw certificate, FD, or credential escapes.
type Candidate struct {
	facts    Facts
	observed bool
}

func (c Candidate) Facts() (Facts, bool) { return c.facts, c.observed }

// Capture takes exclusive ownership of conn and closes it on every return.
// It cannot open or reconnect a socket and sends exactly one fixed GET. The
// socket must already have been opened by the separately qualified custodian,
// and both pins must be current independent inputs. Unsupported peer-pidfd
// kernels refuse the read; a numeric PID or SO_PEERCRED alone is not enough.
func Capture(ctx context.Context, conn *net.UnixConn, listener ListenerPin, identity IdentityPin) (Candidate, error) {
	fail := func() (Candidate, error) { return Candidate{}, ErrUnavailable }
	if conn == nil {
		return fail()
	}
	defer conn.Close()
	if ctx == nil || ctx.Err() != nil || listener.PID <= 1 || !identity.valid() {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, maxWait)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return fail()
	}
	started := time.Now()
	pidfd, _, ok := pinListener(conn, listener)
	if !ok {
		return fail()
	}
	defer unix.Close(pidfd)
	if ctx.Err() != nil || !pidfdLive(pidfd) {
		return fail()
	}
	if n, err := io.WriteString(conn, rootRequest); err != nil || n != len(rootRequest) {
		return fail()
	}
	if !readIdentity(conn, identity) {
		return fail()
	}
	finished := time.Now()
	if ctx.Err() != nil || !finished.Before(deadline) || finished.Before(started) ||
		finished.Round(0).Before(started.Round(0)) || !pidfdLive(pidfd) {
		return fail()
	}
	return Candidate{facts: Facts{listener, identity, started.UTC(), finished.UTC()}, observed: true}, nil
}

func pinListener(conn *net.UnixConn, expected ListenerPin) (int, LocalPressureDiagnostic, bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return -1, LocalPressureUnavailable, false
	}
	pidfd := -1
	diagnostic := LocalPressureUnavailable
	ok := false
	e := raw.Control(func(fd uintptr) {
		n := int(fd)
		kind, e := unix.GetsockoptInt(n, unix.SOL_SOCKET, unix.SO_TYPE)
		if e != nil || kind != unix.SOCK_STREAM {
			return
		}
		addr, e := unix.Getpeername(n)
		if _, isUnix := addr.(*unix.SockaddrUnix); e != nil || !isUnix {
			return
		}
		peer, e := unix.GetsockoptUcred(n, unix.SOL_SOCKET, unix.SO_PEERCRED)
		if e != nil {
			return
		}
		var matches bool
		diagnostic, matches = recordedListenerPeer(peer, expected)
		if !matches {
			return
		}
		got, e := unix.GetsockoptInt(n, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
		if e != nil || got < 0 {
			return
		}
		pidfd = got
		flags, e := unix.FcntlInt(uintptr(pidfd), unix.F_GETFD, 0)
		ok = e == nil && flags&unix.FD_CLOEXEC != 0
	})
	if e != nil || !ok {
		if pidfd >= 0 {
			_ = unix.Close(pidfd)
		}
		if e != nil {
			diagnostic = LocalPressureUnavailable
		}
		return -1, diagnostic, false
	}
	return pidfd, LocalPressureUnavailable, true
}

// Native peer credentials describe the recorded listener, not who handled
// the request. A PID 1 observation is a negative diagnosis only.
func recordedListenerPeer(peer *unix.Ucred, expected ListenerPin) (LocalPressureDiagnostic, bool) {
	if peer != nil && peer.Pid == 1 {
		return LocalPressureRecordedPeerPID1Unqualified, false
	}
	return LocalPressureUnavailable, peer != nil && peer.Pid > 1 &&
		(ListenerPin{peer.Pid, peer.Uid, peer.Gid}) == expected
}

func pidfdLive(fd int) bool {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	return err == nil && n == 0 && fds[0].Revents == 0
}

func readIdentity(conn io.Reader, expected IdentityPin) bool {
	// Cap raw headers, body and transfer framing together, then cap decoded
	// body separately. The only accepted response is one HTTP/1.x JSON 200.
	wire := &io.LimitedReader{R: conn, N: maxWire + 1}
	resp, err := http.ReadResponse(bufio.NewReader(wire), &http.Request{Method: http.MethodGet})
	if err != nil {
		return false
	}
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 1 || resp.Body == nil ||
		resp.ContentLength > maxBody || len(resp.Header.Values("Content-Type")) != 1 ||
		len(resp.Header.Values("Content-Encoding")) != 0 {
		return false
	}
	kind, params, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" || (len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	return err == nil && wire.N > 0 && len(body) <= maxBody && matchIncusRoot(body, expected)
}

func (p IdentityPin) valid() bool {
	return hashPin(p.CertificateSHA256) && hashPin(p.ServerSPKISHA256) &&
		fixedLabel(p.ServerName) && fixedLabel(p.ServerVersion)
}

func fixedLabel(s string) bool {
	return len(s) > 0 && len(s) <= 128 && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._+-", r))
	}) < 0
}

func hashPin(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && s == strings.ToLower(s) && s != strings.Repeat("0", sha256.Size*2)
}

func matchIncusRoot(raw []byte, p IdentityPin) bool {
	if !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !uniqueJSON(d, 0) {
		return false
	}
	if _, err := d.Token(); err != io.EOF {
		return false
	}
	var root, meta, env map[string]json.RawMessage
	if json.Unmarshal(raw, &root) != nil || json.Unmarshal(root["metadata"], &meta) != nil ||
		json.Unmarshal(meta["environment"], &env) != nil {
		return false
	}
	matches := func(m map[string]json.RawMessage, k, wanted string) bool {
		var got string
		return json.Unmarshal(m[k], &got) == nil && got == wanted
	}
	if !matches(root, "type", "sync") || string(bytes.TrimSpace(root["status_code"])) != "200" ||
		!matches(meta, "api_version", "1.0") || !matches(meta, "auth", "trusted") ||
		string(bytes.TrimSpace(env["server_clustered"])) != "false" ||
		!matches(env, "server_name", p.ServerName) || !matches(env, "server_version", p.ServerVersion) ||
		!matches(env, "certificate_fingerprint", p.CertificateSHA256) {
		return false
	}
	var cert string
	if json.Unmarshal(env["certificate"], &cert) != nil || len(cert) == 0 || len(cert) > 16384 {
		return false
	}
	b := bytes.TrimSpace([]byte(cert))
	if !bytes.HasPrefix(b, []byte("-----BEGIN CERTIFICATE-----")) {
		return false
	}
	block, tail := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(tail)) != 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	certHash, keyHash := sha256.Sum256(leaf.Raw), sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(certHash[:])), []byte(p.CertificateSHA256)) == 1 &&
		subtle.ConstantTimeCompare([]byte(hex.EncodeToString(keyHash[:])), []byte(p.ServerSPKISHA256)) == 1
}

// The stock root contains unrelated config and API extension fields. Allow
// those, but refuse duplicate/case-alias keys anywhere and unbounded nesting.
func uniqueJSON(d *json.Decoder, depth int) bool {
	if depth > 32 {
		return false
	}
	t, err := d.Token()
	if err != nil {
		return false
	}
	switch t {
	case json.Delim('{'):
		keys := make(map[string]bool)
		for d.More() {
			k, e := d.Token()
			s, ok := k.(string)
			if e != nil || !ok {
				return false
			}
			s = strings.ToLower(s)
			if keys[s] || !uniqueJSON(d, depth+1) {
				return false
			}
			keys[s] = true
		}
		t, err = d.Token()
		return err == nil && t == json.Delim('}')
	case json.Delim('['):
		for d.More() {
			if !uniqueJSON(d, depth+1) {
				return false
			}
		}
		t, err = d.Token()
		return err == nil && t == json.Delim(']')
	default:
		_, delim := t.(json.Delim)
		return !delim
	}
}
