//go:build linux

package incusbootwitness

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func witnessJSON(t *testing.T) (IdentityPin, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	x := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, x, x, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	leafHash, keyHash := sha256.Sum256(cert.Raw), sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	p := IdentityPin{hex.EncodeToString(leafHash[:]), hex.EncodeToString(keyHash[:]), "isolated-fixture", "6.0.4"}
	raw, err := json.Marshal(map[string]any{
		"type":        "sync",
		"status_code": 200,
		"metadata": map[string]any{
			"api_version": "1.0", "auth": "trusted", "api_extensions": []string{"independent_example"},
			"environment": map[string]any{
				"server_clustered": false, "server_name": p.ServerName, "server_version": p.ServerVersion,
				"certificate_fingerprint": p.CertificateSHA256, "certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p, raw
}

func TestLocalIncusRootRequiresStrictBoundedTrustedIdentity(t *testing.T) {
	p, raw := witnessJSON(t)
	if !matchIncusRoot(raw, p) {
		t.Fatal("exact fixture refused")
	}
	other := p
	other.ServerSPKISHA256 = strings.Repeat("a", 64)
	if matchIncusRoot(raw, other) {
		t.Fatal("another SPKI matched")
	}
	for _, c := range []struct{ name, from, to string }{
		{"untrusted", `"auth":"trusted"`, `"auth":"untrusted"`},
		{"clustered", `"server_clustered":false`, `"server_clustered":true`},
		{"unknown topology", `"server_clustered":false`, `"server_clustered":null`},
		{"wrong name", `"server_name":"isolated-fixture"`, `"server_name":"another-fixture"`},
		{"duplicate canonical", `"auth":"trusted"`, `"auth":"trusted","auth":"trusted"`},
		{"aliased duplicate", `"auth":"trusted"`, `"auth":"trusted","Auth":"trusted"`},
		{"aliased required", `"auth":"trusted"`, `"Auth":"trusted"`},
		{"wrong reported certificate", p.CertificateSHA256, strings.Repeat("8", 64)},
		{"async", `"type":"sync"`, `"type":"async"`},
		{"deep unrelated", `["independent_example"]`, strings.Repeat("[", 40) + "0" + strings.Repeat("]", 40)},
	} {
		t.Run(c.name, func(t *testing.T) {
			bad := bytes.Replace(raw, []byte(c.from), []byte(c.to), 1)
			if bytes.Equal(bad, raw) || matchIncusRoot(bad, p) {
				t.Fatal("bad fixture or invalid root accepted")
			}
		})
	}
	if matchIncusRoot(append(append([]byte(nil), raw...), '\n', '{', '}'), p) ||
		matchIncusRoot(append([]byte{0xff}, raw...), p) {
		t.Fatal("invalid JSON payload accepted")
	}
}

func TestLocalIncusRootHTTPBounds(t *testing.T) {
	p, raw := witnessJSON(t)
	fixed := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(raw), raw)
	chunked := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(raw), raw)
	if !readIdentity(strings.NewReader(fixed), p) || !readIdentity(strings.NewReader(chunked), p) {
		t.Fatal("valid HTTP framing refused")
	}
	for _, wire := range []string{
		strings.Replace(fixed, "200 OK", "302 Found", 1), strings.Replace(fixed, "Content-Type:", "Content-Encoding: gzip\r\nContent-Type:", 1),
		strings.Replace(fixed, "Content-Type:", "X-Large: "+strings.Repeat("a", maxWire)+"\r\nContent-Type:", 1),
		strings.Replace(fixed, fmt.Sprintf("Content-Length: %d", len(raw)), fmt.Sprintf("Content-Length: %d", maxBody+1), 1),
		fixed[:len(fixed)-1],
	} {
		if readIdentity(strings.NewReader(wire), p) {
			t.Fatal("invalid HTTP response accepted")
		}
	}
}

func unixFixture(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	dir, err := os.MkdirTemp("", "incus-peer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if err := listener.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	if err := server.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return client, server
}

func ownListener() ListenerPin {
	return ListenerPin{int32(os.Getpid()), uint32(os.Getuid()), uint32(os.Getgid())}
}

func requirePeerPIDFD(t *testing.T, c *net.UnixConn) {
	t.Helper()
	sc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var probeErr error
	if err := sc.Control(func(fd uintptr) {
		var p int
		p, probeErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
		if probeErr == nil {
			_ = unix.Close(p)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if errors.Is(probeErr, unix.ENOPROTOOPT) || errors.Is(probeErr, unix.EOPNOTSUPP) {
		t.Skip("kernel lacks mandatory Unix SO_PEERPIDFD")
	}
	if probeErr != nil {
		t.Fatal(probeErr)
	}
}

func TestLocalIncusCaptureUsesOneOwnedStreamAndFixedRoute(t *testing.T) {
	p, raw := witnessJSON(t)
	c, s := unixFixture(t)
	requirePeerPIDFD(t, c)
	done := make(chan error, 1)
	go func() {
		req, err := httpReadRequest(s)
		if err != nil {
			done <- err
			return
		}
		if req != rootRequest {
			done <- errors.New("wrong fixed request")
			return
		}
		_, err = fmt.Fprintf(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(raw), raw)
		done <- err
	}()
	candidate, err := Capture(context.Background(), c, ownListener(), p)
	if got, ok := candidate.Facts(); err != nil || !ok || got.Identity != p || got.Listener != ownListener() || got.StartedAt.IsZero() || got.CompletedAt.Before(got.StartedAt) {
		t.Fatalf("live exact fixture unavailable: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("stream was not closed after exactly one request")
	}
}

func httpReadRequest(s io.Reader) (string, error) {
	reader := bufio.NewReader(s)
	var out strings.Builder
	for out.Len() < 1024 {
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", err
		}
		out.WriteString(line)
		if line == "\r\n" {
			return out.String(), nil
		}
	}
	return "", errors.New("oversized fixture request")
}

func TestLocalIncusCaptureRefusesWrongListenerAndUnprovedInputsBeforeIO(t *testing.T) {
	p, _ := witnessJSON(t)
	for _, alt := range []struct {
		name   string
		change func(*ListenerPin, *IdentityPin)
	}{
		{"wrong PID", func(l *ListenerPin, _ *IdentityPin) { l.PID++ }},
		{"wrong GID", func(l *ListenerPin, _ *IdentityPin) { l.GID++ }},
		{"missing identity", func(_ *ListenerPin, p *IdentityPin) { *p = IdentityPin{} }},
	} {
		t.Run(alt.name, func(t *testing.T) {
			c, s := unixFixture(t)
			l, ip := ownListener(), p
			alt.change(&l, &ip)
			candidate, err := Capture(context.Background(), c, l, ip)
			if _, ok := candidate.Facts(); ok || !errors.Is(err, ErrUnavailable) {
				t.Fatal("invalid input emitted evidence")
			}
			if n, err := s.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatal("invalid input dispatched work or retained the stream")
			}
		})
	}
}

func TestLocalIncusCaptureCancellationInterruptsPendingRead(t *testing.T) {
	p, _ := witnessJSON(t)
	c, s := unixFixture(t)
	requirePeerPIDFD(t, c)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		out, err := Capture(ctx, c, ownListener(), p)
		if _, ok := out.Facts(); ok {
			done <- errors.New("canceled attempt produced a candidate")
			return
		}
		done <- err
	}()
	if _, err := httpReadRequest(s); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("cancellation got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt pending read")
	}
}
