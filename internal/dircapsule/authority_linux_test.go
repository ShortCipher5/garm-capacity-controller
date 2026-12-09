//go:build linux

package dircapsule

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeids"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"golang.org/x/sys/unix"
)

func TestPausedCapsuleUsesPrivateNetworkAndOnlyExactMounts(t *testing.T) {
	spec := HostSpec{RuntimeRoot: "/runtime", NativeSHA256: strings.Repeat("a", 64), BrokerPrefix: "10.99.31.1/30", BrokerPort: 9448}
	record := nativeids.Record{BirthID: strings.Repeat("b", 64), UIDStart: 100000000, Count: nativeids.BlockSize}
	args := nspawnArgs(spec, record, "/mount", "/control")
	joined := strings.Join(args, " ")
	for _, required := range []string{"--private-network", "--private-users=100000000:16777216", "--read-only",
		"--bind=/mount:" + StoragePath + ":norbind,idmap", "--bind=/control:" + ControlPath + ":norbind", StagePath} {
		if !strings.Contains(joined, required) {
			t.Fatalf("missing %q", required)
		}
	}
	for _, forbidden := range []string{"--network-veth", "--network-namespace-path", "--network-interface", "/dev/zfs", "/var/lib/incus", "/run/systemd/private"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("unexpected export %q", forbidden)
		}
	}
	if spec.BrokerAddress() != "10.99.31.1:9448" {
		t.Fatal("private listener changed")
	}
	spec.BrokerPrefix = "8.8.8.9/30"
	if spec.BrokerAddress() != "" {
		t.Fatal("public address accepted")
	}
}

func TestCapsuleExt4StateRefusesDaemonAdoption(t *testing.T) {
	root := t.TempDir()
	if err := prepareNativeState(root); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(root, "incus", "server.key")
	if err := os.WriteFile(key, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareNativeState(root); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "incus", "database"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := prepareNativeState(root); err == nil {
		t.Fatal("existing daemon database was accepted")
	}
}

func TestCapsuleListenerHandoffRejectsWrongNamespace(t *testing.T) {
	control, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(control[1])
	f := os.NewFile(uintptr(control[0]), "guardian-fixture")
	peer, err := net.FileConn(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	file, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := unix.Sendmsg(control[1], []byte{'L'}, unix.UnixRights(int(file.Fd())), nil, 0); err != nil {
		t.Fatal(err)
	}
	wrongNamespace, err := os.Open("/proc/self/ns/user")
	if err != nil {
		t.Fatal(err)
	}
	defer wrongNamespace.Close()
	if adopted, err := receiveListener(peer.(*net.UnixConn), wrongNamespace, listener.Addr().String()); err == nil {
		adopted.Close()
		t.Fatal("listener was accepted without matching the capsule network namespace")
	}
}

func TestEgressJournalDoesNotReopenAllocationOrLease(t *testing.T) {
	root := t.TempDir()
	key, lease := strings.Repeat("a", 64), strings.Repeat("b", 64)
	dir, err := openJournal(root, key, lease)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRecord(dir, "attachment.json", "original"); err != nil {
		t.Fatal(err)
	}
	if _, err := openJournal(root, key, strings.Repeat("c", 64)); err == nil {
		t.Fatal("replacement lease was minted")
	}
	if _, err := openJournal(root, strings.Repeat("d", 64), lease); err == nil {
		t.Fatal("old lease moved to another allocation")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "attachment.json"))
	if err != nil || string(raw) != "\"original\"\n" {
		t.Fatalf("retained record changed: %q %v", raw, err)
	}
}

func TestRetainedGuardianIntervalThroughPinnedReadEndpoint(t *testing.T) {
	tlsSeed, broker, writer := testsupport.NativeTLS(t, http.NotFoundHandler())
	proofTLS := tlsSeed.TLS.Clone()
	proofTLS.RootCAs = broker.RootCAs
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{31}, ed25519.SeedSize))
	pin := dirintake.ContinuityPin{PublicKeyHex: hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		LeaseID: strings.Repeat("a", 64), EnforcementSHA256: strings.Repeat("b", 64)}
	binding := dirintake.ContinuityBinding{
		AllocationSHA256: strings.Repeat("c", 64), RunnerName: "runner-a", RunnerID: 10,
		OwnerIncarnation: strings.Repeat("d", 64), OwnerScopeSHA256: strings.Repeat("e", 64),
		PolicyDigest: strings.Repeat("f", 64), BootID: "fixture-boot",
	}
	var live atomic.Bool
	live.Store(true)
	a := &authority{pin: pin, binding: binding, key: key, now: time.Now, start: time.Now().Add(-time.Second), live: func(context.Context) bool { return live.Load() }}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := dirintake.NewContinuityReadServer(ln.Addr().String(), proofTLS,
		dirintake.TLSServerPin(broker), dirintake.TLSServerPin(writer), a.read)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close() })
	endpoint := "https://" + ln.Addr().String()
	client, err := dirintake.NewContinuityClient(endpoint, dirintake.TLSServerPin(proofTLS), broker, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	query := dirintake.ContinuityRequest{Binding: binding, LeaseID: pin.LeaseID,
		EnforcementSHA256: pin.EnforcementSHA256, Challenge: strings.Repeat("7", 64)}
	opening, err := client.Read(t.Context(), query)
	if err != nil || pin.VerifyOpening(&opening, binding, time.Now().UTC()) != nil {
		t.Fatalf("existing verifier did not accept the opening envelope: %v", err)
	}
	writerClient, err := dirintake.NewContinuityClient(endpoint, dirintake.TLSServerPin(proofTLS), writer, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer writerClient.Close()
	if err := writerClient.VerifyStart(t.Context(), binding, &opening); err != nil {
		t.Fatalf("writer could not independently cover START: %v", err)
	}
	closing := query
	closing.Challenge = strings.Repeat("8", 64)
	closing.MustCoverThrough = time.Now().UTC()
	covered, err := client.Read(t.Context(), closing)
	if err != nil || covered.Statement.ContinuousThrough.Before(closing.MustCoverThrough) ||
		!covered.Statement.StartedAt.Equal(opening.Statement.StartedAt) {
		t.Fatalf("closing envelope did not cover original interval: %v", err)
	}
	wrong := query
	wrong.Binding.OwnerIncarnation = strings.Repeat("1", 64)
	if _, err := client.Read(t.Context(), wrong); err == nil {
		t.Fatal("wrong owner generation signed")
	}
	wrong = query
	wrong.MustCoverThrough = time.Now().UTC().Add(time.Hour)
	if _, err := client.Read(t.Context(), wrong); err == nil {
		t.Fatal("future interval signed")
	}
	live.Store(false)
	if _, err := client.Read(t.Context(), query); err == nil {
		t.Fatal("detached relay continued the interval")
	}
	live.Store(true)
	if _, err := client.Read(t.Context(), query); err == nil {
		t.Fatal("an interrupted interval reopened")
	}
	if pin.VerifyOpening(&opening, binding, opening.Statement.ObservedAt) != nil {
		t.Fatal("authority loss changed the already verified opening")
	}
}

func TestRelayCarriesBytesOnlyToPinnedMTLSBroker(t *testing.T) {
	broker, guardianTLS, otherTLS := testsupport.NativeTLS(t, http.NotFoundHandler())
	serverTLS := broker.TLS.Clone()
	serverTLS.RootCAs = guardianTLS.RootCAs
	underlying, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { underlying.Close() })
	upstream, err := dirintake.NewBrokerRelayListener(underlying, serverTLS, dirintake.TLSServerPin(guardianTLS))
	if err != nil {
		t.Fatal(err)
	}
	httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "runner.example:443" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, "fixed broker")
	})}
	go httpServer.Serve(upstream)
	t.Cleanup(func() { httpServer.Close() })
	address := upstream.Addr().String()
	for _, trust := range []bool{true, false} {
		tlsConfig := guardianTLS
		if !trust {
			tlsConfig = otherTLS
		}
		dialer, err := dirintake.NewBrokerRelayDialer(address, tlsConfig, dirintake.TLSServerPin(serverTLS))
		if err != nil {
			t.Fatal(err)
		}
		guest, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		proxy := startRelay(t.Context(), guest, func(ctx context.Context) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", address)
		})
		conn, err := net.Dial("tcp", guest.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(conn, "CONNECT runner.example:443 HTTP/1.1\r\nHost: runner.example:443\r\nConnection: close\r\n\r\n")
		reply, _ := io.ReadAll(conn)
		conn.Close()
		proxy.close()
		if bytes.Contains(reply, []byte("fixed broker")) != trust {
			t.Fatalf("unexpected fixed relay result for trusted=%v: %q", trust, reply)
		}
	}
}
