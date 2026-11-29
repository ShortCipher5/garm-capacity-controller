//go:build linux

package remotedisktelemetry

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// This cross-layer hosted fixture uses the real daemon -> canonical mount ->
// statfs proof and the real HTTPS reader/sender. The fixture itself selects
// and authenticates the sole disposable Incus guest, not an installed stock
// GARM process; a production owner still needs exact stock allocation proof.
func hostedIncusSenderRoundTrip(t *testing.T, ctx context.Context, review localReview, held *os.File, direct *localIncusDirectoryCustody) func(want bool) {
	t.Helper()
	target, client, binding, _ := testHTTPRoute(t, http.NotFoundHandler())
	defer target.Close()
	review.serverKey, review.clientKey = binding.PeerKeySHA256, client.ClientKeySHA256
	ownerCtx, stop := context.WithDeadline(ctx, review.until)
	t.Cleanup(stop)
	if os.Geteuid() != 0 {
		t.Fatal("hosted composition must run under the test-local native custody owner")
	}
	sender, owner := testCustodySocketPair(t)
	proof, err := openLocalCustodyLease(ownerCtx, sender, review, 0)
	if err != nil {
		t.Fatal("open exact proof channel", err)
	}
	t.Cleanup(proof.close)
	go serveLocalProofOwner(ownerCtx, owner, review, direct.current)

	fd, err := unix.FcntlInt(held.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatal("pin native fixture's same mount FD", err)
	}
	dir := os.NewFile(uintptr(fd), "held-disposable-incus-pool")
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		dir.Close()
		t.Fatal("fixture expected count unavailable", err)
	}
	total := int64(fs.Frsize) * int64(fs.Blocks)
	tlsInput := &tls.Config{RootCAs: client.TLS.RootCAs, Certificates: target.TLS.Certificates}
	addr := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- serveLocalWithProof(ownerCtx, dir, review, tlsInput, proof, func(ctx context.Context, network, fixed string) (net.Listener, error) {
			if network != "tcp4" || fixed != localListenAddr {
				t.Error("sender tried a non-loopback or alternate production bind")
				return nil, ErrLocalStartup
			}
			l, e := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
			if e == nil {
				addr <- l.Addr().String()
			}
			return l, e
		})
	}()

	var address string
	select {
	case address = <-addr:
	case err := <-done:
		t.Fatal("exact fixture custody did not start the real listener", err)
	case <-time.After(5 * time.Second):
		t.Fatal("fixture listener startup timed out")
	}
	t.Cleanup(func() {
		stop()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("fixture sender did not stop")
		}
	})
	pinned := Review{Scope: review.scope, DirectoryInode: review.inode, ExpiresAt: review.until, PeerKeySHA256: review.serverKey}
	reader, err := NewHTTPReader("https://"+address, pinned, client)
	if err != nil {
		t.Fatal("construct exact read-only client", err)
	}
	return func(want bool) {
		t.Helper()
		got, err := reader.Read(ownerCtx, pinned)
		if want && (err != nil || got.TotalBytes != total || got.AvailableBytes <= 0 || got.AvailableBytes > got.TotalBytes) {
			t.Fatalf("real sender did not report the expected runner mount: got %d/%d want total %d: %v", got.AvailableBytes, got.TotalBytes, total, err)
		}
		if !want {
			if err == nil || got != (DisplayReading{}) {
				t.Fatal("revoked mount produced an observation", got, err)
			}
			select {
			case <-proof.lifetime.Done():
			case <-time.After(time.Second):
				t.Fatal("proof loss did not revoke the local display lease")
			}
		}
	}
}
