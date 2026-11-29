package remotedisktelemetry

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"golang.org/x/sys/unix"
)

func testCustodySocketPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	pair := [2]*net.UnixConn{}
	for i, fd := range fds {
		file := os.NewFile(uintptr(fd), "test-reviewed-custody-pair")
		c, err := net.FileConn(file)
		_ = file.Close()
		if err != nil {
			t.Fatal(err)
		}
		pair[i] = c.(*net.UnixConn)
		t.Cleanup(func() { _ = c.Close() })
	}
	return pair[0], pair[1]
}

func testLocalReview(t *testing.T) localReview {
	t.Helper()
	_, scope, _, _, _ := fixture(t)
	return localReview{scope: scope.Scope, inode: scope.DirectoryInode, until: time.Now().UTC().Add(time.Minute),
		serverKey: [32]byte{3}, clientKey: [32]byte{4}}
}

func TestLocalCustodyLeaseBindsReviewAndRevokes(t *testing.T) {
	sender, owner := testCustodySocketPair(t)
	r := testLocalReview(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var verified atomic.Bool
	verified.Store(true)
	calls := new(atomic.Int32)
	exited := make(chan error, 1)
	go func() {
		exited <- serveLocalProofOwner(ctx, owner, r, func(c context.Context) bool {
			calls.Add(1)
			return localLeaseCurrent(c) && verified.Load()
		})
	}()
	lease, err := openLocalCustodyLease(ctx, sender, r, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer lease.close()
	if !lease.current(ctx) || !lease.current(ctx) || calls.Load() != 2 {
		t.Fatal("independent exact proof did not renew")
	}
	verified.Store(false)
	if lease.current(ctx) || lease.lifetime.Err() == nil || calls.Load() != 3 {
		t.Fatal("refusal did not revoke the lease")
	}
	verified.Store(true)
	if lease.current(ctx) || calls.Load() != 3 {
		t.Fatal("a revoked channel was reused")
	}
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("owner channel did not close")
	}
}

func TestLocalCustodyLeaseRejectsScopeAndOwnerMismatch(t *testing.T) {
	sender, owner := testCustodySocketPair(t)
	r := testLocalReview(t)
	if lease, err := openLocalCustodyLease(t.Context(), sender, r, uint32(os.Geteuid())^1); lease != nil || err != ErrLocalDaemonCustody {
		t.Fatal("wrong owner UID accepted")
	}
	foreign := r
	foreign.inode++
	called := new(atomic.Bool)
	go serveLocalProofOwner(t.Context(), owner, foreign, func(context.Context) bool {
		called.Store(true)
		return true
	})
	lease, err := openLocalCustodyLease(t.Context(), sender, r, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer lease.close()
	if lease.current(t.Context()) || called.Load() || lease.lifetime.Err() == nil {
		t.Fatal("cross-review packet was accepted or triggered proof I/O")
	}
}

func TestLocalCustodyLeaseRejectsReplayAndWatchesOwnerDisconnect(t *testing.T) {
	for _, mode := range []string{"stale nonce", "disconnect"} {
		t.Run(mode, func(t *testing.T) {
			sender, owner := testCustodySocketPair(t)
			r := testLocalReview(t)
			lease, err := openLocalCustodyLease(t.Context(), sender, r, uint32(os.Geteuid()))
			if err != nil {
				t.Fatal(err)
			}
			defer lease.close()
			if mode == "disconnect" {
				owner.Close()
			} else {
				done := make(chan struct{})
				go func() {
					defer close(done)
					_ = owner.SetDeadline(time.Now().Add(time.Second))
					if _, ok := readCustodyPacket(owner); !ok {
						return
					}
					_ = writeCustodyPacket(owner, makeCustodyFrame(custodyReplyTag, lease.digest, [32]byte{9}))
				}()
				if lease.current(t.Context()) {
					t.Fatal("replay/unsolicited nonce was accepted")
				}
				<-done
			}
			select {
			case <-lease.lifetime.Done():
			case <-time.After(time.Second):
				t.Fatal("owner disappearance did not revoke without new HTTP I/O")
			}
		})
	}
}

func TestLocalCustodyActualTLSReaderStopsAfterOwnerRevocation(t *testing.T) {
	target, client, review, fixture := testHTTPRoute(t, http.NotFoundHandler())
	lr := localReview{scope: review.Scope, inode: review.DirectoryInode, until: review.ExpiresAt,
		serverKey: review.PeerKeySHA256, clientKey: client.ClientKeySHA256}
	sender, owner := testCustodySocketPair(t)
	lease, err := openLocalCustodyLease(t.Context(), sender, lr, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer lease.close()
	var current atomic.Bool
	current.Store(true)
	go serveLocalProofOwner(t.Context(), owner, lr, func(context.Context) bool { return current.Load() })
	s, err := NewHTTPSender(lease.lifetime, inputForSender(review, client, collectWithLocalProof(lease, func(context.Context) (hostinventory.BoundDirFilesystemSample, bool) {
		return hostinventory.BoundDirFilesystemSample{}, false
	})))
	if err != nil {
		t.Fatal(err)
	}
	// Synthetic disk counters are explicitly isolated in this local fixture.
	// The separate hosted incubator proves the held real ext4 FD path.
	s.cell.observe = func(ctx context.Context, nonce [32]byte, _ time.Time) ([]byte, bool) {
		if !lease.current(ctx) {
			return nil, false
		}
		point := fixture
		point.ObservedAt = time.Now().UTC()
		raw, ok := encode(nonce, point, review.DirectoryInode, review.ExpiresAt)
		return raw, ok && lease.current(ctx)
	}
	trust, err := localSenderTLS(&tls.Config{RootCAs: client.TLS.RootCAs, Certificates: target.TLS.Certificates}, lr, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	server := localSenderServer(s, trust, lease.lifetime)
	defer server.Close()
	stop := context.AfterFunc(lease.lifetime, func() { _ = server.Close() })
	defer stop()
	go func() { _ = server.ServeTLS(l, "", "") }()
	read, err := NewHTTPReader("https://"+l.Addr().String(), review, client)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := read.Read(t.Context(), review); err != nil || got.TotalBytes != fixture.TotalBytes || got.AvailableBytes != 0 {
		t.Fatal("working TLS fixture did not yield the measured zero", got, err)
	}
	waitForSenderSlot(t, s)
	current.Store(false)
	if got, err := read.Read(t.Context(), review); err == nil || got != (DisplayReading{}) {
		t.Fatal("revoked route still returned a record", got, err)
	}
	select {
	case <-lease.lifetime.Done():
	case <-time.After(time.Second):
		t.Fatal("refused proof did not close the TLS service")
	}
}

func TestLocalCustodySampleFailureClosesLeaseIncludingAbortedPrefix(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(strconv.FormatBool(canceled), func(t *testing.T) {
			sender, owner := testCustodySocketPair(t)
			r := testLocalReview(t)
			proof, err := openLocalCustodyLease(t.Context(), sender, r, uint32(os.Geteuid()))
			if err != nil {
				t.Fatal(err)
			}
			defer proof.close()
			var ownerReads atomic.Int32
			go serveLocalProofOwner(t.Context(), owner, r, func(context.Context) bool {
				ownerReads.Add(1)
				return true
			})
			samples := 0
			collect := collectWithLocalProof(proof, func(context.Context) (hostinventory.BoundDirFilesystemSample, bool) {
				samples++
				return hostinventory.BoundDirFilesystemSample{}, false
			})
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			want := int32(1)
			if canceled {
				stop()
				want = 0
			}
			if sample, ok := collect(ctx); ok || proof.lifetime.Err() == nil || ownerReads.Load() != want || int32(samples) != want {
				t.Fatal("failed or canceled sample kept ownership", sample, ownerReads.Load(), samples)
			}
			if _, ok := collect(t.Context()); ok || int32(samples) != want {
				t.Fatal("failed sample revived a spent proof channel")
			}
		})
	}
}

type custodySubprocessReview struct {
	Scope           hostinventory.DirFilesystemScope
	Inode           uint64
	Until           time.Time
	Server, Client  [32]byte
	UID             uint32
	PID             int
	PrivilegedOwner bool
}

func TestLocalCustodyInheritsVerifiedOwnerAcrossProcessBoundary(t *testing.T) {
	testCustodyAcrossProcess(t, testLocalReview(t), false)
}

func testCustodyAcrossProcess(t *testing.T, r localReview, separateUID bool) {
	t.Helper()
	sender, owner := testCustodySocketPair(t)
	inherited, err := sender.File()
	if err != nil {
		t.Fatal(err)
	}
	defer inherited.Close()
	_ = sender.Close()
	files, err := json.Marshal(custodySubprocessReview{
		r.scope, r.inode, r.until, r.serverKey, r.clientKey, uint32(os.Geteuid()), os.Getpid(), separateUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Only fixture metadata and one end of an anonymous socket travel to the
	// new process. Local CI proves the process/pidfd boundary with the same
	// UID; the disposable hosted root fixture also exercises distinct IDs.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if separateUID {
		if os.Geteuid() != 0 || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
			t.Fatal("distinct UID fixture requires the disposable native job")
		}
		// The ordinary Go test binary can live in a private build directory.
		// Make an owned, read/execute-only copy for the temporary non-root
		// child; it receives no daemon access, review files or TLS keys.
		exe = testCustodyUnprivilegedExecutable(t, exe)
	}
	p := exec.CommandContext(ctx, exe, "-test.run=^TestLocalCustodyChildFixture$")
	if separateUID {
		p.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	}
	p.ExtraFiles = []*os.File{inherited}
	p.Env = append(os.Environ(), "GCC_TEST_INHERITED_CUSTODY="+string(files))
	reads := new(atomic.Int32)
	go serveLocalProofOwner(ctx, owner, r, func(context.Context) bool { reads.Add(1); return true })
	if out, err := p.CombinedOutput(); err != nil || reads.Load() != 1 {
		t.Fatalf("inherited owner proof failed: %v / %d / %s", err, reads.Load(), out)
	}
}

func testCustodyUnprivilegedExecutable(t *testing.T, exe string) string {
	t.Helper()
	source, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	f, err := os.CreateTemp("/tmp", "gcc-custody-child-")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	t.Cleanup(func() { _ = os.Remove(path) })
	_, copyErr := io.Copy(f, source)
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		t.Fatal("copy unprivileged fixture executable", copyErr, closeErr)
	}
	if err := os.Chmod(path, 0o555); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLocalCustodyChildFixture(t *testing.T) {
	raw := os.Getenv("GCC_TEST_INHERITED_CUSTODY")
	if raw == "" {
		t.Skip("disposable subprocess fixture only")
	}
	var p custodySubprocessReview
	if json.Unmarshal([]byte(raw), &p) != nil || p.PID != os.Getppid() || p.PID <= 1 || p.PID == os.Getpid() {
		t.Fatal("invalid isolated subprocess ancestry")
	}
	f := os.NewFile(3, "test-native-custody-child")
	c, err := net.FileConn(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := localReview{scope: p.Scope, inode: p.Inode, until: p.Until, serverKey: p.Server, clientKey: p.Client}
	var proof *localCustodyLease
	if p.PrivilegedOwner {
		if p.UID != 0 || os.Geteuid() != 65534 || os.Getegid() != 65534 {
			t.Fatal("fixture owner and sender privileges were not distinct")
		}
		// This is the dedicated hosted dropped-UID subprocess, not the
		// root test process or the actual installed command. Verify the
		// independent receiver hardening on its real current thread.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		before, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
		if err != nil || before == 0 && isolatedLocalSampler() {
			t.Fatal("installed preflight admitted a process before NoNewPrivileges", err)
		}
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil || !isolatedLocalSampler() {
			t.Fatal("kernel-hardened dedicated sender was not eligible for inherited preflight", err)
		}
		strict, e := openPrivilegedLocalCustodyLease(t.Context(), c.(*net.UnixConn), r)
		if e != nil {
			t.Fatal(e)
		}
		proof = strict.localCustodyLease
	} else {
		proof, err = openLocalCustodyLease(t.Context(), c.(*net.UnixConn), r, p.UID)
		if err != nil {
			t.Fatal(err)
		}
	}
	defer proof.close()
	if proof.peer.Pid != int32(p.PID) || !proof.current(t.Context()) {
		t.Fatal("child accepted a false process or failed live proof")
	}
}
