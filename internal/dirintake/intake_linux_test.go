//go:build linux

package dirintake

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedinit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func testDrainTarget() admission.GuardedDirDrainTarget {
	h := func(c string) string { return strings.Repeat(c, 64) }
	a := nativeidentity.DirAllocation{
		Version:             nativeidentity.DirStagedAllocationVersion,
		StorageBackend:      nativeidentity.DirStorageBackend,
		ID:                  h("a"),
		RequestKey:          h("a"),
		RepositoryID:        "11111111-1111-4111-8111-111111111111",
		GroupID:             "22222222-2222-4222-8222-222222222222",
		GARMPoolID:          "33333333-3333-4333-8333-333333333333",
		Controller:          "controller",
		Host:                "host-a",
		NativeProject:       "default",
		NativePool:          "isolated",
		NativeServerKey:     h("c"),
		NativeOrigin:        h("d"),
		NativeScope:         h("e"),
		DomainID:            h("f"),
		PolicyDigest:        h("6"),
		OwnerIncarnation:    h("1"),
		OwnerScopeSHA256:    h("2"),
		BootID:              "44444444-4444-4444-8444-444444444444",
		KernelRelease:       "6.12.1-fixture",
		MountNamespaceInode: 1,
		BackingDirectory:    nativeidentity.DirMount{MountID: 19, Inode: 80, DeviceMajor: 253},
		BackingFile:         nativeidentity.DirMount{MountID: 19, Inode: 82, DeviceMajor: 253},
		SourceDirectory:     nativeidentity.DirMount{MountID: 20, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		FilesystemUUID:      "55555555-5555-4555-8555-555555555555",
		LoopIndex:           9,
		DiskSequence:        33,
		AllocatedBytes:      1 << 30,
	}
	pre := nativeidentity.DirPreStart{
		Allocation:      a,
		ParentClaim:     h("1"),
		CreateClaim:     h("2"),
		CreateOperation: "66666666-6666-4666-8666-666666666666",
		ResourceID:      "77777777-7777-4777-8777-777777777777",
		Root:            nativeidentity.DirMount{MountID: 20, Inode: 21, DeviceMajor: 7, DeviceMinor: 9},
		NativeName:      "runner-original",
	}
	orig := nativeidentity.DirIncarnation{
		PreStart:          pre,
		StartClaim:        h("3"),
		StartOperation:    "88888888-8888-4888-8888-888888888888",
		RootGeneration:    a.FilesystemUUID,
		PIDNamespaceInode: 10,
		CgroupInode:       20,
	}
	return admission.GuardedDirDrainTarget{
		Original: orig,
		RunnerID: 123,
		Job: cihealth.JobKey{
			Attempt: cihealth.AttemptKey{
				Source:       "github.example",
				RepositoryID: 30,
				WorkflowID:   40,
				RunID:        50,
				Attempt:      2,
			},
			JobID: 60,
		},
		CompletedAt: time.Now().UTC().Add(-2 * time.Second).Truncate(time.Millisecond),
	}
}

type fixtureAuthority struct {
	signer   ed25519.PrivateKey
	epoch    string
	mu       sync.Mutex
	closed   map[string]time.Time // originalSHA -> closedAt
	settled  atomic.Bool
	revoked  atomic.Bool
	lifetime time.Duration
}

func (a *fixtureAuthority) sign(req AuthorityRequest, closedAt time.Time) (DirIntakeFenceEnvelope, error) {
	fenceID, err := DeterministicFenceID(req.Target, a.epoch)
	if err != nil {
		return DirIntakeFenceEnvelope{}, err
	}
	now := time.Now().UTC()
	life := a.lifetime
	if life == 0 {
		life = 5 * time.Second
	}
	stmt := DirIntakeFenceStatement{
		Version:               DirIntakeFenceVersion,
		OriginalSHA256:        req.Target.Original.Digest(),
		AllocationSHA256:      req.Target.Original.PreStart.Allocation.Digest(),
		RunnerID:              req.Target.RunnerID,
		RunnerName:            req.Target.Original.PreStart.NativeName,
		Job:                   req.Target.Job,
		CompletedAt:           req.Target.CompletedAt,
		LocalSettlementSHA256: req.LocalSettlementSHA256,
		FenceID:               fenceID,
		Challenge:             req.Challenge,
		ClosedAt:              closedAt,
		ObservedAt:            now,
		ExpiresAt:             now.Add(life),
	}
	return SignDirIntakeFence(stmt, a.signer)
}

func (a *fixtureAuthority) CloseAndSettle(_ context.Context, req AuthorityRequest) (DirIntakeFenceEnvelope, error) {
	if a.revoked.Load() || !a.settled.Load() {
		return DirIntakeFenceEnvelope{}, ErrIntakePending
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed == nil {
		a.closed = map[string]time.Time{}
	}
	orig := req.Target.Original.Digest()
	at, ok := a.closed[orig]
	if !ok {
		at = time.Now().UTC()
		a.closed[orig] = at
	}
	return a.sign(req, at)
}

func (a *fixtureAuthority) VerifyClosed(_ context.Context, req AuthorityRequest) (DirIntakeFenceEnvelope, error) {
	if a.revoked.Load() || !a.settled.Load() {
		return DirIntakeFenceEnvelope{}, ErrIntakePending
	}
	a.mu.Lock()
	at, ok := a.closed[req.Target.Original.Digest()]
	a.mu.Unlock()
	if !ok {
		return DirIntakeFenceEnvelope{}, ErrIntakePending
	}
	return a.sign(req, at)
}

func TestDefaultStockGitHubGARMFailsClosed(t *testing.T) {
	coord := NewCoordinator(CoordinatorConfig{Authority: nil})
	target := testDrainTarget()
	if _, err := coord.CloseAndSettle(t.Context(), target); !errors.Is(err, ErrUpstreamIntakeContractMissing) {
		t.Fatalf("expected ErrUpstreamIntakeContractMissing, got %v", err)
	}
	if _, err := coord.VerifyClosed(t.Context(), target); !errors.Is(err, ErrUpstreamIntakeContractMissing) {
		t.Fatalf("expected ErrUpstreamIntakeContractMissing, got %v", err)
	}
	if err := coord.WithClosed(t.Context(), target, strings.Repeat("a", 64), func(context.Context) error {
		t.Fatal("dispatch ran without intake authority")
		return nil
	}); !errors.Is(err, ErrUpstreamIntakeContractMissing) {
		t.Fatalf("expected ErrUpstreamIntakeContractMissing, got %v", err)
	}
}

func TestLocalGuestSettlementVerification(t *testing.T) {
	root := t.TempDir()
	target := testDrainTarget()
	pre := target.Original.PreStart
	rootRel := filepath.Join("containers", pre.NativeName, "rootfs")
	journalDir := filepath.Join(root, rootRel, "var", "lib", "garm-capacity", pre.ResourceID)
	if err := os.MkdirAll(journalDir, 0700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(journalDir, "state.json")

	// Missing journal -> pending.
	if _, err := readSettlementRecordFromRoot(root, rootRel, pre.Allocation.DomainID, pre.ResourceID); !errors.Is(err, ErrIntakePending) {
		t.Fatalf("missing settlement did not stay pending: %v", err)
	}

	writeState := func(r protectedinit.Record, mode os.FileMode) {
		t.Helper()
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, append(raw, '\n'), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(statePath, mode); err != nil {
			t.Fatal(err)
		}
	}

	good := protectedinit.Record{
		Domain:                  pre.Allocation.DomainID,
		Incarnation:             pre.ResourceID,
		LauncherSHA256:          strings.Repeat("d", 64),
		State:                   "process_tree_exited_unqualified",
		At:                      time.Now().UTC(),
		ExitCode:                0,
		JobCompletionAuthorized: false,
		GuestNetworkClosed:      true,
	}

	// Unclosed guest network -> pending.
	bad := good
	bad.GuestNetworkClosed = false
	writeState(bad, 0600)
	if _, err := readSettlementRecordFromRoot(root, rootRel, pre.Allocation.DomainID, pre.ResourceID); !errors.Is(err, ErrIntakePending) {
		t.Fatalf("open guest network accepted: %v", err)
	}

	// Wrong incarnation (same-name replacement root) -> pending.
	bad = good
	bad.Incarnation = "99999999-9999-4999-8999-999999999999"
	writeState(bad, 0600)
	if _, err := readSettlementRecordFromRoot(root, rootRel, pre.Allocation.DomainID, pre.ResourceID); !errors.Is(err, ErrIntakePending) {
		t.Fatalf("wrong incarnation accepted: %v", err)
	}

	// World-readable file -> rejected.
	writeState(good, 0644)
	if _, err := readSettlementRecordFromRoot(root, rootRel, pre.Allocation.DomainID, pre.ResourceID); !errors.Is(err, ErrIntakePending) {
		t.Fatalf("world-readable state file accepted: %v", err)
	}

	// Authentic root-only 0600 settlement record -> verified digest.
	writeState(good, 0600)
	sha, err := readSettlementRecordFromRoot(root, rootRel, pre.Allocation.DomainID, pre.ResourceID)
	if err != nil || !validHex32(sha) {
		t.Fatalf("authentic settlement record rejected: %q %v", sha, err)
	}
}

func TestIntakeAuthorityMTLSFlowAndFailureCases(t *testing.T) {
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	pub := signer.Public().(ed25519.PublicKey)
	backend := &fixtureAuthority{signer: signer, epoch: strings.Repeat("e", 64)}
	backend.settled.Store(true)

	// Mint three distinct certs under one test CA: server, owner client, reader client.
	srv, ownerTLS, readerTLS := setupIntakeMTLS(t, backend)
	defer srv.Close()

	serverSPKI := writeranchor.CheckpointKey(srv.cert)
	ownerClient, err := NewAuthorityClient(srv.url, serverSPKI, ownerTLS, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer ownerClient.Close()
	readerClient, err := NewAuthorityClient(srv.url, serverSPKI, readerTLS, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer readerClient.Close()

	target := testDrainTarget()
	localSHA := strings.Repeat("7", 64)

	// Reader role CANNOT call CloseAndSettle (role separation).
	if _, err := readerClient.CloseAndSettle(t.Context(), target, localSHA); err == nil {
		t.Fatal("reader role was allowed to close intake")
	}

	ownerCoord := NewCoordinator(CoordinatorConfig{
		Authority:              ownerClient,
		RequireLocalSettlement: true,
		LocalObserver: func(context.Context, nativeidentity.DirPreStart) (string, error) {
			return localSHA, nil
		},
		PollInterval: 20 * time.Millisecond,
	})
	writerCoord := NewCoordinator(CoordinatorConfig{
		Authority:              readerClient,
		RequireLocalSettlement: true,
		LocalObserver: func(context.Context, nativeidentity.DirPreStart) (string, error) {
			return localSHA, nil
		},
	})

	// 1. Delayed/unsettled work -> pending, VerifyClosed fails.
	backend.settled.Store(false)
	if _, err := ownerCoord.CloseAndSettle(t.Context(), target); !errors.Is(err, ErrIntakePending) {
		t.Fatalf("unsettled work did not hold: %v", err)
	}
	backend.settled.Store(true)

	// 2. CloseAndSettle succeeds and is idempotent on duplicate calls.
	fence1, err := ownerCoord.CloseAndSettle(t.Context(), target)
	if err != nil || !validHex32(fence1) {
		t.Fatalf("CloseAndSettle failed: %q %v", fence1, err)
	}
	fence2, err := ownerCoord.CloseAndSettle(t.Context(), target)
	if err != nil || fence2 != fence1 {
		t.Fatalf("duplicate CloseAndSettle changed fence: %q vs %q (%v)", fence1, fence2, err)
	}

	// 3. Writer reader role verifies the exact same fence ID.
	verifiedFence, err := writerCoord.VerifyClosed(t.Context(), target)
	if err != nil || verifiedFence != fence1 {
		t.Fatalf("writer VerifyClosed mismatch: %q vs %q (%v)", verifiedFence, fence1, err)
	}

	// 4. Same-name replacement with different RunnerID or different OriginalSHA must conflict.
	replacement := target
	replacement.RunnerID = 999
	if _, err := ownerCoord.CloseAndSettle(t.Context(), replacement); !errors.Is(err, ErrIntakeConflict) {
		t.Fatalf("same-name replacement with different runner ID did not conflict: %v", err)
	}
	recycled := target
	recycled.Original.PIDNamespaceInode = 99999
	if _, err := ownerCoord.CloseAndSettle(t.Context(), recycled); !errors.Is(err, ErrIntakeConflict) {
		t.Fatalf("different original reusing runner ID did not conflict: %v", err)
	}

	// 5. WithClosed holds fence across dispatch and succeeds while authority stays valid.
	dispatched := 0
	if err := ownerCoord.WithClosed(t.Context(), target, fence1, func(gateCtx context.Context) error {
		if gateCtx.Err() != nil {
			return gateCtx.Err()
		}
		dispatched++
		time.Sleep(35 * time.Millisecond)
		return gateCtx.Err()
	}); err != nil || dispatched != 1 {
		t.Fatalf("WithClosed failed unexpectedly: err=%v dispatched=%d", err, dispatched)
	}

	// 6. Revoking authority mid-WithClosed cancels gateContext immediately!
	canceled := make(chan struct{})
	err = ownerCoord.WithClosed(t.Context(), target, fence1, func(gateCtx context.Context) error {
		backend.revoked.Store(true)
		select {
		case <-gateCtx.Done():
			close(canceled)
			return gateCtx.Err()
		case <-time.After(time.Second):
			return errors.New("gateContext was not canceled on revocation")
		}
	})
	if err == nil {
		t.Fatal("revoked authority mid-dispatch succeeded")
	}
	select {
	case <-canceled:
	default:
		t.Fatal("gateContext did not cancel on mid-dispatch revocation")
	}
	backend.revoked.Store(false)

	// 7. Excessive fence lifetime (>10s) is rejected.
	backend.lifetime = 30 * time.Second
	if _, err := writerCoord.VerifyClosed(t.Context(), target); err == nil {
		t.Fatal("excessive fence lifetime accepted")
	}
}

type intakeTestServer struct {
	url   string
	cert  *x509.Certificate
	close func()
}

func (s *intakeTestServer) Close() { s.close() }

func setupIntakeMTLS(t *testing.T, backend AuthorityBackend) (*intakeTestServer, *tls.Config, *tls.Config) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "intake-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	mint := func(serial int64, cn string, server bool) (tls.Certificate, *x509.Certificate) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if server {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}, leaf
	}

	srvCert, srvLeaf := mint(2, "intake-server", true)
	ownerCert, ownerLeaf := mint(3, "intake-owner", false)
	readerCert, readerLeaf := mint(4, "intake-reader", false)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvTLS := &tls.Config{Certificates: []tls.Certificate{srvCert}, RootCAs: roots, MinVersion: tls.VersionTLS13}
	httpSrv, err := NewAuthorityServer(ln.Addr().String(), srvTLS, backend, writeranchor.CheckpointKey(ownerLeaf), writeranchor.CheckpointKey(readerLeaf))
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = httpSrv.ServeTLS(ln, "", "")
	}()
	ownerTLS := &tls.Config{Certificates: []tls.Certificate{ownerCert}, RootCAs: roots, MinVersion: tls.VersionTLS13}
	readerTLS := &tls.Config{Certificates: []tls.Certificate{readerCert}, RootCAs: roots, MinVersion: tls.VersionTLS13}
	return &intakeTestServer{
		url:  "https://" + ln.Addr().String(),
		cert: srvLeaf,
		close: func() {
			_ = httpSrv.Close()
			<-done
		},
	}, ownerTLS, readerTLS
}
