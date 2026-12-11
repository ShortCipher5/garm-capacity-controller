//go:build linux

package dirfence

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func testAllocation(idHex, domainHex, keyHex, epochHex, scopeHex, fsUUID string, mountID, backingIno uint64) nativeidentity.DirAllocation {
	return nativeidentity.DirAllocation{
		Version:             nativeidentity.DirStagedAllocationVersion,
		StorageBackend:      nativeidentity.DirStorageBackend,
		ID:                  idHex,
		RequestKey:          idHex,
		Controller:          "controller",
		RepositoryID:        "11111111-1111-4111-8111-111111111111",
		GroupID:             "22222222-2222-4222-8222-222222222222",
		Host:                "host-a",
		GARMPoolID:          "33333333-3333-4333-8333-333333333333",
		NativeProject:       "default",
		NativePool:          "isolated",
		NativeServerKey:     keyHex,
		NativeOrigin:        strings.Repeat("d", 64),
		NativeScope:         strings.Repeat("e", 64),
		DomainID:            domainHex,
		PolicyDigest:        strings.Repeat("6", 64),
		OwnerIncarnation:    epochHex,
		OwnerScopeSHA256:    scopeHex,
		BootID:              "44444444-4444-4444-8444-444444444444",
		KernelRelease:       "6.12.1-fixture",
		MountNamespaceInode: 1,
		BackingDirectory:    nativeidentity.DirMount{MountID: 19, Inode: 80, DeviceMajor: 253},
		BackingFile:         nativeidentity.DirMount{MountID: 19, Inode: backingIno, DeviceMajor: 253},
		SourceDirectory:     nativeidentity.DirMount{MountID: mountID, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		FilesystemUUID:      fsUUID,
		LoopIndex:           9,
		DiskSequence:        33,
		AllocatedBytes:      1 << 30,
	}
}

func setupFenceMTLS(t *testing.T, svc *Service, initialKey ...string) (endpoint, serverSPKI string, ownerTLS, readerTLS, promoterTLS *tls.Config, cleanup func()) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fence-test-ca"},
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
	srvCert, srvLeaf := mint(2, "fence-srv", true)
	ownerCert, ownerLeaf := mint(3, "fence-owner", false)
	readerCert, readerLeaf := mint(4, "fence-reader", false)
	promoterCert, promoterLeaf := mint(5, "fence-promoter", false)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvTLS := &tls.Config{Certificates: []tls.Certificate{srvCert}, RootCAs: roots, MinVersion: tls.VersionTLS13}
	roles := ServerRoles{
		OwnerSPKI:    writeranchor.CheckpointKey(ownerLeaf),
		ReaderSPKI:   writeranchor.CheckpointKey(readerLeaf),
		PromoterSPKI: writeranchor.CheckpointKey(promoterLeaf),
	}
	if len(initialKey) != 0 {
		roles.WriterEnrollmentRequestKey = initialKey[0]
	}
	httpSrv, err := NewServer(ln.Addr().String(), srvTLS, svc, roles)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = httpSrv.ServeTLS(ln, "", "")
	}()
	return "https://" + ln.Addr().String(),
		writeranchor.CheckpointKey(srvLeaf),
		&tls.Config{Certificates: []tls.Certificate{ownerCert}, RootCAs: roots, MinVersion: tls.VersionTLS13},
		&tls.Config{Certificates: []tls.Certificate{readerCert}, RootCAs: roots, MinVersion: tls.VersionTLS13},
		&tls.Config{Certificates: []tls.Certificate{promoterCert}, RootCAs: roots, MinVersion: tls.VersionTLS13},
		func() {
			_ = httpSrv.Close()
			<-done
		}
}

func TestDirFenceSerializationPromotionAndRollbackResistance(t *testing.T) {
	ctx := t.Context()
	root, err := os.MkdirTemp(".", ".dir-fence-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	root, err = filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	anchorDir := filepath.Join(root, "anchor")
	stateDir := filepath.Join(root, "state")
	if err := os.Mkdir(anchorDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(anchorDir, "fence.db")
	binding := writeranchor.Binding{
		Authority: strings.Repeat("1", 64),
		Scope:     strings.Repeat("2", 64),
		Lineage:   strings.Repeat("3", 64),
	}
	gen1 := testAllocation(
		strings.Repeat("a", 64), strings.Repeat("f", 64), strings.Repeat("c", 64),
		strings.Repeat("1", 64), strings.Repeat("2", 64), "55555555-5555-4555-8555-555555555555", 20, 82,
	)
	gen2 := testAllocation(
		strings.Repeat("b", 64), strings.Repeat("e", 64), strings.Repeat("9", 64),
		strings.Repeat("4", 64), strings.Repeat("5", 64), "66666666-6666-4666-8666-666666666666", 21, 83,
	)

	rec1, err := Provision(ctx, ProvisionConfig{
		JournalPath: journalPath,
		StateDir:    stateDir,
		Binding:     binding,
		Initial:     gen1,
	})
	if err != nil || rec1.Epoch != 1 {
		t.Fatalf("Provision failed: %+v %v", rec1, err)
	}

	// Read-only preflight succeeds.
	pref, err := Preflight(ctx, OpenConfig{
		JournalPath: journalPath,
		StateDir:    stateDir,
		Binding:     binding,
		PinnedHead:  rec1.Head,
	})
	if err != nil || pref.Head != rec1.Head {
		t.Fatalf("Preflight failed: %+v %v", pref, err)
	}

	svc, err := Open(ctx, OpenConfig{
		JournalPath: journalPath,
		StateDir:    stateDir,
		Binding:     binding,
		PinnedHead:  rec1.Head,
		HoldTTL:     2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	endpoint, serverSPKI, ownerTLS, readerTLS, promoterTLS, stopSrv := setupFenceMTLS(t, svc)

	ownerClient, err := NewClient(endpoint, serverSPKI, ownerTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ownerClient.Close()
	readerClient, err := NewClient(endpoint, serverSPKI, readerTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer readerClient.Close()
	promoterClient, err := NewClient(endpoint, serverSPKI, promoterTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer promoterClient.Close()

	// Role separation: owner cannot promote; reader cannot promote or acquire dispatch.
	if _, err := ownerClient.Promote(ctx, gen1.Digest(), gen2); err == nil {
		t.Fatal("owner role was allowed to promote")
	}
	if _, err := readerClient.Promote(ctx, gen1.Digest(), gen2); err == nil {
		t.Fatal("reader role was allowed to promote")
	}
	if err := readerClient.WithCurrent(ctx, gen1, func(context.Context) error { return nil }); err == nil {
		t.Fatal("reader role was allowed to acquire dispatch")
	}
	enrollEndpoint, enrollSPKI, _, enrollTLS, _, stopEnrollment := setupFenceMTLS(t, svc, gen1.RequestKey)
	defer stopEnrollment()
	enroller, err := NewClient(enrollEndpoint, enrollSPKI, enrollTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer enroller.Close()
	var lease DispatchLease
	if err := ownerClient.post(ctx, RouteAcquireDispatch, VerifyRequest{Allocation: gen1}, &lease); err != nil {
		t.Fatal(err)
	}
	if err := enroller.post(ctx, RouteReleaseDispatch, ReleaseRequest{HoldID: lease.HoldID}, &struct{}{}); err == nil {
		t.Fatal("enrollment peer released the owner's generation hold")
	}
	if err := ownerClient.post(ctx, RouteReleaseDispatch, ReleaseRequest{HoldID: lease.HoldID}, &struct{}{}); err != nil {
		t.Fatal(err)
	}
	if err := enroller.WithCurrent(ctx, gen1, func(context.Context) error {
		if _, err := promoterClient.Promote(ctx, gen1.Digest(), gen2); err == nil {
			t.Fatal("physical generation advanced during first writer enrollment")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Reader & owner both confirm gen1 is current.
	if err := readerClient.VerifyCurrent(ctx, gen1); err != nil {
		t.Fatalf("reader VerifyCurrent(gen1) failed: %v", err)
	}
	if err := ownerClient.VerifyCurrent(ctx, gen1); err != nil {
		t.Fatalf("owner VerifyCurrent(gen1) failed: %v", err)
	}

	// Promotion MUST be blocked while WithCurrent holds constructive dispatch!
	err = ownerClient.WithCurrent(ctx, gen1, func(gateCtx context.Context) error {
		if _, err := promoterClient.Promote(ctx, gen1.Digest(), gen2); err == nil {
			t.Fatal("promotion succeeded during active constructive dispatch")
		}
		return gateCtx.Err()
	})
	if err != nil {
		t.Fatalf("WithCurrent failed: %v", err)
	}

	// Invalid successor reusing DomainID must be rejected.
	badNext := gen2
	badNext.DomainID = gen1.DomainID
	if _, err := promoterClient.Promote(ctx, gen1.Digest(), badNext); err == nil {
		t.Fatal("promotion accepted duplicate DomainID")
	}

	// After dispatch finishes, promotion advances the monotonic anchor to epoch 2.
	rec2, err := promoterClient.Promote(ctx, gen1.Digest(), gen2)
	if err != nil || rec2.Epoch != 2 || rec2.PreviousAllocationSHA != gen1.Digest() {
		t.Fatalf("Promote(gen1->gen2) failed: %+v %v", rec2, err)
	}

	// Superseded gen1 owner is now permanently rejected!
	if err := ownerClient.VerifyCurrent(ctx, gen1); !errors.Is(err, ErrSuperseded) {
		t.Fatalf("superseded gen1 passed VerifyCurrent: %v", err)
	}
	if err := ownerClient.WithCurrent(ctx, gen1, func(context.Context) error {
		t.Fatal("superseded gen1 executed dispatch")
		return nil
	}); !errors.Is(err, ErrSuperseded) {
		t.Fatalf("superseded gen1 passed WithCurrent: %v", err)
	}
	// Current gen2 passes.
	if err := ownerClient.VerifyCurrent(ctx, gen2); err != nil {
		t.Fatalf("gen2 failed VerifyCurrent: %v", err)
	}
	if err := enroller.WithCurrent(ctx, gen2, func(context.Context) error { return nil }); err == nil {
		t.Fatal("first enrollment peer acquired a hold on a successor")
	}

	stopSrv()
	if err := svc.Close(); err != nil {
		t.Fatal(err)
	}

	// Restart with stale Epoch-1 pinned head MUST fail (rollback resistance!).
	if _, err := Open(ctx, OpenConfig{
		JournalPath: journalPath,
		StateDir:    stateDir,
		Binding:     binding,
		PinnedHead:  rec1.Head,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale Epoch-1 startup pin did not fail closed: %v", err)
	}

	// Restart with current Epoch-2 pinned head succeeds and still rejects gen1.
	svc2, err := Open(ctx, OpenConfig{
		JournalPath: journalPath,
		StateDir:    stateDir,
		Binding:     binding,
		PinnedHead:  rec2.Head,
	})
	if err != nil {
		t.Fatalf("reopen at Epoch 2 failed: %v", err)
	}
	defer svc2.Close()
	if _, err := svc2.VerifyCurrent(ctx, gen1); !errors.Is(err, ErrSuperseded) {
		t.Fatalf("restarted fence accepted rolled-back gen1: %v", err)
	}
	if head, err := svc2.VerifyCurrent(ctx, gen2); err != nil || head != rec2.Head {
		t.Fatalf("restarted fence rejected gen2: %+v %v", head, err)
	}
}
