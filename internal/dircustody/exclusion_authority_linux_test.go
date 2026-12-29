//go:build linux

package dircustody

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
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

type fakePlatformFence struct {
	fail atomic.Bool
}

func (f *fakePlatformFence) Verify(context.Context) error {
	if f.fail.Load() {
		return ErrPlatformBoundary
	}
	return nil
}

func (f *fakePlatformFence) Close() error { return nil }

type fakeFenceChecker struct {
	fail atomic.Bool
}

func (f *fakeFenceChecker) VerifyCurrent(context.Context, nativeidentity.DirAllocation) error {
	if f.fail.Load() {
		return ErrHeld
	}
	return nil
}

func makeTestMTLS(t *testing.T, extraServerIPs ...net.IP) (serverTLS, ownerTLS, readerTLS *tls.Config, serverSPKI, ownerSPKI, readerSPKI string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-dir-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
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
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	issue := func(serial int64, cn string, server bool) (*tls.Config, string) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if server {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = append([]net.IP{net.ParseIP("127.0.0.1")}, extraServerIPs...)
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k, Leaf: cert}},
			RootCAs:      pool,
			MinVersion:   tls.VersionTLS13,
		}, writeranchor.CheckpointKey(cert)
	}

	serverTLS, serverSPKI = issue(2, "server", true)
	ownerTLS, ownerSPKI = issue(3, "owner", false)
	readerTLS, readerSPKI = issue(4, "reader", false)
	return
}

func makeExt4TempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", ".dir-excl-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(abs, 0700); err != nil {
		t.Fatal(err)
	}
	return abs
}

func makeProcessStatement(original nativeidentity.DirIncarnation, challenge, deleteClaim, deleteID string) nativeidentity.DirProcessRetirement {
	now := time.Now().UTC()
	return nativeidentity.DirProcessRetirement{
		Version:           nativeidentity.DirProcessRetirementVersion,
		StorageBackend:    nativeidentity.DirStorageBackend,
		OriginalSHA256:    original.Digest(),
		DeleteClaim:       deleteClaim,
		DeleteOperation:   deleteID,
		DeleteOutcome:     "succeeded",
		ResourceID:        original.PreStart.ResourceID,
		CgroupInode:       original.CgroupInode,
		PIDNamespaceInode: original.PIDNamespaceInode,
		CgroupRemoved:     true,
		NamespaceEnded:    true,
		TerminalRecord:    strings.Repeat("b", 64),
		Challenge:         challenge,
		CompletedAt:       now.Add(-time.Second),
		ObservedAt:        now,
		ExpiresAt:         now.Add(5 * time.Second),
	}
}

func TestExclusionAuthorityLifecycleLostACKContinuityAndStaleGeneration(t *testing.T) {
	ownerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, ed25519.SeedSize))
	enforcerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, ed25519.SeedSize))
	custodianKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, ed25519.SeedSize))

	e, original := testEnrollment()
	// Exercise DM-linear capsule fields as well.
	e.Allocation.DeviceMapper = nativeidentity.DirDeviceMapper{
		Name:          "garm-dir-test-0001",
		UUID:          "GARM-DIR-44444444-4444-4444-8444-444444444444",
		DeviceMajor:   254,
		DeviceMinor:   4,
		DiskSequence:  91,
		LinearSectors: e.Allocation.AllocatedBytes / 512,
	}
	e.Allocation.SourceDirectory.DeviceMajor = 254
	e.Allocation.SourceDirectory.DeviceMinor = 4
	original.PreStart.Allocation = e.Allocation
	original.PreStart.Root.DeviceMajor = 254
	original.PreStart.Root.DeviceMinor = 4

	stateDir := makeExt4TempDir(t)
	exclEnroll := ExclusionEnrollment{
		Allocation:       e.Allocation,
		Paths:            e.Paths,
		PolicyGeneration: 1,
		PolicySHA256:     e.PolicySHA256,
	}
	if err := ProvisionExclusion(stateDir, exclEnroll); err != nil {
		t.Fatalf("ProvisionExclusion failed: %v", err)
	}
	// Duplicate provision must fail.
	if err := ProvisionExclusion(stateDir, exclEnroll); !errors.Is(err, ErrHeld) {
		t.Fatalf("expected duplicate ProvisionExclusion to fail, got %v", err)
	}

	platform := &fakePlatformFence{}
	fence := &fakeFenceChecker{}
	boot := e.Allocation.BootID

	auth, err := OpenExclusionAuthority(
		exclEnroll, stateDir,
		ownerKey.Public().(ed25519.PublicKey),
		custodianKey.Public().(ed25519.PublicKey),
		enforcerKey, platform, fence,
	)
	if err != nil {
		t.Fatalf("OpenExclusionAuthority failed: %v", err)
	}
	auth.bootID = func() string { return boot }

	serverTLS, ownerTLS, readerTLS, serverSPKI, ownerSPKI, readerSPKI := makeTestMTLS(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewExclusionServer(ln.Addr().String(), serverTLS, auth, ownerSPKI, readerSPKI)
	if err != nil {
		t.Fatal(err)
	}
	// Allow the loopback TLS handshake to complete on a software-emulated
	// guest so this fixture can exercise continuity and durable retries.
	srv.ReadHeaderTimeout = 15 * time.Second
	srv.ReadTimeout = 20 * time.Second
	srv.WriteTimeout = 30 * time.Second
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })

	ownerClient, err := NewExclusionClient("https://"+ln.Addr().String(), serverSPKI, ownerTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ownerClient.Close()
	readerClient, err := NewExclusionClient("https://"+ln.Addr().String(), serverSPKI, readerTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer readerClient.Close()
	for _, client := range []*ExclusionClient{ownerClient, readerClient} {
		client.http.Timeout = 30 * time.Second
		client.http.Transport.(*http.Transport).TLSHandshakeTimeout = 15 * time.Second
	}

	ctx := t.Context()
	// 1. Issue lease over mTLS and verify signature + PolicyGeneration against enforcer public key.
	leaseReq, err := ownerClient.RequestLease(ctx, e.Allocation, nil)
	if err != nil {
		t.Fatalf("RequestLease failed: %v", err)
	}
	excl, err := nativeidentity.VerifyDirExclusionWithGeneration(leaseReq.Exclusion, enforcerKey.Public().(ed25519.PublicKey), e.PolicySHA256, exclEnroll.PolicyGeneration, leaseReq.Challenge, time.Now().UTC())
	if err != nil || !excl.CoversLease(e.Allocation, e.Paths.Digest(), leaseReq.Challenge, time.Now().UTC()) {
		t.Fatalf("VerifyDirExclusionWithGeneration failed: %v", err)
	}
	if _, err := nativeidentity.VerifyDirExclusionWithGeneration(leaseReq.Exclusion, enforcerKey.Public().(ed25519.PublicKey), e.PolicySHA256, exclEnroll.PolicyGeneration+1, leaseReq.Challenge, time.Now().UTC()); err == nil {
		t.Fatal("lease exclusion verified against wrong policy generation")
	}

	// Reader cannot request lease; owner cannot read status.
	if _, err := readerClient.RequestLease(ctx, e.Allocation, nil); !errors.Is(err, ErrHeld) {
		t.Fatalf("reader role unexpectedly permitted to request lease: %v", err)
	}
	if _, err := ownerClient.Status(ctx); !errors.Is(err, ErrHeld) {
		t.Fatalf("owner role unexpectedly permitted to read status: %v", err)
	}

	// 2. Request retirement permit, then simulate lost ACK with a fresh challenge
	// for the exact same original/delete claim/delete operation.
	deleteClaim := strings.Repeat("a", 64)
	deleteID := "99999999-9999-4999-8999-999999999999"
	ch1 := strings.Repeat("1", 64)
	proc1 := makeProcessStatement(original, ch1, deleteClaim, deleteID)
	rawRetire1, err := ownerClient.RequestRetirement(ctx, original, proc1, ch1)
	if err != nil {
		t.Fatalf("first RequestRetirement failed: %v", err)
	}
	exclRet1, err := nativeidentity.VerifyDirExclusionWithGeneration(rawRetire1, enforcerKey.Public().(ed25519.PublicKey), e.PolicySHA256, exclEnroll.PolicyGeneration, ch1, time.Now().UTC())
	if err != nil || !exclRet1.CoversRetirement(original, e.Paths.Digest(), proc1, time.Now().UTC()) {
		t.Fatalf("retirement exclusion did not verify with policy generation: %v", err)
	}
	if _, err := nativeidentity.VerifyDirExclusionWithGeneration(rawRetire1, enforcerKey.Public().(ed25519.PublicKey), e.PolicySHA256, exclEnroll.PolicyGeneration+1, ch1, time.Now().UTC()); err == nil {
		t.Fatal("retirement exclusion accepted under stale/mismatched policy generation")
	}

	// After retirement authorization, new leases must be refused.
	if _, err := ownerClient.RequestLease(ctx, e.Allocation, nil); !errors.Is(err, ErrHeld) {
		t.Fatalf("lease must be refused after retirement authorization, got %v", err)
	}

	// Lost ACK retry with new challenge for EXACT same operation succeeds.
	ch2 := strings.Repeat("2", 64)
	proc2 := makeProcessStatement(original, ch2, deleteClaim, deleteID)
	rawRetire2, err := ownerClient.RequestRetirement(ctx, original, proc2, ch2)
	if err != nil {
		t.Fatalf("lost-ACK retry RequestRetirement failed: %v", err)
	}
	exclRet2, err := nativeidentity.VerifyDirExclusion(rawRetire2, enforcerKey.Public().(ed25519.PublicKey), e.PolicySHA256, ch2, time.Now().UTC())
	if err != nil || !exclRet2.CoversRetirement(original, e.Paths.Digest(), proc2, time.Now().UTC()) {
		t.Fatalf("lost-ACK retirement exclusion did not verify: %v", err)
	}

	// Mismatched delete operation or replacement original must be rejected.
	ch3 := strings.Repeat("3", 64)
	procWrongOp := makeProcessStatement(original, ch3, deleteClaim, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if _, err := ownerClient.RequestRetirement(ctx, original, procWrongOp, ch3); !errors.Is(err, ErrHeld) {
		t.Fatalf("mismatched delete operation accepted: %v", err)
	}

	// Status reports retire_authorized and exact DM identity.
	st, err := readerClient.Status(ctx)
	if err != nil || st.State != "retire_authorized" || st.DMUUID != e.Allocation.DeviceMapper.UUID || st.AuthorizedDeleteOperation != deleteID {
		t.Fatalf("unexpected exclusion status: %+v err=%v", st, err)
	}

	// 3. Continuity loss (platform fails) permanently holds even if platform later recovers.
	platform.fail.Store(true)
	ch4 := strings.Repeat("4", 64)
	proc4 := makeProcessStatement(original, ch4, deleteClaim, deleteID)
	if _, err := ownerClient.RequestRetirement(ctx, original, proc4, ch4); !errors.Is(err, ErrHeld) {
		t.Fatalf("retirement succeeded despite platform continuity loss: %v", err)
	}
	platform.fail.Store(false)
	if _, err := ownerClient.RequestRetirement(ctx, original, proc4, ch4); !errors.Is(err, ErrHeld) {
		t.Fatalf("temporary green platform snapshot erased continuity loss: %v", err)
	}
	st, err = readerClient.Status(ctx)
	if err != nil || st.State != "held" || st.HoldReason != "policy_continuity_lost" {
		t.Fatalf("expected held policy_continuity_lost, got %+v err=%v", st, err)
	}
}

func TestExclusionAuthorityHoldsOnRebootAndStaleGeneration(t *testing.T) {
	ownerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{21}, ed25519.SeedSize))
	enforcerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{22}, ed25519.SeedSize))
	custodianKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{23}, ed25519.SeedSize))

	for _, tc := range []struct {
		name       string
		trigger    func(boot *string, fence *fakeFenceChecker)
		wantReason string
	}{
		{
			name: "reboot_changes_boot_id",
			trigger: func(boot *string, _ *fakeFenceChecker) {
				*boot = "ffffffff-ffff-4fff-8fff-ffffffffffff"
			},
			wantReason: "boot_id_mismatch_continuity_lost",
		},
		{
			name: "stale_owner_generation",
			trigger: func(_ *string, fence *fakeFenceChecker) {
				fence.fail.Store(true)
			},
			wantReason: "stale_owner_generation",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := testEnrollment()
			dir := makeExt4TempDir(t)
			exclEnroll := ExclusionEnrollment{
				Allocation:       e.Allocation,
				Paths:            e.Paths,
				PolicyGeneration: 2,
				PolicySHA256:     e.PolicySHA256,
			}
			if err := ProvisionExclusion(dir, exclEnroll); err != nil {
				t.Fatal(err)
			}
			platform := &fakePlatformFence{}
			fence := &fakeFenceChecker{}
			boot := e.Allocation.BootID
			auth, err := OpenExclusionAuthority(
				exclEnroll, dir,
				ownerKey.Public().(ed25519.PublicKey),
				custodianKey.Public().(ed25519.PublicKey),
				enforcerKey, platform, fence,
			)
			if err != nil {
				t.Fatal(err)
			}
			auth.bootID = func() string { return boot }
			// First lease succeeds.
			if _, err := auth.IssueLease(t.Context(), ExclusionLeaseRequest{
				Allocation: e.Allocation,
				Challenge:  strings.Repeat("5", 64),
			}); err != nil {
				t.Fatalf("initial lease failed: %v", err)
			}
			// Trigger reboot or stale generation.
			tc.trigger(&boot, fence)
			if _, err := auth.IssueLease(t.Context(), ExclusionLeaseRequest{
				Allocation: e.Allocation,
				Challenge:  strings.Repeat("6", 64),
			}); !errors.Is(err, ErrHeld) {
				t.Fatalf("expected ErrHeld after %s, got %v", tc.name, err)
			}
			st, err := auth.Status(t.Context())
			if err != nil || st.State != "held" || st.HoldReason != tc.wantReason {
				t.Fatalf("status = %+v (err=%v), want held/%s", st, err, tc.wantReason)
			}
		})
	}
}

func TestCustodianBusyStorageRebootAndRestartDuringRetirementDiagnostics(t *testing.T) {
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{31}, ed25519.SeedSize))
	enforcer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{32}, ed25519.SeedSize))
	keeper := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{33}, ed25519.SeedSize))

	t.Run("busy_storage_holds_then_resumes_after_clear_one_release", func(t *testing.T) {
		e, original := testEnrollment()
		dir := makeExt4TempDir(t)
		if err := Provision(dir, e); err != nil {
			t.Fatal(err)
		}
		pins := &testAnchor{head: e.InitialHead}
		busy := true
		withdrawCalls := 0
		withdraw := func(context.Context, nativeidentity.DirIncarnation, remotedisktelemetry.GuardedDirPaths, nativeidentity.DirProcessRetirement, nativeidentity.DirExclusion) error {
			withdrawCalls++
			if busy {
				return remotedisktelemetry.ErrGuardedDirBusy
			}
			return nil
		}
		c, err := open(e, dir, pins, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper, withdraw)
		if err != nil {
			t.Fatal(err)
		}
		req := testRequest(e, original, owner, enforcer)
		if err := c.retire(t.Context(), req); !errors.Is(err, ErrHeld) {
			t.Fatalf("expected ErrHeld on busy storage, got %v", err)
		}
		if pins.calls != 1 {
			t.Fatalf("checkpoint spend count = %d, want exactly 1", pins.calls)
		}
		// Reopen custodian (simulating restart after busy retirement) and verify
		// the durable hold reason, refusal of receipt, and a precise
		// resumable state: the one-use checkpoint is already committed.
		reopened, err := open(e, dir, pins, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper, withdraw)
		if err != nil {
			t.Fatal(err)
		}
		st, err := reopened.Status(t.Context())
		if err != nil || st.State != "retiring_withdraw_pending" || st.HoldReason != "storage_busy" {
			t.Fatalf("unexpected status after busy storage: %+v err=%v", st, err)
		}
		read := RetainedReceiptRequest{original, strings.Repeat("9", 64), req.DeleteClaim, req.DeleteID}
		if _, err := reopened.receipt(t.Context(), read); !errors.Is(err, ErrHeld) {
			t.Fatalf("receipt must be refused on busy storage, got %v", err)
		}
		// While the reference survives, re-driving holds again without a second
		// checkpoint spend and without completing.
		if err := reopened.retire(t.Context(), req); !errors.Is(err, ErrHeld) || pins.calls != 1 || withdrawCalls != 2 {
			t.Fatalf("busy re-drive must hold with one spend, got err=%v spends=%d withdraws=%d", err, pins.calls, withdrawCalls)
		}
		// Operator clears the surviving reference; the same operation resumes
		// and releases exactly once (withdraw checkpoint + terminal publish).
		busy = false
		if err := reopened.retire(t.Context(), req); err != nil {
			t.Fatalf("retire did not resume after clear: %v", err)
		}
		if pins.calls != 2 {
			t.Fatalf("one-use spends = %d, want 2 (withdraw + terminal publish, no re-spend)", pins.calls)
		}
		if withdrawCalls != 3 {
			t.Fatalf("withdraw calls = %d, want 3 (busy, busy, clear)", withdrawCalls)
		}
		reply, err := reopened.receipt(t.Context(), read)
		if err != nil {
			t.Fatalf("receipt after resumed retirement: %v", err)
		}
		if reply.Statement.DeleteOperation != req.DeleteID {
			t.Fatalf("receipt bound to the wrong operation: %q", reply.Statement.DeleteOperation)
		}
	})

	t.Run("restart_during_retirement_vs_after_terminal_and_reboot", func(t *testing.T) {
		e, original := testEnrollment()
		dir := makeExt4TempDir(t)
		if err := Provision(dir, e); err != nil {
			t.Fatal(err)
		}
		// Lost terminal publish ACK (epoch 3) simulates crash after terminal.json write, before publish.
		pins := &testAnchor{head: e.InitialHead, lost: 3}
		withdrawCalls := 0
		c, err := open(e, dir, pins, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper,
			func(context.Context, nativeidentity.DirIncarnation, remotedisktelemetry.GuardedDirPaths, nativeidentity.DirProcessRetirement, nativeidentity.DirExclusion) error {
				withdrawCalls++
				return nil
			})
		if err != nil {
			t.Fatal(err)
		}
		c.bootID = func() string { return e.Allocation.BootID }
		req := testRequest(e, original, owner, enforcer)
		if err := c.retire(t.Context(), req); !errors.Is(err, ErrHeld) {
			t.Fatalf("expected ErrHeld on lost publish ACK, got %v", err)
		}
		// Reopen custodian AFTER simulated reboot (different boot ID!).
		// Because terminal.json + anchor were already committed BEFORE reboot,
		// readback/recover succeeds without re-running physical teardown.
		reopened, err := open(e, dir, pins, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper, nil)
		if err != nil {
			t.Fatal(err)
		}
		reopened.bootID = func() string { return "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" }
		read := RetainedReceiptRequest{original, strings.Repeat("8", 64), req.DeleteClaim, req.DeleteID}
		if err := reopened.recover(t.Context(), read); err != nil {
			t.Fatalf("recover failed after terminal write: %v", err)
		}
		if withdrawCalls != 1 {
			t.Fatalf("withdraw called %d times, want 1", withdrawCalls)
		}
		if _, err := reopened.receipt(t.Context(), read); err != nil {
			t.Fatalf("receipt failed after recovery: %v", err)
		}
		st, err := reopened.Status(t.Context())
		if err != nil || st.State != "retired_published" || st.TerminalCheckpoint == nil || st.WithdrawnOriginal != original.Digest() || st.WithdrawnDeleteClaim != req.DeleteClaim || st.WithdrawnDeleteID != req.DeleteID || !validHash(st.WithdrawnProcessRecord) {
			t.Fatalf("expected retired_published status, got %+v err=%v", st, err)
		}
	})

	t.Run("reboot_alone_cannot_retire_active_allocation", func(t *testing.T) {
		e, original := testEnrollment()
		dir := makeExt4TempDir(t)
		if err := Provision(dir, e); err != nil {
			t.Fatal(err)
		}
		pins := &testAnchor{head: e.InitialHead}
		c, err := open(e, dir, pins, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper,
			func(context.Context, nativeidentity.DirIncarnation, remotedisktelemetry.GuardedDirPaths, nativeidentity.DirProcessRetirement, nativeidentity.DirExclusion) error {
				t.Fatal("withdraw must not run after reboot")
				return nil
			})
		if err != nil {
			t.Fatal(err)
		}
		c.bootID = func() string { return "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" }
		req := testRequest(e, original, owner, enforcer)
		if err := c.retire(t.Context(), req); !errors.Is(err, ErrHeld) {
			t.Fatalf("retire must hold after reboot, got %v", err)
		}
		st, err := c.Status(t.Context())
		if err != nil || st.State != "held" || st.HoldReason != "boot_id_mismatch_requires_reconciliation" {
			t.Fatalf("expected held boot_id_mismatch_requires_reconciliation, got %+v err=%v", st, err)
		}
	})

	t.Run("unproven_observation_holds_and_emits_no_receipt", func(t *testing.T) {
		e, original := testEnrollment()
		e.PolicyGeneration = 3
		dir := makeExt4TempDir(t)
		if err := Provision(dir, e); err != nil {
			t.Fatal(err)
		}
		pins := &testAnchor{head: e.InitialHead}
		c, err := open(e, dir, pins, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper,
			func(context.Context, nativeidentity.DirIncarnation, remotedisktelemetry.GuardedDirPaths, nativeidentity.DirProcessRetirement, nativeidentity.DirExclusion) error {
				// Simulates failed/incomplete Statx or unreadable /proc/<pid>/maps.
				return remotedisktelemetry.ErrGuardedDirObservation
			})
		if err != nil {
			t.Fatal(err)
		}
		req := testRequestWithPolicyGen(e, original, owner, enforcer, e.PolicyGeneration)
		if err := c.retire(t.Context(), req); !errors.Is(err, ErrHeld) {
			t.Fatalf("expected ErrHeld on unproven observation, got %v", err)
		}
		st, err := c.Status(t.Context())
		if err != nil || st.State != "held" || st.HoldReason != "withdraw_failure_requires_reconciliation" {
			t.Fatalf("expected held/withdraw_failure_requires_reconciliation, got %+v err=%v", st, err)
		}
		read := RetainedReceiptRequest{original, strings.Repeat("9", 64), req.DeleteClaim, req.DeleteID}
		if _, err := c.receipt(t.Context(), read); !errors.Is(err, ErrHeld) {
			t.Fatalf("unproven observation must emit no retirement receipt, got %v", err)
		}
	})

	t.Run("stale_policy_generation_refused_and_current_generation_bound_in_receipt", func(t *testing.T) {
		e, original := testEnrollment()
		e.PolicyGeneration = 4
		dir := makeExt4TempDir(t)
		if err := Provision(dir, e); err != nil {
			t.Fatal(err)
		}
		pins := &testAnchor{head: e.InitialHead}
		withdrawCalls := 0
		c, err := open(e, dir, pins, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper,
			func(context.Context, nativeidentity.DirIncarnation, remotedisktelemetry.GuardedDirPaths, nativeidentity.DirProcessRetirement, nativeidentity.DirExclusion) error {
				withdrawCalls++
				return nil
			})
		if err != nil {
			t.Fatal(err)
		}
		// Stale or missing policy generation in exclusion permit must be refused BEFORE anchor spend.
		for _, badGen := range []uint64{0, 3, 5} {
			badReq := testRequestWithPolicyGen(e, original, owner, enforcer, badGen)
			if err := c.retire(t.Context(), badReq); !errors.Is(err, ErrHeld) || pins.calls != 0 || withdrawCalls != 0 {
				t.Fatalf("policy_generation=%d permit was not rejected before spend: err=%v pins=%d withdraw=%d", badGen, err, pins.calls, withdrawCalls)
			}
		}
		// Current policy generation succeeds and binds policy_generation + exclusion_policy_sha256 into the signed receipt.
		goodReq := testRequestWithPolicyGen(e, original, owner, enforcer, e.PolicyGeneration)
		if err := c.retire(t.Context(), goodReq); err != nil || withdrawCalls != 1 {
			t.Fatalf("retire with matching policy generation failed: err=%v withdraw=%d", err, withdrawCalls)
		}
		read := RetainedReceiptRequest{original, strings.Repeat("9", 64), goodReq.DeleteClaim, goodReq.DeleteID}
		rcpt, err := c.receipt(t.Context(), read)
		if err != nil {
			t.Fatalf("receipt failed: %v", err)
		}
		if rcpt.Statement.PolicyGeneration != e.PolicyGeneration || rcpt.Statement.ExclusionPolicySHA != e.PolicySHA256 {
			t.Fatalf("receipt did not bind current policy generation/digest: %+v", rcpt.Statement)
		}
		// Verify against VerifyDirRetirement: current generation passes, stale/different fails.
		proc := makeProcessStatement(original, read.Challenge, read.DeleteClaim, read.DeleteID)
		proc.CompletedAt = rcpt.Statement.CompletedAt.Add(-time.Second)
		ownerRaw := canonical(nativeidentity.DirProcessRetirementEnvelope{
			Statement: proc,
			Signature: signature(owner, proc.Version, proc),
		})
		trust := nativeidentity.DirRetirementTrust{
			OwnerKey:           owner.Public().(ed25519.PublicKey),
			CustodianKey:       keeper.Public().(ed25519.PublicKey),
			Challenge:          read.Challenge,
			DeleteClaim:        read.DeleteClaim,
			DeleteID:           read.DeleteID,
			CheckpointSHA256:   pins.head.CheckpointSHA256,
			CheckpointEpoch:    pins.head.Epoch,
			PolicyGeneration:   e.PolicyGeneration,
			ExclusionPolicySHA: e.PolicySHA256,
		}
		if _, err := nativeidentity.VerifyDirRetirement(ownerRaw, canonical(rcpt), original, trust, time.Now().UTC()); err != nil {
			t.Fatalf("receipt with current policy generation failed verification: %v", err)
		}
		staleTrust := trust
		staleTrust.PolicyGeneration = e.PolicyGeneration + 1
		if _, err := nativeidentity.VerifyDirRetirement(ownerRaw, canonical(rcpt), original, staleTrust, time.Now().UTC()); err == nil {
			t.Fatal("receipt accepted against superseded policy generation")
		}
	})
}

func testRequestWithPolicyGen(e Enrollment, i nativeidentity.DirIncarnation, owner, enforcer ed25519.PrivateKey, policyGen uint64) RetireRequest {
	h := func(c string) string { return strings.Repeat(c, 64) }
	now := time.Now().UTC()
	p := nativeidentity.DirProcessRetirement{
		Version: nativeidentity.DirProcessRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
		OriginalSHA256: i.Digest(), DeleteClaim: h("5"), DeleteOperation: "99999999-9999-4999-8999-999999999999", DeleteOutcome: "succeeded",
		ResourceID: i.PreStart.ResourceID, CgroupInode: i.CgroupInode, PIDNamespaceInode: i.PIDNamespaceInode,
		CgroupRemoved: true, NamespaceEnded: true, TerminalRecord: h("7"), Challenge: h("8"),
		CompletedAt: now, ObservedAt: now, ExpiresAt: now.Add(10 * time.Second),
	}
	x := nativeidentity.DirExclusionStatement{
		Version: nativeidentity.DirExclusionVersion, AllocationSHA256: e.Allocation.Digest(),
		PolicyGeneration: policyGen, PolicySHA256: e.PolicySHA256,
		OriginalSHA256: i.Digest(), DeleteClaim: p.DeleteClaim, DeleteOperation: p.DeleteOperation,
		PathsSHA256: e.Paths.Digest(), Challenge: p.Challenge,
		ObservedAt: now, ExpiresAt: now.Add(10 * time.Second),
	}
	return RetireRequest{
		Original: i, Challenge: p.Challenge, DeleteClaim: p.DeleteClaim, DeleteID: p.DeleteOperation,
		Process:   canonical(nativeidentity.DirProcessRetirementEnvelope{Statement: p, Signature: signature(owner, p.Version, p)}),
		Exclusion: canonical(nativeidentity.DirExclusionEnvelope{Statement: x, Signature: signature(enforcer, x.Version, x)}),
	}
}

func TestCustodianStatusOverMTLS(t *testing.T) {
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{41}, ed25519.SeedSize))
	enforcer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	keeper := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, ed25519.SeedSize))
	e, _ := testEnrollment()
	dir := makeExt4TempDir(t)
	if err := Provision(dir, e); err != nil {
		t.Fatal(err)
	}
	pins := &testAnchor{head: e.InitialHead}
	c, err := open(e, dir, pins, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper, nil)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, _, readerTLS, serverSPKI, ownerSPKI, readerSPKI := makeTestMTLS(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ln.Addr().String(), serverTLS, c, ownerSPKI, readerSPKI)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })

	readerClient, err := NewClient("https://"+ln.Addr().String(), serverSPKI, readerTLS)
	if err != nil {
		t.Fatal(err)
	}
	st, err := readerClient.Status(t.Context())
	if err != nil || st.State != "read_only_recovery" || st.AllocationSHA256 != e.Allocation.Digest() {
		t.Fatalf("unexpected mTLS custodian status: %+v err=%v", st, err)
	}
	inventoryLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := NewInventoryAwareServer(inventoryLn.Addr().String(), serverTLS, c, ownerSPKI, strings.Repeat("8", 64), readerSPKI)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = inventory.ServeTLS(inventoryLn, "", "") }()
	t.Cleanup(func() { _ = inventory.Close() })
	observer, err := NewClient("https://"+inventoryLn.Addr().String(), serverSPKI, readerTLS)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := observer.Status(t.Context())
	if err != nil || actual.AllocationSHA256 != st.AllocationSHA256 {
		t.Fatal(actual, err)
	}
	for _, path := range []string{"/v1/lease", "/v1/retire", "/v1/recover", "/v1/receipt", "/v1/checkpoint"} {
		res, err := observer.http.Post("https://"+inventoryLn.Addr().String()+path, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("inventory role %s returned %d", path, res.StatusCode)
		}
	}

	// Ensure unexpected method fails closed.
	resp, err := readerClient.http.Get("https://" + ln.Addr().String() + "/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("GET /v1/status returned %d, want 403", resp.StatusCode)
	}
}
