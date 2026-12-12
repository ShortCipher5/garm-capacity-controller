//go:build linux

package tier1writer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirfence"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	common "github.com/cloudbase/garm-provider-common/params"
)

type acceptanceIntakeBackend struct {
	signer  ed25519.PrivateKey
	epoch   string
	mu      sync.Mutex
	closed  map[string]time.Time
	settled atomic.Bool
	revoked atomic.Bool
}

func (b *acceptanceIntakeBackend) sign(req dirintake.AuthorityRequest, closedAt time.Time) (dirintake.DirIntakeFenceEnvelope, error) {
	fenceID, err := dirintake.DeterministicFenceID(req.Target, b.epoch)
	if err != nil {
		return dirintake.DirIntakeFenceEnvelope{}, err
	}
	now := time.Now().UTC()
	return dirintake.SignDirIntakeFence(dirintake.DirIntakeFenceStatement{
		Version:               dirintake.DirIntakeFenceVersion,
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
		ExpiresAt:             now.Add(5 * time.Second),
	}, b.signer)
}

func (b *acceptanceIntakeBackend) CloseAndSettle(_ context.Context, req dirintake.AuthorityRequest) (dirintake.DirIntakeFenceEnvelope, error) {
	if b.revoked.Load() || !b.settled.Load() {
		return dirintake.DirIntakeFenceEnvelope{}, dirintake.ErrIntakePending
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed == nil {
		b.closed = map[string]time.Time{}
	}
	key := req.Target.Original.Digest()
	at, ok := b.closed[key]
	if !ok {
		at = time.Now().UTC()
		b.closed[key] = at
	}
	return b.sign(req, at)
}

func (b *acceptanceIntakeBackend) VerifyClosed(_ context.Context, req dirintake.AuthorityRequest) (dirintake.DirIntakeFenceEnvelope, error) {
	if b.revoked.Load() || !b.settled.Load() {
		return dirintake.DirIntakeFenceEnvelope{}, dirintake.ErrIntakePending
	}
	b.mu.Lock()
	at, ok := b.closed[req.Target.Original.Digest()]
	b.mu.Unlock()
	if !ok {
		return dirintake.DirIntakeFenceEnvelope{}, dirintake.ErrIntakePending
	}
	return b.sign(req, at)
}

func spkiOf(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	cert, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return writeranchor.CheckpointKey(cert)
}

func startFixtureDirFence(t *testing.T, f *activeWriterFixture, initial nativeidentity.DirAllocation) (*dirfence.Service, *dirfence.Client, *dirfence.Client, *dirfence.Client, func()) {
	t.Helper()
	ctx := t.Context()
	root, err := os.MkdirTemp(".", ".dir-accept-fence-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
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
		Scope:     dirfence.ScopeKey(initial),
		Lineage:   strings.Repeat("3", 64),
	}
	rec, err := dirfence.Provision(ctx, dirfence.ProvisionConfig{
		JournalPath: journalPath,
		StateDir:    stateDir,
		Binding:     binding,
		Initial:     initial,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := dirfence.Open(ctx, dirfence.OpenConfig{
		JournalPath: journalPath,
		StateDir:    stateDir,
		Binding:     binding,
		PinnedHead:  rec.Head,
	})
	if err != nil {
		t.Fatal(err)
	}
	srvTLS, _ := f.pki.mintTLS(t, "fence-srv-"+initial.Host, false)
	ownerTLS, _ := f.pki.mintTLS(t, "fence-owner-"+initial.Host, true)
	readerTLS, _ := f.pki.mintTLS(t, "fence-reader-"+initial.Host, true)
	promoterTLS, _ := f.pki.mintTLS(t, "fence-promoter-"+initial.Host, true)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvTLS.RootCAs = f.pki.roots
	roles := dirfence.ServerRoles{
		OwnerSPKI:    spkiOf(t, ownerTLS),
		ReaderSPKI:   spkiOf(t, readerTLS),
		PromoterSPKI: spkiOf(t, promoterTLS),
	}
	if f.birthHosts[initial.Host] != nil || slices.ContainsFunc(f.extraRoutes, func(r fixturePoolRoute) bool { return r.host == initial.Host && r.first != nil }) {
		roles.WriterEnrollmentRequestKey = initial.RequestKey
	}
	httpSrv, err := dirfence.NewServer(ln.Addr().String(), srvTLS, svc, roles)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = httpSrv.ServeTLS(ln, "", "")
	}()
	ep := "https://" + ln.Addr().String()
	srvSPKI := spkiOf(t, srvTLS)
	mkClient := func(trust *tls.Config) *dirfence.Client {
		trust.RootCAs = f.pki.roots
		c, err := dirfence.NewClient(ep, srvSPKI, trust)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	cleanup := func() {
		_ = httpSrv.Close()
		<-done
		_ = svc.Close()
	}
	t.Cleanup(cleanup)
	return svc, mkClient(ownerTLS), mkClient(readerTLS), mkClient(promoterTLS), cleanup
}

func startFixtureIntakeServer(t *testing.T, f *activeWriterFixture, backend *acceptanceIntakeBackend) (*dirintake.Coordinator, *dirintake.Coordinator) {
	t.Helper()
	srvTLS, _ := f.pki.mintTLS(t, "intake-srv", false)
	ownerTLS, _ := f.pki.mintTLS(t, "intake-owner", true)
	readerTLS, _ := f.pki.mintTLS(t, "intake-reader", true)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvTLS.RootCAs = f.pki.roots
	httpSrv, err := dirintake.NewAuthorityServer(ln.Addr().String(), srvTLS, backend,
		spkiOf(t, ownerTLS),
		spkiOf(t, readerTLS))
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = httpSrv.ServeTLS(ln, "", "")
	}()
	t.Cleanup(func() {
		_ = httpSrv.Close()
		<-done
	})
	ep := "https://" + ln.Addr().String()
	srvSPKI := spkiOf(t, srvTLS)
	pub := backend.signer.Public().(ed25519.PublicKey)
	ownerTLS.RootCAs = f.pki.roots
	readerTLS.RootCAs = f.pki.roots
	ownerClient, err := dirintake.NewAuthorityClient(ep, srvSPKI, ownerTLS, pub)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ownerClient.Close)
	readerClient, err := dirintake.NewAuthorityClient(ep, srvSPKI, readerTLS, pub)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(readerClient.Close)
	return dirintake.NewCoordinator(dirintake.CoordinatorConfig{Authority: ownerClient}),
		dirintake.NewCoordinator(dirintake.CoordinatorConfig{Authority: readerClient})
}

// TestGuardedDirAcceptanceMatrixExercisesRealFenceIntakeAndRollback verifies
// independent generation fencing, rollback resistance across restored SQLite
// snapshots, real mTLS dirintake coordination, headroom distinctions,
// authority revocation, and no stock/ZFS fallback.
func TestGuardedDirAcceptanceMatrixExercisesRealFenceIntakeAndRollback(t *testing.T) {
	ctx := t.Context()
	f := setupActiveTier1BackendFixture(t, nativeidentity.DirStorageBackend, true)
	srv, writerServer := startTestWriterServer(t, ctx, f, f.writer1TLS)
	store := srv.Store()

	mkWriterClient := func(trust *tls.Config) *Client {
		c, err := NewClient(ClientConfig{Endpoint: writerServer.URL, ServerLeafFingerprint: f.writer1FP}, trust)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	allocator, provider, operator := mkWriterClient(f.allocatorTLS), mkWriterClient(f.gatewayTLS), mkWriterClient(f.operatorTLS)

	cfgA := f.lifecycleOwner.Connection
	cfgA.StorageBackend = nativeidentity.DirStorageBackend
	cfgB := f.dirOwnerB.Connection
	aEpoch, err := nativeidentity.ObserveOwnerEpoch(ctx, cfgA)
	if err != nil {
		t.Fatal(err)
	}
	bEpoch, err := nativeidentity.ObserveOwnerEpoch(ctx, cfgB)
	if err != nil {
		t.Fatal(err)
	}
	a := fixtureDirAllocation(f, aEpoch)
	a.Version, a.RequestKey = nativeidentity.DirStagedAllocationVersion, a.ID
	b := fixtureDirAllocation(f, bEpoch)
	b.Version, b.ID, b.RequestKey = nativeidentity.DirStagedAllocationVersion, strings.Repeat("b", 64), strings.Repeat("b", 64)
	b.Host, b.RepositoryID, b.GARMPoolID = "host-b", f.repoB, f.poolB

	// Real independent generation fences (outside writer SQLite restore domain).
	_, _, fenceReaderA, fencePromoterA, _ := startFixtureDirFence(t, f, a)
	_, _, fenceReaderB, _, _ := startFixtureDirFence(t, f, b)

	// Real mTLS intake closure authority (separate owner & writer reader roles).
	intakeBackend := &acceptanceIntakeBackend{
		signer: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize)),
		epoch:  strings.Repeat("f", 64),
	}
	ownerIntake, writerIntake := startFixtureIntakeServer(t, f, intakeBackend)

	owner := &turnoverDirOwner{private: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))}
	owner.writer.Store(mkWriterClient(f.dirOwnerTLS))
	ownerLeaf := nativeidentity.Fingerprint(cfgA.TLS.Certificates[0].Certificate[0])
	dispatchHandler := GuardedDirOwnerHandler(nil, owner, ownerLeaf)
	f.dirOwnerDispatch.Store(&dispatchHandler)
	dispatch, err := NewGuardedDirOwnerClient(cfgA.Endpoint, cfgA.OwnerServerLeaf, cfgA.TLS)
	if err != nil {
		t.Fatal(err)
	}

	var headroomMode atomic.Int32 // 0=ok(64GiB), 1=low(1MiB), 2=zero(0), 3=stale, 4=wrong_mount
	var allowStorage atomic.Bool
	storageKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	makeCustody := func(alloc nativeidentity.DirAllocation) *dircustody.Client {
		s, trust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			now := time.Now().UTC()
			send := func(v any) {
				raw, _ := json.Marshal(v)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(raw)
			}
			if r.URL.Path == "/v1/lease" {
				var in dircustody.LeaseRequest
				if json.NewDecoder(r.Body).Decode(&in) != nil {
					w.WriteHeader(400)
					return
				}
				lease := nativeidentity.DirLeaseStatement{
					Version: nativeidentity.DirLeaseVersion, StorageBackend: nativeidentity.DirStorageBackend,
					AllocationSHA256: alloc.Digest(), Challenge: in.Challenge, ObservedAt: now, ExpiresAt: now.Add(8 * time.Second),
				}
				if in.PreStart != nil {
					lease.PreStartSHA256 = in.PreStart.Digest()
				}
				free := uint64(64 << 30)
				dirMount := alloc.BackingDirectory
				obsAt, expAt := now, now.Add(8*time.Second)
				switch headroomMode.Load() {
				case 1:
					free = 1 << 20 // low
				case 2:
					free = 0 // confirmed zero
				case 3:
					obsAt = now.Add(-30 * time.Second)
					expAt = now.Add(-25 * time.Second) // stale witness
				case 4:
					dirMount.MountID++ // wrong mount
				}
				sample := nativeidentity.DirHeadroomStatement{
					Version: nativeidentity.DirHeadroomVersion, StorageBackend: nativeidentity.DirStorageBackend,
					AllocationSHA256: alloc.Digest(), BackingDirectory: dirMount, AvailableBytes: free,
					Challenge: in.Challenge, ObservedAt: obsAt, ExpiresAt: expAt,
				}
				send(dircustody.LeaseReply{
					Lease:    nativeidentity.DirLeaseEnvelope{Statement: lease, Signature: dirFixtureSign(storageKey, lease.Version, lease)},
					Headroom: nativeidentity.DirHeadroomEnvelope{Statement: sample, Signature: dirFixtureSign(storageKey, sample.Version, sample)},
				})
				return
			}
			var in dircustody.RetainedReceiptRequest
			if !allowStorage.Load() || alloc.Host != "host-a" || json.NewDecoder(r.Body).Decode(&in) != nil || in.Original.PreStart.Allocation != alloc {
				w.WriteHeader(409)
				return
			}
			head := writeranchor.Head{Epoch: 2, CheckpointSHA256: strings.Repeat("e", 64)}
			switch r.URL.Path {
			case "/v1/checkpoint":
				send(head)
			case "/v1/receipt":
				st := nativeidentity.DirStorageRetirement{
					Version: nativeidentity.DirStorageRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
					OriginalSHA256: in.Original.Digest(), AllocationSHA256: alloc.Digest(),
					DeleteClaim: in.DeleteClaim, DeleteOperation: in.DeleteID,
					LoopIndex: alloc.LoopIndex, OriginalDiskSeq: alloc.DiskSequence,
					LoopResult: nativeidentity.DirLoopWithdrawn, BackingResult: nativeidentity.DirBackingRetired,
					SurvivingReferences: nativeidentity.DirSurvivingReferencesNone,
					TerminalRecord:      strings.Repeat("f", 64), CheckpointSHA256: head.CheckpointSHA256,
					CheckpointEpoch: head.Epoch, Challenge: in.Challenge,
					CompletedAt: now, ObservedAt: now, ExpiresAt: now.Add(10 * time.Second),
				}
				send(nativeidentity.DirStorageRetirementEnvelope{Statement: st, Signature: dirFixtureSign(storageKey, st.Version, st)})
			default:
				w.WriteHeader(409)
			}
		}))
		out, err := dircustody.NewClient(s.URL, writeranchor.CheckpointKey(s.Certificate()), trust)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	jitA := stockjit.Policy{MetadataURL: "https://stock.invalid/api/v1/metadata", ControllerID: f.controllerID, PoolID: f.poolA, GitHubURL: "https://github.example/example/repo"}
	metadataA, err := stockjit.NewManaged(ctx, jitA, f.dirStockSource)
	if err != nil {
		t.Fatal(err)
	}
	defer metadataA.Close()
	sourceB := f.dirStockSource
	sourceB.Pool = f.poolB
	jitB := jitA
	jitB.PoolID, jitB.GitHubURL = f.poolB, "https://github.example/example/repo-b"
	metadataB, err := stockjit.NewManaged(ctx, jitB, sourceB)
	if err != nil {
		t.Fatal(err)
	}
	defer metadataB.Close()

	pinA := admission.GuardedDirRoute{Allocation: a, OwnerKey: hex.EncodeToString(owner.private.Public().(ed25519.PublicKey)), StorageKey: hex.EncodeToString(storageKey.Public().(ed25519.PublicKey)), FreeFloor: 1 << 20}
	pinB := admission.GuardedDirRoute{Allocation: b, OwnerKey: hex.EncodeToString(owner.private.Public().(ed25519.PublicKey)), StorageKey: hex.EncodeToString(storageKey.Public().(ed25519.PublicKey)), FreeFloor: 1 << 20}
	observe := func(src stockidentity.Configuration) func(context.Context, admission.StockProviderAuthority) (stockidentity.Observation, error) {
		return func(ctx context.Context, _ admission.StockProviderAuthority) (stockidentity.Observation, error) {
			return stockidentity.Observe(ctx, src)
		}
	}
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	ownerB := &lostDirProviderAcknowledgement{}
	entries := []GuardedDirWriterEnrollment{
		{
			Route: pinA, Lease: makeCustody(a), Reader: makeCustody(a), Fence: fenceReaderA, Intake: writerIntake,
			OwnerEndpoint: cfgA.Endpoint, OwnerTLS: cfgA.TLS, CreateSigner: signer, ObservePool: observe(f.dirStockSource),
			Provider: &GuardedDirProviderEnrollment{Policy: f.lifecycleOwner.Policy, Metadata: metadataA, Stock: f.dirStockSource, Owner: dispatch},
		},
		{
			Route: pinB, Lease: makeCustody(b), Reader: makeCustody(b), Fence: fenceReaderB, Intake: writerIntake,
			OwnerEndpoint: cfgB.Endpoint, OwnerTLS: cfgB.TLS, CreateSigner: signer, ObservePool: observe(sourceB),
			Provider: &GuardedDirProviderEnrollment{Policy: f.dirOwnerB.Policy, Metadata: metadataB, Stock: sourceB, Owner: ownerB},
		},
	}

	// Before attaching dir writer, InstalledStatus.RetirementCustodyReady MUST be false.
	stBefore, err := operator.InstalledStatus(ctx)
	if err != nil || stBefore.RetirementCustodyReady {
		t.Fatalf("expected RetirementCustodyReady=false before dir attachment, got %+v %v", stBefore, err)
	}
	if err := srv.AttachGuardedDirWriter(ctx, entries); err != nil {
		t.Fatal(err)
	}
	// After attaching with real independent generation fences, dir-only RetirementCustodyReady MUST be true!
	stReady, err := operator.InstalledStatus(ctx)
	if err != nil || !stReady.RetirementCustodyReady {
		t.Fatalf("expected dir-only RetirementCustodyReady=true with independent fences, got %+v %v", stReady, err)
	}

	issueGrant := func(alloc nativeidentity.DirAllocation, auth admission.StockProviderAuthority, hostSeq int64, tag string) error {
		state, err := store.ReadBrokerGrantState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		p := state.PoolProfiles[alloc.GARMPoolID]
		now := time.Now().UTC()
		batch := admission.BrokerGrantBatch{
			ID: DeterministicOperationID("accept-grant", tag), PolicyRevision: state.Policy.Revision,
			ExpectedSequence: state.Sequence, EvidenceNotBefore: &now,
			Grants: []admission.BrokerGrantSpec{{
				Authority: auth, Host: alloc.Host, HostBindingSequence: hostSeq,
				Resources: p.Resources, Execution: p.Execution, ExpiresAt: now.Add(time.Minute),
			}},
		}
		_, err = allocator.IssueGuardedDirGrant(ctx, GuardedDirGrantRequest{
			MutationHeader: MutationHeader{OperationID: batch.ID, Generation: 1},
			RequestKey:     alloc.RequestKey, Batch: batch,
			LeaseRequest: dircustody.LeaseRequest{Challenge: strings.Repeat("c", 64)},
		})
		return err
	}

	// 1. No fallback to ordinary stock/ZFS IssueGrants for a guarded dir pool!
	{
		state, err := store.ReadBrokerGrantState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		p := state.PoolProfiles[f.poolA]
		now := time.Now().UTC()
		batch := admission.BrokerGrantBatch{
			ID: DeterministicOperationID("stock-fallback", "blocked"), PolicyRevision: state.Policy.Revision,
			ExpectedSequence: state.Sequence, EvidenceNotBefore: &now,
			Grants: []admission.BrokerGrantSpec{{
				Authority: f.authA, Host: a.Host, HostBindingSequence: f.hostBindingSeq,
				Resources: p.Resources, Execution: p.Execution, ExpiresAt: now.Add(time.Minute),
			}},
		}
		if _, err := allocator.IssueGrants(ctx, batch.ID, 1, batch); err == nil {
			t.Fatal("ordinary stock IssueGrants bypassed guarded dir route")
		}
	}

	// 2. Low, confirmed zero, stale witness, and wrong-mount headroom all block placement!
	for _, tc := range []struct {
		name string
		mode int32
	}{
		{"low_headroom", 1},
		{"zero_headroom", 2},
		{"stale_witness", 3},
		{"wrong_mount", 4},
	} {
		headroomMode.Store(tc.mode)
		if err := issueGrant(a, f.authA, f.hostBindingSeq, tc.name); err == nil {
			t.Fatalf("%s did not block dir grant issuance", tc.name)
		}
	}
	headroomMode.Store(0)

	// Simulate a host/VM disk snapshot of the cleanly closed Gen-1 active v33
	// writer database (for rollback testing against the independent dirfence).
	backupDir := testsupport.ProtectedTempDir(t)
	backupPath := filepath.Join(backupDir, "writer-restored-gen1.db")
	writerServer.Close()
	if err := srv.Close(); err != nil {
		t.Fatalf("clean writer close before snapshot failed: %v", err)
	}
	rawDB, err := os.ReadFile(f.dbPath)
	if err != nil {
		t.Fatalf("read cleanly closed DB failed: %v", err)
	}
	if err := os.WriteFile(backupPath, rawDB, 0600); err != nil {
		t.Fatalf("write Gen-1 snapshot failed: %v", err)
	}
	// Restart live writer and re-attach routes & clients.
	srv, writerServer = startTestWriterServer(t, ctx, f, f.writer1TLS)
	store = srv.Store()
	if err := srv.AttachGuardedDirWriter(ctx, entries); err != nil {
		t.Fatalf("re-attach after restart failed: %v", err)
	}
	allocator, provider, operator = mkWriterClient(f.allocatorTLS), mkWriterClient(f.gatewayTLS), mkWriterClient(f.operatorTLS)
	owner.writer.Store(mkWriterClient(f.dirOwnerTLS))

	// 3. Issue A's sole slot grant and admit + start A; verify B is blocked at cap 1.
	if err := issueGrant(a, f.authA, f.hostBindingSeq, "a-slot"); err != nil {
		t.Fatalf("A grant failed: %v", err)
	}
	f.dirStockCreatesVisible.Store(true)
	state, _ := store.ReadBrokerGrantState(ctx)
	profA := state.PoolProfiles[f.poolA]
	osName, arch, toolURL := string(common.Linux), string(common.Amd64), "https://stock.invalid/runner-linux-x64.tar.gz"
	bootA := common.BootstrapInstance{
		Name: "runner-original", PoolID: f.poolA, RepoURL: jitA.GitHubURL, MetadataURL: jitA.MetadataURL,
		JitConfigEnabled: true, InstanceToken: "fixture-token", CallbackURL: "https://stock.invalid/api/callback",
		OSType: common.Linux, OSArch: common.Amd64, Flavor: profA.Execution.Flavor, Image: profA.Execution.Image,
		Tools: []common.RunnerApplicationDownload{{OS: &osName, Architecture: &arch, DownloadURL: &toolURL}},
	}
	opA := admission.Tier1GatewayCreateOperationID(f.authA, bootA.Name)
	if _, err := provider.CreateStockProvider(ctx, opA, 1, bootA, f.authA); err == nil {
		t.Fatal("lost CREATE ACK returned success")
	}
	recA, err := provider.RecoverStockProviderCreate(ctx, 1, bootA, f.authA)
	if err != nil || recA.Handle == "" || owner.creates.Load() != 1 {
		t.Fatalf("exact START recovery failed: %+v %v", recA, err)
	}
	if err := issueGrant(b, f.authB, f.dirHostBindingSeqB, "b-blocked-by-cap"); err == nil {
		t.Fatal("B took sole slot while A held it")
	}

	// 4. Drain held while assignment unobserved, and STILL held after completion while intake unsettled/revoked!
	delOpA, err := gatewayDeleteOperationID(f.authA, recA.Handle)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := provider.DeleteStockProviderWithReason(ctx, delOpA, 1, recA.Handle, f.authA); err == nil || resp.BlockedReason != gateway.NativeStockBlockedDirIntake || owner.retireWrites.Load() != 0 {
		t.Fatalf("drain not held before job observation: %+v %v", resp, err)
	}
	observeFixtureDirJob(t, store, pinA, defaultFixtureJob(f), 1)
	// Completion recorded, but intake authority still reports unsettled -> MUST stay held!
	if resp, err := provider.DeleteStockProviderWithReason(ctx, delOpA, 1, recA.Handle, f.authA); err == nil || resp.BlockedReason != gateway.NativeStockBlockedDirIntake || owner.retireWrites.Load() != 0 {
		t.Fatalf("completion without intake closure allowed retirement: %+v %v", resp, err)
	}

	// Settle intake via real mTLS ownerIntake coordinator for the exact original drain target!
	dirOwnerClientLeaf := nativeidentity.Fingerprint(f.dirOwnerTLS.Certificates[0].Certificate[0])
	target, err := store.ReadActiveGuardedDirDrainTarget(ctx, pinA, 1, dirOwnerClientLeaf)
	if err != nil {
		t.Fatalf("ReadActiveGuardedDirDrainTarget failed: %v", err)
	}
	intakeBackend.settled.Store(true)
	if _, err := ownerIntake.CloseAndSettle(ctx, target); err != nil {
		t.Fatalf("CloseAndSettle failed: %v", err)
	}
	// Same-name replacement with different numeric RunnerID MUST conflict!
	sameNameWrongID := target
	sameNameWrongID.RunnerID = 999
	if _, err := ownerIntake.CloseAndSettle(ctx, sameNameWrongID); !errors.Is(err, dirintake.ErrIntakeConflict) {
		t.Fatalf("same-name replacement did not conflict: %v", err)
	}

	// Revoke intake authority -> retirement MUST stay held!
	intakeBackend.revoked.Store(true)
	if resp, err := provider.DeleteStockProviderWithReason(ctx, delOpA, 1, recA.Handle, f.authA); err == nil || resp.BlockedReason != gateway.NativeStockBlockedDirIntake || owner.retireWrites.Load() != 0 {
		t.Fatalf("revoked intake authority allowed retirement: %+v %v", resp, err)
	}
	intakeBackend.revoked.Store(false)

	// Allow intake + storage retirement -> exact single release!
	allowStorage.Store(true)
	rel1, err := provider.DeleteStockProviderWithReason(ctx, delOpA, 1, recA.Handle, f.authA)
	if err != nil || rel1.Receipt.Outcome != gateway.DeletionReleased || owner.retireWrites.Load() != 1 {
		t.Fatalf("expected atomic single release, got %+v %v writes=%d", rel1, err, owner.retireWrites.Load())
	}
	// Replay DELETE -> exact same receipt, zero extra writes, no double release!
	rel2, err := provider.DeleteStockProviderWithReason(ctx, delOpA, 1, recA.Handle, f.authA)
	if err != nil || rel2.Receipt != rel1.Receipt || owner.retireWrites.Load() != 1 {
		t.Fatalf("replayed DELETE mutated state: %+v %v writes=%d", rel2, err, owner.retireWrites.Load())
	}

	// 5. Independent generation fence promotion + rollback resistance:
	// Promote host-a's independent dirfence to Generation 2!
	aNext := a
	aNext.ID = strings.Repeat("d", 64)
	aNext.RequestKey = aNext.ID
	aNext.DomainID = strings.Repeat("1", 64)
	aNext.NativeServerKey = strings.Repeat("2", 64)
	aNext.OwnerIncarnation = strings.Repeat("3", 64)
	aNext.OwnerScopeSHA256 = strings.Repeat("4", 64)
	aNext.FilesystemUUID = "99999999-9999-4999-8999-999999999999"
	aNext.SourceDirectory.MountID++
	aNext.BackingFile.Inode++
	if _, err := fencePromoterA.Promote(ctx, a.Digest(), aNext); err != nil {
		t.Fatalf("Promote(a -> aNext) failed: %v", err)
	}

	// Now host-a's superseded Generation-1 writer/status MUST immediately see RetirementCustodyReady=false!
	stSuperseded, err := operator.InstalledStatus(ctx)
	if err != nil || stSuperseded.RetirementCustodyReady {
		t.Fatalf("superseded generation still reported RetirementCustodyReady=true: %+v %v", stSuperseded, err)
	}
	// And a writer restored from the older Gen-1 SQLite backup MUST be rejected on AttachGuardedDirWriter
	// because the independent dirfence outside the writer restore domain is at Epoch 2!
	restoredSrv, err := NewServer(ctx, ServerConfig{Database: backupPath, IdentityFile: f.idPath, ServerTLS: f.writer1TLS})
	if err != nil {
		t.Fatalf("NewServer on restored backup failed: %v", err)
	}
	defer restoredSrv.Close()
	if err := restoredSrv.AttachGuardedDirWriter(ctx, entries[:1]); !errors.Is(err, ErrConflict) {
		t.Fatalf("restored older writer backup bypassed independent generation fence: %v", err)
	}

	// 6. Meanwhile B (on host-b, whose independent fence is still current) takes the freed slot!
	if err := issueGrant(b, f.authB, f.dirHostBindingSeqB, "b-after-release"); err != nil {
		t.Fatalf("B could not take freed slot after A's atomic release: %v", err)
	}
	// Pause grants (operator rollback action) -> blocks any further grants while preserving B's charge!
	if _, err := operator.SetGrantsPaused(ctx, DeterministicOperationID("rollback-pause", "1"), 1, true); err != nil {
		t.Fatalf("operator pause failed: %v", err)
	}
	finalState, err := store.ReadBrokerGrantState(ctx)
	if err != nil || finalState.Allocated.Global.Runners != 1 || finalState.Allocated.Pools[f.poolB].Runners != 1 {
		t.Fatalf("operator pause erased or altered B's charge: %+v %v", finalState.Allocated, err)
	}
}
