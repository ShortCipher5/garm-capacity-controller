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
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedinit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	common "github.com/cloudbase/garm-provider-common/params"
)

const (
	testContinuityIncomplete = iota + 1
	testContinuityUnavailable
	testContinuityWrongOwner
	testContinuityRestarted
	testContinuityWriterUnavailable
	testContinuityBrokerSigner
)

type installedPathFixtureEnv struct {
	f                *activeWriterFixture
	srv              *Server
	store            *admission.SQLiteStore
	writerServer     *httptest.Server
	allocator        *Client
	provider         *Client
	owner            *installedPathDirOwner
	pinA             admission.GuardedDirRoute
	a                nativeidentity.DirAllocation
	bootA            common.BootstrapInstance
	opA              string
	broker           *dirintake.Broker
	brokerPub        ed25519.PublicKey
	mediationCA      *dirintake.MediationCA
	proxySrv         *httptest.Server
	continuityMode   *atomic.Int32
	egressSnapshot   func(context.Context) error
	ownerIntake      *dirintake.Coordinator
	writerIntake     *dirintake.Coordinator
	commissionClient *dirintake.AuthorityClient
	allowStorage     *atomic.Bool
	enrollment       []GuardedDirWriterEnrollment
}

type installedPathDirOwner struct {
	turnoverDirOwner
	store                *admission.SQLiteStore
	pin                  admission.GuardedDirRoute
	expectedCASHA        string
	expectedRegistration nativeidentity.DirStockRegistration
	expectedProxyURL     string
	mu                   sync.Mutex
	capturedPayload      protectedboot.Payload
	commissionRaw        json.RawMessage
	loseCreateACK        bool
	holdPrepare          atomic.Bool
	failNextPrepare      atomic.Bool
	registrationCalls    atomic.Int32
	registration         *atomic.Pointer[nativeidentity.DirStockRegistration]
}

func (o *installedPathDirOwner) Prepare(ctx context.Context, a nativeidentity.DirAllocation) (dircustody.LeaseRequest, error) {
	if o.holdPrepare.Load() || o.failNextPrepare.Swap(false) {
		return dircustody.LeaseRequest{}, ErrUnavailable
	}
	return o.turnoverDirOwner.Prepare(ctx, a)
}

func (o *installedPathDirOwner) RegisterStock(_ context.Context, in nativeidentity.DirStockRegistration) error {
	o.registrationCalls.Add(1)
	want := o.expectedRegistration
	if want.RunnerID == 0 {
		want = nativeidentity.DirStockRegistration{AllocationSHA256: o.pin.Allocation.Digest(), RunnerName: "runner-original", RunnerID: 123}
	}
	if in != want || !in.Valid() {
		return ErrConflict
	}
	if !o.registration.CompareAndSwap(nil, &in) && *o.registration.Load() != in {
		return ErrConflict
	}
	return nil
}

func (o *installedPathDirOwner) Create(ctx context.Context, generation uint64, a nativeidentity.DirAllocation, plan admission.ExecutionPlan, userData string) (nativeidentity.DirIncarnation, error) {
	var zero nativeidentity.DirIncarnation
	if o.registration.Load() == nil || o.creates.Add(1) != 1 {
		return zero, ErrConflict
	}
	payload, err := protectedboot.Decode([]byte(userData))
	if err != nil || payload.Mediation == nil {
		return zero, ErrConflict
	}
	if payload.Mediation.CASHA256 != o.expectedCASHA || payload.Mediation.ProxyURL != o.expectedProxyURL ||
		payload.Mediation.CAPath != protectedboot.ControlPlaneCAPath || payload.Mediation.CAPEM == "" ||
		payload.Mediation.ProtocolProfile != protectedboot.PinnedRunnerProtocolProfile {
		return zero, ErrConflict
	}
	if err := protectedinit.VerifyScopedControlPlaneCAPEM([]byte(payload.Mediation.CAPEM), time.Now().UTC()); err != nil {
		return zero, ErrConflict
	}
	// Verify durable broker commissioning handoff was ALREADY persisted in SQLite BEFORE START!
	commRaw, err := o.store.ReadGuardedDirBrokerCommission(ctx, o.pin, generation)
	if err != nil || len(commRaw) == 0 {
		return zero, ErrConflict
	}
	o.mu.Lock()
	o.capturedPayload = payload
	o.commissionRaw = commRaw
	o.mu.Unlock()

	r := GuardedDirCreateClaimRequest{Generation: generation, RequestKey: a.RequestKey,
		LeaseRequest: dircustody.LeaseRequest{Challenge: strings.Repeat("c", 64)}}
	create, err := o.writer.Load().ClaimGuardedDirCreate(ctx, r)
	if err != nil {
		return zero, err
	}
	root := a.SourceDirectory
	root.Inode++
	pre := nativeidentity.DirPreStart{Allocation: a, ParentClaim: create.Claim.ParentClaim, CreateClaim: create.Claim.Authority.Statement.ClaimSHA256,
		CreateOperation: "12345678-1234-4234-9234-123456789001", ResourceID: "12345678-1234-4234-9234-123456789002", Root: root, NativeName: plan.Execution.Name}
	if _, err := o.writer.Load().RecordGuardedDirPreStart(ctx, generation, pre); err != nil {
		return zero, err
	}
	r.LeaseRequest.PreStart = &pre
	boot, err := o.writer.Load().ClaimGuardedDirBootstrap(ctx, r)
	if err != nil {
		return zero, err
	}
	matFiles, err := protectedboot.Materialize(payload, protectedboot.Binding{
		DomainID:         a.DomainID,
		PolicyDigest:     a.PolicyDigest,
		ResourceID:       pre.ResourceID,
		ImageFingerprint: plan.Execution.Fingerprint,
	})
	if err != nil {
		return zero, err
	}
	re := nativeidentity.DirBootstrapReceipt{Version: nativeidentity.DirBootstrapReceiptVersion, PreStartSHA256: pre.Digest(),
		ClaimSHA256: boot.Claim.Authority.Statement.ClaimSHA256, DispatchSHA256: boot.Claim.Authority.Statement.DispatchSHA256,
		ManifestSHA256: matFiles[0].SHA256, JITSHA256: matFiles[1].SHA256, CompletedAt: time.Now().UTC()}
	if _, err := o.writer.Load().RecordGuardedDirBootstrap(ctx, generation, a.RequestKey,
		nativeidentity.DirBootstrapReceiptEnvelope{Statement: re, Signature: dirFixtureSign(o.private, re.Version, re)}); err != nil {
		return zero, err
	}
	start, err := o.writer.Load().ClaimGuardedDirStart(ctx, r)
	if err != nil {
		return zero, err
	}
	original := nativeidentity.DirIncarnation{PreStart: pre, StartClaim: start.Claim.Authority.Statement.ClaimSHA256,
		StartOperation: "12345678-1234-4234-9234-123456789003", RootGeneration: "12345678-1234-4234-9234-123456789004",
		PIDNamespaceInode: 111, CgroupInode: 222}
	o.original.Store(&original)
	if _, err := o.writer.Load().RecordGuardedDirStarted(ctx, generation, original); err != nil {
		return zero, err
	}
	if o.loseCreateACK {
		return zero, ErrUnavailable
	}
	return original, nil
}

func makeTestNFTJSONWithHandles(t *testing.T, spec dirintake.MediatedEgressSpec, base int64) []byte {
	t.Helper()
	objs, err := dirintake.CompileNoDirectPathNFTables(spec)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]map[string]any, 0, len(objs)+1)
	out = append(out, map[string]any{"metainfo": map[string]any{"version": "1.1.1", "json_schema_version": 1}})
	for i, o := range objs {
		raw, _ := json.Marshal(o)
		var cp map[string]any
		_ = json.Unmarshal(raw, &cp)
		for _, v := range cp {
			if m, ok := v.(map[string]any); ok {
				m["handle"] = base + int64(i)
			}
		}
		out = append(out, cp)
	}
	raw, err := json.Marshal(map[string]any{"nftables": out})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func setupInstalledPathEnv(t *testing.T, customComm func(dirintake.BrokerCommissioner) dirintake.BrokerCommissioner, omitComm bool, loseCreateACK bool) *installedPathFixtureEnv {
	t.Helper()
	return setupInstalledPathEnvWithGrantTTL(t, customComm, omitComm, loseCreateACK, time.Minute)
}

func setupInstalledPathEnvWithGrantTTL(t *testing.T, customComm func(dirintake.BrokerCommissioner) dirintake.BrokerCommissioner, omitComm, loseCreateACK bool, grantTTL time.Duration) *installedPathFixtureEnv {
	t.Helper()
	ctx := t.Context()
	f := setupActiveTier1FixtureWithBridge(t, nativeidentity.DirStorageBackend, nativeidentity.DirCapsuleBridge, false)
	srv, writerServer := startTestWriterServer(t, ctx, f, f.writer1TLS)
	store := srv.Store()

	cfgA := f.lifecycleOwner.Connection
	cfgA.StorageBackend = nativeidentity.DirStorageBackend
	obsA, err := nativeidentity.ObserveOwnerEpoch(ctx, cfgA)
	if err != nil {
		t.Fatal(err)
	}
	a := fixtureDirAllocation(f, obsA)
	a.Version, a.RequestKey, a.StorageLayout = nativeidentity.DirStagedAllocationVersion, a.ID, nativeidentity.DirCapsuleLayout

	_, _, fenceReaderA, _, _ := startFixtureDirFence(t, f, a)

	// Start real upstream GitHub Actions v2.338.2 control-plane mock server.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/session":
			_, _ = w.Write([]byte(`{"sessionId":"11111111-1111-4111-8111-111111111111"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/message":
			_, _ = w.Write([]byte(`{"messageId":7,"messageType":"RunnerJobRequest","body":"{\"id\":\"msg-inst-1\",\"runner_request_id\":\"req-inst-1\",\"should_acknowledge\":true,\"run_service_url\":\"https://pipelines.actions.githubusercontent.com/run\"}"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/acknowledge":
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/acquirejob"):
			_, _ = w.Write([]byte(`{
				"messageType": "PipelineAgentJobRequest",
				"plan": {"planId": "22222222-2222-4222-8222-222222222222"},
				"jobId": "33333333-3333-4333-8333-333333333333",
				"variables": {
					"system.github.repository_id": {"value": "30", "isSecret": false},
					"system.github.workflow_id": {"value": "40", "isSecret": false},
					"system.github.run_id": {"value": "50", "isSecret": false},
					"system.github.run_attempt": {"value": "2", "isSecret": false},
					"system.github.check_run_id": {"value": "60", "isSecret": false}
				}
			}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/completejob"):
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/session":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(upstream.Close)

	// Provision REAL dirintake.Broker with AllowDynamicCommission=true & RequireContinuity=true!
	brokerRoot, err := os.MkdirTemp(".", ".dir-inst-broker-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(brokerRoot) })
	brokerRoot, err = filepath.Abs(brokerRoot)
	if err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(brokerRoot, "state")
	anchorDir := filepath.Join(brokerRoot, "anchor")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(anchorDir, 0700); err != nil {
		t.Fatal(err)
	}
	anchorPath := filepath.Join(anchorDir, "broker-anchor.db")
	anchorBinding := writeranchor.Binding{
		Authority: strings.Repeat("5", 64),
		Scope:     a.Digest(),
		Lineage:   strings.Repeat("6", 64),
	}
	certPEM, keyPEM, caSHA, err := dirintake.GenerateMediationCA("alloc-"+a.Digest()[:12], 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mediationCA, err := dirintake.LoadMediationCA(certPEM, keyPEM, caSHA)
	if err != nil {
		t.Fatal(err)
	}
	egressSpec := dirintake.MediatedEgressSpec{
		TableName:      "garm_dir_egress_inst",
		GuestInterface: "veth_dir_inst",
		GuestIP:        "10.200.9.2",
		HostTransitIP:  "10.200.9.1",
		BrokerPort:     9448,
	}
	nftHealthy := makeTestNFTJSONWithHandles(t, egressSpec, 70)
	egressSnapshot := func(ctx context.Context) error {
		return dirintake.VerifyNoDirectPathNFTables(ctx, egressSpec, func(context.Context, string) ([]byte, error) {
			return nftHealthy, nil
		})
	}
	var continuityMode atomic.Int32
	var registration atomic.Pointer[nativeidentity.DirStockRegistration]
	brokerSigner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{61}, ed25519.SeedSize))
	pin, brokerContinuity, writerContinuity := fixtureContinuityReaders(t, f, brokerSigner, &continuityMode, func() dirintake.ContinuityBinding {
		if registration.Load() == nil {
			return dirintake.ContinuityBinding{}
		}
		return dirintake.BindContinuity(a, 123, "runner-original")
	})
	// Start proxy listener first so BrokerEnrollment.ProxyURL binds the exact loopback proxy address.
	var brokerPtr atomic.Pointer[dirintake.Broker]
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := brokerPtr.Load()
		if b == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		b.ProxyHandler().ServeHTTP(w, r)
	}))
	t.Cleanup(proxySrv.Close)

	brokerPub := brokerSigner.Public().(ed25519.PublicKey)
	initialHead := writeranchor.Head{Epoch: 1, CheckpointSHA256: strings.Repeat("a", 64)}
	enrollment := dirintake.BrokerEnrollment{
		Allocation:             a,
		Paths:                  remotedisktelemetry.GuardedDirPaths{BackingDirectory: "/var/lib/garm-dir/backing", BackingFile: "/var/lib/garm-dir/backing/slot-a.img", SourceDirectory: "/var/lib/incus/storage-pools/dir/slot-a"},
		AllowDynamicCommission: true,
		RunnerRelease:          protectedboot.PinnedRunnerRelease,
		RunnerArch:             "x64",
		RunnerArchiveSHA256:    protectedboot.PinnedRunnerArchiveSHA256LinuxX64,
		ProtocolProfile:        protectedboot.PinnedRunnerProtocolProfile,
		WorkflowLane:           protectedboot.WorkflowLaneControlledTest,
		AllowedWorkflowIDs:     []int64{40},
		AllowedUpstreamHosts:   []string{"broker.actions.githubusercontent.com", "pipelines.actions.githubusercontent.com"},
		MediationCASHA256:      caSHA,
		NoDirectPathEgress:     &egressSpec,
		RequireContinuity:      true,
		RequireLocalSettlement: true,
		InitialHead:            initialHead,
	}
	if _, err := dirintake.ProvisionBroker(ctx, stateDir, anchorPath, anchorBinding, enrollment); err != nil {
		t.Fatal(err)
	}
	localSHA := strings.Repeat("7", 64)
	broker, err := dirintake.OpenBroker(ctx, dirintake.BrokerConfig{
		Enrollment:      enrollment,
		StateDir:        stateDir,
		AnchorPath:      anchorPath,
		AnchorBinding:   anchorBinding,
		PinnedHead:      initialHead,
		Signer:          brokerSigner,
		MediationCA:     mediationCA,
		Upstream:        upstream.Client().Transport,
		UpstreamBaseURL: upstream.URL,
		VerifyJob:       func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
		LocalObserver:   func(context.Context, nativeidentity.DirPreStart) (string, error) { return localSHA, nil },
		Continuity:      brokerContinuity.Read,
		ContinuityPin:   pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = broker.Close() })
	brokerPtr.Store(broker)

	// Serve the real Broker over pinned TLS 1.3 mTLS with distinct Owner/Reader/Commissioner SPKIs!
	brokerSrvTLS, _ := f.pki.mintTLS(t, "broker-srv", false)
	brokerOwnerTLS, _ := f.pki.mintTLS(t, "broker-owner", true)
	brokerReaderTLS, _ := f.pki.mintTLS(t, "broker-reader", true)
	brokerCommTLS, _ := f.pki.mintTLS(t, "broker-comm", true)
	brokerSrvTLS.RootCAs = f.pki.roots
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	authSrv, err := dirintake.NewAuthorityServerWithRoles(ln.Addr().String(), brokerSrvTLS, broker, dirintake.AuthorityRoles{
		OwnerSPKI:        spkiOf(t, brokerOwnerTLS),
		ReaderSPKI:       spkiOf(t, brokerReaderTLS),
		CommissionerSPKI: spkiOf(t, brokerCommTLS),
	})
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	authDone := make(chan struct{})
	go func() {
		defer close(authDone)
		_ = authSrv.ServeTLS(ln, "", "")
	}()
	t.Cleanup(func() {
		_ = authSrv.Close()
		<-authDone
	})
	authEP := "https://" + ln.Addr().String()
	authSrvSPKI := spkiOf(t, brokerSrvTLS)
	brokerOwnerTLS.RootCAs = f.pki.roots
	brokerReaderTLS.RootCAs = f.pki.roots
	brokerCommTLS.RootCAs = f.pki.roots
	ownerAuthClient, err := dirintake.NewAuthorityClient(authEP, authSrvSPKI, brokerOwnerTLS, brokerPub, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ownerAuthClient.Close)
	readerAuthClient, err := dirintake.NewAuthorityClient(authEP, authSrvSPKI, brokerReaderTLS, brokerPub, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(readerAuthClient.Close)
	commClient, err := dirintake.NewAuthorityClient(authEP, authSrvSPKI, brokerCommTLS, brokerPub, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(commClient.Close)

	ownerIntake := dirintake.NewCoordinator(dirintake.CoordinatorConfig{Authority: ownerAuthClient,
		LocalObserver: func(_ context.Context, pre nativeidentity.DirPreStart) (string, error) {
			if pre.Allocation != a {
				return "", dirintake.ErrIntakeConflict
			}
			return localSHA, nil
		}})
	writerIntake := dirintake.NewCoordinator(dirintake.CoordinatorConfig{Authority: readerAuthClient})

	clientCfg := ClientConfig{Endpoint: writerServer.URL, ServerLeafFingerprint: f.writer1FP}
	mkWriterClient := func(trust *tls.Config) *Client {
		c, err := NewClient(clientCfg, trust)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	allocator, provider := mkWriterClient(f.allocatorTLS), mkWriterClient(f.gatewayTLS)

	ownerPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	storageKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	pinA := admission.GuardedDirRoute{
		Allocation: a,
		OwnerKey:   hex.EncodeToString(ownerPrivate.Public().(ed25519.PublicKey)),
		StorageKey: hex.EncodeToString(storageKey.Public().(ed25519.PublicKey)),
		FreeFloor:  1 << 20,
	}
	owner := &installedPathDirOwner{
		turnoverDirOwner: turnoverDirOwner{private: ownerPrivate},
		store:            store,
		pin:              pinA,
		expectedCASHA:    caSHA,
		expectedProxyURL: "http://10.200.9.1:9448",
		loseCreateACK:    loseCreateACK,
		registration:     &registration,
	}
	owner.writer.Store(mkWriterClient(f.dirOwnerTLS))
	ownerLeaf := nativeidentity.Fingerprint(cfgA.TLS.Certificates[0].Certificate[0])
	dispatchHandler := GuardedDirOwnerHandler(nil, owner, ownerLeaf)
	f.dirOwnerDispatch.Store(&dispatchHandler)
	dispatch, err := NewGuardedDirOwnerClient(cfgA.Endpoint, cfgA.OwnerServerLeaf, cfgA.TLS)
	if err != nil {
		t.Fatal(err)
	}

	var allowStorage atomic.Bool
	head := writeranchor.Head{Epoch: 2, CheckpointSHA256: strings.Repeat("a", 64)}
	custodySrv, custodyTrust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		send := func(v any) {
			w.Header().Set("Content-Type", "application/json")
			raw, _ := json.Marshal(v)
			_, _ = w.Write(raw)
		}
		switch r.URL.Path {
		case "/v1/lease":
			var q dircustody.LeaseRequest
			if json.NewDecoder(r.Body).Decode(&q) != nil {
				w.WriteHeader(403)
				return
			}
			now := time.Now().UTC()
			lease := nativeidentity.DirLeaseStatement{
				Version: nativeidentity.DirLeaseVersion, StorageBackend: "dir", AllocationSHA256: a.Digest(),
				Challenge: q.Challenge, ObservedAt: now, ExpiresAt: now.Add(8 * time.Second),
			}
			if q.PreStart != nil {
				lease.PreStartSHA256 = q.PreStart.Digest()
			}
			sample := nativeidentity.DirHeadroomStatement{
				Version: nativeidentity.DirHeadroomVersion, StorageBackend: "dir", AllocationSHA256: a.Digest(),
				BackingDirectory: a.BackingDirectory, AvailableBytes: 16 << 30,
				Challenge: q.Challenge, ObservedAt: now, ExpiresAt: now.Add(8 * time.Second),
			}
			send(dircustody.LeaseReply{
				Lease:    nativeidentity.DirLeaseEnvelope{Statement: lease, Signature: dirFixtureSign(storageKey, lease.Version, lease)},
				Headroom: nativeidentity.DirHeadroomEnvelope{Statement: sample, Signature: dirFixtureSign(storageKey, sample.Version, sample)},
			})
		case "/v1/checkpoint":
			if !allowStorage.Load() {
				w.WriteHeader(409)
				return
			}
			send(head)
		case "/v1/receipt":
			if !allowStorage.Load() {
				w.WriteHeader(409)
				return
			}
			var in dircustody.RetainedReceiptRequest
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				w.WriteHeader(403)
				return
			}
			now := time.Now().UTC()
			st := nativeidentity.DirStorageRetirement{
				Version: nativeidentity.DirStorageRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
				OriginalSHA256: in.Original.Digest(), AllocationSHA256: a.Digest(),
				DeleteClaim: in.DeleteClaim, DeleteOperation: in.DeleteID,
				LoopIndex: a.LoopIndex, OriginalDiskSeq: a.DiskSequence,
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
	custodyClient, err := dircustody.NewClient(custodySrv.URL, writeranchor.CheckpointKey(custodySrv.Certificate()), custodyTrust)
	if err != nil {
		t.Fatal(err)
	}

	jitA := stockjit.Policy{MetadataURL: "https://stock.invalid/api/v1/metadata", ControllerID: f.controllerID, PoolID: f.poolA, GitHubURL: "https://github.example/example/repo"}
	metadataA, err := stockjit.NewManaged(ctx, jitA, f.dirStockSource)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(metadataA.Close)

	var commissioner dirintake.BrokerCommissioner = commClient
	if customComm != nil {
		commissioner = customComm(commClient)
	}
	if omitComm {
		commissioner = nil
	}

	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	writerEnrollment := []GuardedDirWriterEnrollment{{
		Route: pinA, Lease: custodyClient, Reader: custodyClient, Fence: fenceReaderA, Intake: writerIntake,
		RequireContinuity: true, ContinuityPin: pin, Continuity: writerContinuity,
		OwnerEndpoint: cfgA.Endpoint, OwnerTLS: cfgA.TLS, CreateSigner: signer,
		ObservePool: func(ctx context.Context, _ admission.StockProviderAuthority) (stockidentity.Observation, error) {
			return stockidentity.Observe(ctx, f.dirStockSource)
		},
		Provider: &GuardedDirProviderEnrollment{
			Policy:                  f.lifecycleOwner.Policy,
			Metadata:                metadataA,
			Stock:                   f.dirStockSource,
			Owner:                   dispatch,
			BrokerCommission:        commissioner,
			BrokerPublicKey:         brokerPub,
			RequireBrokerCommission: true,
			RunnerArch:              "x64",
			AllowedWorkflowIDs:      []int64{40},
		},
	}}
	if err := srv.AttachGuardedDirWriter(ctx, writerEnrollment); err != nil {
		t.Fatal(err)
	}

	// Issue grant for A's sole slot.
	state, err := store.ReadBrokerGrantState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	profA := state.PoolProfiles[f.poolA]
	now := time.Now().UTC()
	batch := admission.BrokerGrantBatch{
		ID: DeterministicOperationID("inst-grant", "a"), PolicyRevision: state.Policy.Revision,
		ExpectedSequence: state.Sequence, EvidenceNotBefore: &now,
		Grants: []admission.BrokerGrantSpec{{
			Authority: f.authA, Host: a.Host, HostBindingSequence: f.hostBindingSeq,
			Resources: profA.Resources, Execution: profA.Execution, ExpiresAt: now.Add(grantTTL),
		}},
	}
	if _, err := allocator.IssueGuardedDirGrant(ctx, GuardedDirGrantRequest{
		MutationHeader: MutationHeader{OperationID: batch.ID, Generation: 1},
		RequestKey:     a.RequestKey, Batch: batch,
		LeaseRequest: dircustody.LeaseRequest{Challenge: strings.Repeat("c", 64)},
	}); err != nil {
		t.Fatal(err)
	}
	f.dirStockCreatesVisible.Store(true)
	osName, arch, toolURL := string(common.Linux), string(common.Amd64), "https://stock.invalid/runner-linux-x64.tar.gz"
	bootA := common.BootstrapInstance{
		Name: "runner-original", PoolID: f.poolA, RepoURL: jitA.GitHubURL, MetadataURL: jitA.MetadataURL,
		JitConfigEnabled: true, InstanceToken: "fixture-token", CallbackURL: "https://stock.invalid/api/callback",
		OSType: common.Linux, OSArch: common.Amd64, Flavor: profA.Execution.Flavor, Image: profA.Execution.Image,
		Tools: []common.RunnerApplicationDownload{{OS: &osName, Architecture: &arch, DownloadURL: &toolURL}},
	}
	return &installedPathFixtureEnv{
		f: f, srv: srv, store: store, writerServer: writerServer, allocator: allocator, provider: provider,
		owner: owner, pinA: pinA, a: a, bootA: bootA, opA: admission.Tier1GatewayCreateOperationID(f.authA, bootA.Name),
		broker: broker, brokerPub: brokerPub, mediationCA: mediationCA, proxySrv: proxySrv,
		continuityMode: &continuityMode, egressSnapshot: egressSnapshot, ownerIntake: ownerIntake, writerIntake: writerIntake,
		commissionClient: commClient, allowStorage: &allowStorage, enrollment: writerEnrollment,
	}
}

func driveV23382JobOverDeliveredMediation(t *testing.T, med *protectedboot.ControlPlaneMediation, proxyAddr string) {
	t.Helper()
	proxyURL, err := url.Parse(med.ProxyURL)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(med.CAPEM)) {
		t.Fatal("failed to load delivered mediation CA PEM")
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != proxyURL.Host {
					return nil, errors.New("unexpected direct dial outside delivered ProxyURL: " + addr)
				}
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, proxyAddr)
			},
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
		Timeout: 10 * time.Second,
	}
	call := func(method, rawURL, body string) {
		t.Helper()
		req, err := http.NewRequest(method, rawURL, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s over delivered mediation CA failed: %v", method, rawURL, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s returned %d, want 200", method, rawURL, resp.StatusCode)
		}
	}
	call(http.MethodPost, "https://broker.actions.githubusercontent.com/session", `{"agent":{"id":123,"name":"runner-original","version":"2.338.2"},"brokerSession":true}`)
	call(http.MethodGet, "https://broker.actions.githubusercontent.com/message?sessionId=11111111-1111-4111-8111-111111111111&runnerVersion=2.338.2", "")
	call(http.MethodPost, "https://broker.actions.githubusercontent.com/acknowledge?sessionId=11111111-1111-4111-8111-111111111111&runnerVersion=2.338.2", `{"runnerRequestId":"req-inst-1"}`)
	call(http.MethodPost, "https://pipelines.actions.githubusercontent.com/run/acquirejob", `{"jobMessageId":"msg-inst-1","runnerOS":"Linux"}`)
	call(http.MethodPost, "https://pipelines.actions.githubusercontent.com/run/completejob", `{"planId":"22222222-2222-4222-8222-222222222222","jobId":"33333333-3333-4333-8333-333333333333","conclusion":0}`)
	call(http.MethodDelete, "https://broker.actions.githubusercontent.com/session?sessionId=11111111-1111-4111-8111-111111111111", "")
}

func TestGuardedDirInstalledStockCreateBrokerCommissionToRelease(t *testing.T) {
	ctx := t.Context()
	env := setupInstalledPathEnv(t, nil, false, true)

	// 1. Normal stock CREATE commissions the real broker BEFORE START, persists
	// the commissioning handoff in SQLite, passes bound Mediation + CA PEM into
	// protected bootstrap, and on lost CREATE ACK reconciles the exact original!
	if _, err := env.provider.CreateStockProvider(ctx, env.opA, 1, env.bootA, env.f.authA); err == nil {
		t.Fatal("lost CREATE ACK returned success")
	}
	recA, err := env.provider.RecoverStockProviderCreate(ctx, 1, env.bootA, env.f.authA)
	if err != nil || recA.Handle == "" || env.owner.creates.Load() != 1 {
		t.Fatalf("exact recovery failed: %+v %v creates=%d", recA, err, env.owner.creates.Load())
	}
	if env.broker.State() != dirintake.BrokerStateOpen {
		t.Fatalf("expected real broker commissioned to open, got %q", env.broker.State())
	}

	// Verify immutable persisted commissioning receipt in SQLite matches the exact runner & CA!
	env.owner.mu.Lock()
	deliveredMed := env.owner.capturedPayload.Mediation
	commRaw := env.owner.commissionRaw
	env.owner.mu.Unlock()
	var persistedRcpt dirintake.CommissionReceipt
	if err := json.Unmarshal(commRaw, &persistedRcpt); err != nil {
		t.Fatalf("invalid persisted commissioning receipt: %v", err)
	}
	if persistedRcpt.Statement.RunnerID != 123 || persistedRcpt.Statement.RunnerName != "runner-original" ||
		persistedRcpt.Statement.Mediation.CASHA256 != env.mediationCA.SHA256() {
		t.Fatalf("unexpected persisted commissioning statement: %+v", persistedRcpt.Statement)
	}

	verifyInstalledStockOriginalRelease(t, env, recA.Handle, deliveredMed)
}

func verifyInstalledStockOriginalRelease(t *testing.T, env *installedPathFixtureEnv, handle string, deliveredMed *protectedboot.ControlPlaneMediation, beforeRelease ...func(string)) {
	t.Helper()
	ctx := t.Context()
	// 2. Drive real v2.338.2 runner traffic over TLS CONNECT using ONLY the delivered CA PEM & ProxyURL!
	driveV23382JobOverDeliveredMediation(t, deliveredMed, env.proxySrv.Listener.Addr().String())
	observeFixtureDirJob(t, env.store, env.pinA, defaultFixtureJob(env.f), 1)

	// 3. Settle real broker with continuous egress witness over pinned mTLS!
	dirOwnerClientLeaf := nativeidentity.Fingerprint(env.f.dirOwnerTLS.Certificates[0].Certificate[0])
	target, err := env.store.ReadActiveGuardedDirDrainTarget(ctx, env.pinA, 1, dirOwnerClientLeaf)
	if err != nil {
		t.Fatalf("ReadActiveGuardedDirDrainTarget failed: %v", err)
	}
	fence1, err := env.ownerIntake.CloseAndSettle(ctx, target)
	if err != nil {
		t.Fatalf("real broker CloseAndSettle failed: %v", err)
	}
	// Lost-ACK exact readback returns identical FenceID!
	fence2, err := env.ownerIntake.CloseAndSettle(ctx, target)
	if err != nil || fence2 != fence1 {
		t.Fatalf("lost-ACK CloseAndSettle mismatch: err=%v f1=%q f2=%q", err, fence1, fence2)
	}

	// 4. Guarded release commits EXACTLY ONCE and replay is idempotent!
	// Settled proof is retained and independently verifiable after loss of the
	// authority transport. No live re-signing is needed for the original.
	env.continuityMode.Store(testContinuityUnavailable)
	recoveredFence, err := env.writerIntake.VerifyClosed(ctx, target)
	if err != nil || recoveredFence != fence1 {
		t.Fatalf("retained original settlement did not recover with the authority unavailable: %q %v", recoveredFence, err)
	}
	held, err := env.store.ReadBrokerGrantState(ctx)
	if err != nil || held.Allocated.Global.Runners != 1 {
		t.Fatalf("intake readback credited capacity before physical retirement: %+v %v", held.Allocated, err)
	}
	delOpA, err := gatewayDeleteOperationID(env.f.authA, handle)
	if err != nil {
		t.Fatal(err)
	}
	for _, observe := range beforeRelease {
		observe(delOpA)
	}
	env.allowStorage.Store(true)
	rel1, err := env.provider.DeleteStockProviderWithReason(ctx, delOpA, 1, handle, env.f.authA)
	if err != nil || rel1.Receipt.Outcome != gateway.DeletionReleased || env.owner.retireWrites.Load() != 1 {
		t.Fatalf("expected atomic single release, got %+v %v writes=%d", rel1, err, env.owner.retireWrites.Load())
	}
	rel2, err := env.provider.DeleteStockProviderWithReason(ctx, delOpA, 1, handle, env.f.authA)
	if err != nil || rel2.Receipt != rel1.Receipt || env.owner.retireWrites.Load() != 1 {
		t.Fatalf("replayed DELETE mutated state: %+v %v writes=%d", rel2, err, env.owner.retireWrites.Load())
	}
	finalState, err := env.store.ReadBrokerGrantState(ctx)
	if err != nil || finalState.Allocated.Global.Runners != 0 {
		t.Fatalf("slot not released cleanly: %+v %v", finalState.Allocated, err)
	}
}

type dropFirstCommissionACK struct {
	inner   dirintake.BrokerCommissioner
	dropped atomic.Bool
}

func (d *dropFirstCommissionACK) Commission(ctx context.Context, req dirintake.CommissionRequest) (dirintake.CommissionReceipt, error) {
	rcpt, err := d.inner.Commission(ctx, req)
	if err != nil {
		return rcpt, err
	}
	if d.dropped.CompareAndSwap(false, true) {
		return dirintake.CommissionReceipt{}, ErrUnavailable
	}
	return rcpt, nil
}

func (d *dropFirstCommissionACK) ReadCommission(ctx context.Context, req dirintake.CommissionRequest) (dirintake.CommissionReceipt, error) {
	return d.inner.ReadCommission(ctx, req)
}

func TestGuardedDirInstalledStockCreateMissingCommissionAndLostACK(t *testing.T) {
	ctx := t.Context()

	t.Run("missing_commission_holds_start_no_unmanaged_fallback", func(t *testing.T) {
		env := setupInstalledPathEnv(t, nil, true, false)
		if _, err := env.provider.CreateStockProvider(ctx, env.opA, 1, env.bootA, env.f.authA); err == nil {
			t.Fatal("stock CREATE succeeded despite missing broker commissioning")
		}
		if env.owner.creates.Load() != 0 {
			t.Fatalf("owner Create was dispatched %d times despite missing commissioning", env.owner.creates.Load())
		}
		st, err := env.store.ReadBrokerGrantState(ctx)
		if err != nil || len(st.Reservations) != 0 {
			t.Fatalf("unexpected admitted reservation on held commissioning: reservations=%d err=%v", len(st.Reservations), err)
		}
	})

	t.Run("lost_commission_ack_reconciles_same_original_without_reprovisioning", func(t *testing.T) {
		var wrapper *dropFirstCommissionACK
		env := setupInstalledPathEnv(t, func(inner dirintake.BrokerCommissioner) dirintake.BrokerCommissioner {
			wrapper = &dropFirstCommissionACK{inner: inner}
			return wrapper
		}, false, false)

		// First CREATE commits commissioning on the broker, then drops the ACK before admission/START!
		if _, err := env.provider.CreateStockProvider(ctx, env.opA, 1, env.bootA, env.f.authA); err == nil {
			t.Fatal("first CREATE succeeded despite dropped commissioning ACK")
		}
		if env.owner.creates.Load() != 0 || env.broker.State() != dirintake.BrokerStateOpen {
			t.Fatalf("unexpected state after dropped commission ACK: creates=%d broker=%q", env.owner.creates.Load(), env.broker.State())
		}

		// Retrying stock CREATE for the EXACT same original reconciles idempotently without reprovisioning!
		resp, err := env.provider.CreateStockProvider(ctx, env.opA, 1, env.bootA, env.f.authA)
		if err != nil || resp.Instance.ProviderID == "" || env.owner.creates.Load() != 1 {
			t.Fatalf("retry after lost commission ACK failed: resp=%+v err=%v creates=%d", resp, err, env.owner.creates.Load())
		}

		// Conflicting runner ID against the same broker MUST be rejected!
		conflictReq := dirintake.CommissionRequest{
			Allocation:         env.a,
			RunnerID:           999,
			RunnerName:         "runner-original",
			OwnerIncarnation:   env.a.OwnerIncarnation,
			OwnerScopeSHA256:   env.a.OwnerScopeSHA256,
			WriterGeneration:   1,
			RequestKey:         env.a.RequestKey,
			RunnerRelease:      protectedboot.PinnedRunnerRelease,
			RunnerArch:         "x64",
			WorkflowLane:       protectedboot.WorkflowLaneControlledTest,
			AllowedWorkflowIDs: []int64{40},
		}
		if _, err := env.commissionClient.Commission(ctx, conflictReq); err == nil {
			t.Fatal("conflicting replacement runner ID was accepted by commissioned broker")
		}
	})
}

type interruptedStockCreateTransport struct {
	http.RoundTripper
	interrupted atomic.Bool
}

func (tr *interruptedStockCreateTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == RouteGatewayCreate && tr.interrupted.CompareAndSwap(false, true) {
		return nil, io.ErrUnexpectedEOF
	}
	return tr.RoundTripper.RoundTrip(r)
}

func TestGuardedDirInstalledStockCreatePreAdmissionRecovery(t *testing.T) {
	ctx := t.Context()
	env := setupInstalledPathEnvWithGrantTTL(t, nil, false, false, 8*time.Second)
	env.owner.holdPrepare.Store(true)
	if _, err := env.provider.CreateStockProvider(ctx, env.opA, 1, env.bootA, env.f.authA); err == nil {
		t.Fatal("CREATE succeeded with owner preparation held")
	}
	original := env.owner.registration.Load()
	state, err := env.store.ReadBrokerGrantState(ctx)
	if err != nil || original == nil || original.RunnerID != 123 || env.broker.State() != dirintake.BrokerStateOpen ||
		len(state.Reservations) != 0 || len(state.Grants) != 1 || state.Allocated.Global.Runners != 1 || env.owner.creates.Load() != 0 {
		t.Fatalf("failure did not land between registration and admission: original=%+v broker=%s state=%+v err=%v",
			original, env.broker.State(), state, err)
	}
	grant := state.Grants[0]

	env.writerServer.Close()
	if err := env.srv.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, ts := startTestWriterServer(t, ctx, env.f, env.f.writer1TLS)
	if err := reopened.AttachGuardedDirWriter(ctx, env.enrollment); err != nil {
		t.Fatal(err)
	}
	newClient := func(tlsConfig *tls.Config) *Client {
		c, err := NewClient(ClientConfig{Endpoint: ts.URL, ServerLeafFingerprint: env.f.writer1FP}, tlsConfig)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	env.owner.store = reopened.Store()
	env.owner.writer.Store(newClient(env.f.dirOwnerTLS))
	env.store = reopened.Store()
	allocator, provider := newClient(env.f.allocatorTLS), newClient(env.f.gatewayTLS)
	env.provider = provider

	if _, err := allocator.RetireGrant(ctx, DeterministicOperationID("retire-pending", grant.ID), 1, grant.ID, false, false); err == nil {
		t.Error("writer revoked the original charge after restart despite completed one-use registration")
	}
	// Exercise the clock-based maintenance path as well as explicit revoke.
	timer := time.NewTimer(time.Until(grant.Spec.ExpiresAt))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-timer.C:
	}
	if _, err := allocator.RetireGrant(ctx, DeterministicOperationID("expire-pending", grant.ID), 1, grant.ID, true, false); err == nil {
		t.Error("writer expired the pending allocation despite the original registration")
	}
	planning, err := allocator.ReadPlanningState(ctx)
	if err != nil || len(planning.State.Grants) != 1 || !planning.State.Grants[0].PendingDirCreate ||
		planning.State.Allocated.Global.Runners != 1 || len(planning.State.Reservations) != 0 {
		t.Fatalf("pending original did not retain the single planning charge: state=%+v err=%v", planning.State, err)
	}
	// Keep the same authenticated GARM instance but change the canonical command.
	changed := env.bootA
	changed.Labels = []string{"altered-command"}
	if _, err := provider.CreateStockProvider(ctx, env.opA, 1, changed, env.f.authA); err == nil || env.owner.registrationCalls.Load() != 1 {
		t.Fatalf("altered command reached the one-use registration: calls=%d err=%v", env.owner.registrationCalls.Load(), err)
	}

	env.owner.holdPrepare.Store(false)
	env.owner.failNextPrepare.Store(true)
	// The production bridge must keep one stock invocation alive through a
	// broken writer connection and a subsequent authenticated pending reply.
	tr := &interruptedStockCreateTransport{RoundTripper: provider.http.Transport}
	provider.http.Transport = tr
	bridge, err := NewGatewayStockBridge(provider, env.f.authA.Controller, []admission.StockProviderAuthority{env.f.authA})
	if err != nil {
		t.Fatal(err)
	}
	started, err := bridge.CreateStockProvider(ctx, env.bootA, env.f.authA)
	if err != nil || started.Status != common.InstanceRunning || started.ProviderID == "" || !tr.interrupted.Load() || env.owner.failNextPrepare.Load() {
		t.Fatalf("same stock CREATE could not make progress after writer restart: status=%s err=%v", started.Status, err)
	}
	state, err = reopened.Store().ReadBrokerGrantState(ctx)
	if err != nil || len(state.Reservations) != 1 || len(state.Grants) != 1 || state.Grants[0].ID != grant.ID ||
		state.Grants[0].State != "consumed" || env.owner.registration.Load() != original || env.owner.creates.Load() != 1 {
		t.Fatalf("retry did not convert the original charge exactly once: state=%+v native creates=%d err=%v", state, env.owner.creates.Load(), err)
	}
	if _, err := provider.CreateStockProvider(ctx, env.opA, 1, env.bootA, env.f.authA); !errors.Is(err, errGatewayCreateRecoveryRequired) || env.owner.creates.Load() != 1 {
		t.Fatalf("admitted CREATE retry was not held for exact read-back: native creates=%d err=%v", env.owner.creates.Load(), err)
	}
	recovered, err := provider.RecoverStockProviderCreate(ctx, 1, env.bootA, env.f.authA)
	if err != nil || recovered.Handle != started.ProviderID || env.owner.creates.Load() != 1 {
		t.Fatalf("admitted retry did not resolve to the original: recovered=%+v err=%v", recovered, err)
	}
	env.owner.mu.Lock()
	deliveredMed := env.owner.capturedPayload.Mediation
	env.owner.mu.Unlock()
	verifyInstalledStockOriginalRelease(t, env, recovered.Handle, deliveredMed)
}

func TestGuardedDirInstalledHealthySnapshotsHoldInvalidContinuity(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode int32
	}{
		{"incomplete interval", testContinuityIncomplete},
		{"wrong owner generation", testContinuityWrongOwner},
		{"authority restarted its interval", testContinuityRestarted},
		{"broker signer cannot attest continuity", testContinuityBrokerSigner},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			env := setupInstalledPathEnv(t, nil, false, false)

			// 1. Normal stock CREATE succeeds cleanly.
			resp, err := env.provider.CreateStockProvider(ctx, env.opA, 1, env.bootA, env.f.authA)
			if err != nil || resp.Instance.ProviderID == "" {
				t.Fatalf("stock CREATE failed: %+v %v", resp, err)
			}
			env.owner.mu.Lock()
			deliveredMed := env.owner.capturedPayload.Mediation
			env.owner.mu.Unlock()

			// 2. Job runs and completes over mediated proxy.
			driveV23382JobOverDeliveredMediation(t, deliveredMed, env.proxySrv.Listener.Addr().String())
			observeFixtureDirJob(t, env.store, env.pinA, defaultFixtureJob(env.f), 1)

			// The sampled rules still look healthy while the independent reply
			// proves less than the required interval.
			if err := env.egressSnapshot(ctx); err != nil {
				t.Fatal(err)
			}
			env.continuityMode.Store(tc.mode)

			// 4. Settlement, STOP/DELETE, and slot release MUST ALL STAY PERMANENTLY HELD!
			dirOwnerClientLeaf := nativeidentity.Fingerprint(env.f.dirOwnerTLS.Certificates[0].Certificate[0])
			target, err := env.store.ReadActiveGuardedDirDrainTarget(ctx, env.pinA, 1, dirOwnerClientLeaf)
			if err != nil {
				t.Fatalf("ReadActiveGuardedDirDrainTarget failed: %v", err)
			}
			if _, err := env.ownerIntake.CloseAndSettle(ctx, target); err == nil {
				t.Fatal("CloseAndSettle accepted invalid independent evidence")
			}
			env.allowStorage.Store(true)
			delOpA, err := gatewayDeleteOperationID(env.f.authA, resp.Instance.ProviderID)
			if err != nil {
				t.Fatal(err)
			}
			delResp, err := env.provider.DeleteStockProviderWithReason(ctx, delOpA, 1, resp.Instance.ProviderID, env.f.authA)
			if err == nil || delResp.BlockedReason != gateway.NativeStockBlockedDirIntake || env.owner.retireWrites.Load() != 0 {
				t.Fatalf("DELETE/release was not held without valid interval evidence: resp=%+v err=%v writes=%d", delResp, err, env.owner.retireWrites.Load())
			}
			st, err := env.store.ReadBrokerGrantState(ctx)
			if err != nil || st.Allocated.Global.Runners != 1 {
				t.Fatalf("slot charge was not retained on continuity hold: %+v %v", st.Allocated, err)
			}
		})
	}
}

func TestGuardedDirInstalledStartHeldOnIndependentAuthorityLoss(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       int32
		wantState  string
		wantCreate int32
	}{
		{"unavailable before commission", testContinuityUnavailable, dirintake.BrokerStateUncommissioned, 0},
		{"unavailable before START", testContinuityWriterUnavailable, dirintake.BrokerStateOpen, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := setupInstalledPathEnv(t, nil, false, false)
			env.continuityMode.Store(tc.mode)
			if _, err := env.provider.CreateStockProvider(t.Context(), env.opA, 1, env.bootA, env.f.authA); err == nil {
				t.Fatal("START succeeded without independent egress evidence")
			}
			if env.broker.State() != tc.wantState || env.owner.creates.Load() != tc.wantCreate || env.owner.original.Load() != nil {
				t.Fatalf("authority loss changed the guarded boundary: broker=%s creates=%d", env.broker.State(), env.owner.creates.Load())
			}
			state, err := env.store.ReadBrokerGrantState(t.Context())
			if err != nil || state.Allocated.Global.Runners != 1 {
				t.Fatalf("START hold lost the charge: %+v %v", state.Allocated, err)
			}
		})
	}
}

func fixtureContinuityReaders(t *testing.T, f *activeWriterFixture, brokerSigner ed25519.PrivateKey, continuityMode *atomic.Int32, expected func() dirintake.ContinuityBinding) (dirintake.ContinuityPin, *dirintake.ContinuityClient, *dirintake.ContinuityClient) {
	contSigner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{77}, ed25519.SeedSize))
	contPub := contSigner.Public().(ed25519.PublicKey)
	pin := dirintake.ContinuityPin{PublicKeyHex: hex.EncodeToString(contPub), LeaseID: strings.Repeat("e", 64), EnforcementSHA256: strings.Repeat("f", 64)}
	contStart := time.Now().UTC().Add(-time.Minute)
	contServerTLS, _ := f.pki.mintTLS(t, "egress-authority", false)
	contBrokerTLS, _ := f.pki.mintTLS(t, "egress-broker-reader", true)
	contWriterTLS, _ := f.pki.mintTLS(t, "egress-writer-reader", true)
	contBrokerTLS.RootCAs, contWriterTLS.RootCAs = f.pki.roots, f.pki.roots
	brokerReaderPin, writerReaderPin := spkiOf(t, contBrokerTLS), spkiOf(t, contWriterTLS)
	// Only this fixture endpoint possesses the continuity private key.
	// The broker and writer each have a different read-only TLS role.
	authority := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer := writeranchor.CheckpointKey(r.TLS.PeerCertificates[0])
		var query dirintake.ContinuityRequest
		if expected() == (dirintake.ContinuityBinding{}) || r.Method != http.MethodPost || r.URL.Path != dirintake.RouteReadContinuity ||
			(peer != brokerReaderPin && peer != writerReaderPin) ||
			json.NewDecoder(r.Body).Decode(&query) != nil || query.LeaseID != pin.LeaseID ||
			query.EnforcementSHA256 != pin.EnforcementSHA256 || query.Binding != expected() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		now := time.Now().UTC()
		stmt := dirintake.ContinuityStatement{
			Version: dirintake.ContinuityProofVersion, Mechanism: dirintake.ContinuityMechanism,
			Request: query, StartedAt: contStart, ContinuousThrough: now, ObservedAt: now, ExpiresAt: now.Add(5 * time.Second),
		}
		switch continuityMode.Load() {
		case testContinuityIncomplete:
			stmt.ContinuousThrough = query.MustCoverThrough.Add(-time.Nanosecond)
		case testContinuityUnavailable:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case testContinuityWrongOwner:
			stmt.Request.Binding.OwnerIncarnation = strings.Repeat("8", 64)
		case testContinuityRestarted:
			stmt.StartedAt = now
		case testContinuityWriterUnavailable:
			if peer == writerReaderPin {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		signer := contSigner
		if continuityMode.Load() == testContinuityBrokerSigner {
			signer = brokerSigner
		}
		body, _ := json.Marshal(stmt)
		sig := ed25519.Sign(signer, append([]byte("garm-dir-egress-continuity-sign/v2\x00"), body...))
		w.Header().Set("Content-Type", "application/json")
		raw, _ := json.Marshal(dirintake.ContinuityEnvelope{Statement: stmt, SignatureHex: hex.EncodeToString(sig)})
		_, _ = w.Write(raw)
	}))
	contServerTLS.ClientAuth = tls.RequireAndVerifyClientCert
	contServerTLS.ClientCAs = f.pki.roots
	contServerTLS.MinVersion = tls.VersionTLS13
	authority.TLS = contServerTLS
	authority.StartTLS()
	t.Cleanup(authority.Close)
	contServerPin := spkiOf(t, contServerTLS)
	brokerContinuity, err := dirintake.NewContinuityClient(authority.URL, contServerPin, contBrokerTLS, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(brokerContinuity.Close)
	writerContinuity, err := dirintake.NewContinuityClient(authority.URL, contServerPin, contWriterTLS, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writerContinuity.Close)

	return pin, brokerContinuity, writerContinuity
}
