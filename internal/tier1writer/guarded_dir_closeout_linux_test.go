//go:build linux

package tier1writer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	common "github.com/cloudbase/garm-provider-common/params"
)

type closeoutFixtureHarness struct {
	f                 *activeWriterFixture
	srv               *Server
	store             *admission.SQLiteStore
	allocator         *Client
	provider          *Client
	operator          *Client
	ownerClient       *Client
	a, b              nativeidentity.DirAllocation
	pinA, pinB        admission.GuardedDirRoute
	owner             *turnoverDirOwner
	dispatchA         GuardedDirProviderOwner
	entries           []GuardedDirWriterEnrollment
	intakeBackend     *acceptanceIntakeBackend
	ownerIntake       *dirintake.Coordinator
	allowStorage      *atomic.Bool
	missingPolicyPins *atomic.Bool
	stalePolicyGen    *atomic.Bool
	wrongPolicySHA    *atomic.Bool
	jitA              stockjit.Policy
}

func setupCloseoutFixture(t *testing.T, rollout *GuardedDirRolloutPolicy, repoIDA, repoIDB int64, wfA, wfB []int64) *closeoutFixtureHarness {
	t.Helper()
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
	ownerClient := mkWriterClient(f.dirOwnerTLS)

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

	_, _, fenceReaderA, _, _ := startFixtureDirFence(t, f, a)
	_, _, fenceReaderB, _, _ := startFixtureDirFence(t, f, b)

	intakeBackend := &acceptanceIntakeBackend{
		signer: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize)),
		epoch:  strings.Repeat("f", 64),
	}
	ownerIntake, writerIntake := startFixtureIntakeServer(t, f, intakeBackend)

	owner := &turnoverDirOwner{private: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))}
	owner.writer.Store(ownerClient)
	ownerLeaf := nativeidentity.Fingerprint(cfgA.TLS.Certificates[0].Certificate[0])
	dispatchHandler := GuardedDirOwnerHandler(nil, owner, ownerLeaf)
	f.dirOwnerDispatch.Store(&dispatchHandler)
	dispatch, err := NewGuardedDirOwnerClient(cfgA.Endpoint, cfgA.OwnerServerLeaf, cfgA.TLS)
	if err != nil {
		t.Fatal(err)
	}

	var allowStorage atomic.Bool
	var missingPolicyPins atomic.Bool
	var stalePolicyGen atomic.Bool
	var wrongPolicySHA atomic.Bool
	const currentPolicyGen uint64 = 3
	exclPolicyA := strings.Repeat("1", 64)
	exclPolicyB := strings.Repeat("2", 64)
	storageKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	makeCustody := func(alloc nativeidentity.DirAllocation, exclPolicy string) *dircustody.Client {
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
				sample := nativeidentity.DirHeadroomStatement{
					Version: nativeidentity.DirHeadroomVersion, StorageBackend: nativeidentity.DirStorageBackend,
					AllocationSHA256: alloc.Digest(), BackingDirectory: alloc.BackingDirectory, AvailableBytes: 64 << 30,
					Challenge: in.Challenge, ObservedAt: now, ExpiresAt: now.Add(8 * time.Second),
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
				gen := currentPolicyGen
				policySHA := exclPolicy
				switch {
				case missingPolicyPins.Load():
					gen = 0
					policySHA = ""
				case stalePolicyGen.Load():
					gen = currentPolicyGen - 1
				case wrongPolicySHA.Load():
					policySHA = strings.Repeat("9", 64)
				}
				st := nativeidentity.DirStorageRetirement{
					Version: nativeidentity.DirStorageRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
					OriginalSHA256: in.Original.Digest(), AllocationSHA256: alloc.Digest(),
					PolicyGeneration: gen, ExclusionPolicySHA: policySHA,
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
	t.Cleanup(metadataA.Close)
	sourceB := f.dirStockSource
	sourceB.Pool = f.poolB
	jitB := jitA
	jitB.PoolID, jitB.GitHubURL = f.poolB, "https://github.example/example/repo-b"
	metadataB, err := stockjit.NewManaged(ctx, jitB, sourceB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(metadataB.Close)

	pinA := admission.GuardedDirRoute{
		Allocation: a, OwnerKey: hex.EncodeToString(owner.private.Public().(ed25519.PublicKey)),
		StorageKey: hex.EncodeToString(storageKey.Public().(ed25519.PublicKey)), FreeFloor: 1 << 20,
		PolicyGeneration: currentPolicyGen, ExclusionPolicySHA256: exclPolicyA,
	}
	pinB := admission.GuardedDirRoute{
		Allocation: b, OwnerKey: hex.EncodeToString(owner.private.Public().(ed25519.PublicKey)),
		StorageKey: hex.EncodeToString(storageKey.Public().(ed25519.PublicKey)), FreeFloor: 1 << 20,
		PolicyGeneration: currentPolicyGen, ExclusionPolicySHA256: exclPolicyB,
	}
	observe := func(src stockidentity.Configuration) func(context.Context, admission.StockProviderAuthority) (stockidentity.Observation, error) {
		return func(ctx context.Context, _ admission.StockProviderAuthority) (stockidentity.Observation, error) {
			return stockidentity.Observe(ctx, src)
		}
	}
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	ownerB := &lostDirProviderAcknowledgement{}
	entries := []GuardedDirWriterEnrollment{
		{
			Route: pinA, Rollout: rollout, RepositoryNumericID: repoIDA, AllowedWorkflowIDs: wfA,
			Lease: makeCustody(a, exclPolicyA), Reader: makeCustody(a, exclPolicyA), Fence: fenceReaderA, Intake: writerIntake,
			OwnerEndpoint: cfgA.Endpoint, OwnerTLS: cfgA.TLS, CreateSigner: signer, ObservePool: observe(f.dirStockSource),
			Provider: &GuardedDirProviderEnrollment{
				Policy: f.lifecycleOwner.Policy, Metadata: metadataA, Stock: f.dirStockSource, Owner: dispatch,
				RepositoryNumericID: repoIDA,
			},
		},
		{
			Route: pinB, Rollout: rollout, RepositoryNumericID: repoIDB, AllowedWorkflowIDs: wfB,
			Lease: makeCustody(b, exclPolicyB), Reader: makeCustody(b, exclPolicyB), Fence: fenceReaderB, Intake: writerIntake,
			OwnerEndpoint: cfgB.Endpoint, OwnerTLS: cfgB.TLS, CreateSigner: signer, ObservePool: observe(sourceB),
			Provider: &GuardedDirProviderEnrollment{
				Policy: f.dirOwnerB.Policy, Metadata: metadataB, Stock: sourceB, Owner: ownerB,
				RepositoryNumericID: repoIDB,
			},
		},
	}
	if err := srv.AttachGuardedDirWriter(ctx, entries); err != nil {
		t.Fatal(err)
	}
	return &closeoutFixtureHarness{
		f: f, srv: srv, store: store, allocator: allocator, provider: provider, operator: operator,
		ownerClient: ownerClient, a: a, b: b, pinA: pinA, pinB: pinB, owner: owner, dispatchA: dispatch,
		entries: entries, intakeBackend: intakeBackend, ownerIntake: ownerIntake, allowStorage: &allowStorage,
		missingPolicyPins: &missingPolicyPins, stalePolicyGen: &stalePolicyGen, wrongPolicySHA: &wrongPolicySHA, jitA: jitA,
	}
}

func (h *closeoutFixtureHarness) issueGrant(t *testing.T, alloc nativeidentity.DirAllocation, auth admission.StockProviderAuthority, hostSeq int64, tag string) error {
	t.Helper()
	ctx := t.Context()
	state, err := h.store.ReadBrokerGrantState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p := state.PoolProfiles[alloc.GARMPoolID]
	now := time.Now().UTC()
	batch := admission.BrokerGrantBatch{
		ID: DeterministicOperationID("closeout-grant", tag), PolicyRevision: state.Policy.Revision,
		ExpectedSequence: state.Sequence, EvidenceNotBefore: &now,
		Grants: []admission.BrokerGrantSpec{{
			Authority: auth, Host: alloc.Host, HostBindingSequence: hostSeq,
			Resources: p.Resources, Execution: p.Execution, ExpiresAt: now.Add(time.Minute),
		}},
	}
	_, err = h.allocator.IssueGuardedDirGrant(ctx, GuardedDirGrantRequest{
		MutationHeader: MutationHeader{OperationID: batch.ID, Generation: 1},
		RequestKey:     alloc.RequestKey, Batch: batch,
		LeaseRequest: dircustody.LeaseRequest{Challenge: strings.Repeat("c", 64)},
	})
	return err
}

func (h *closeoutFixtureHarness) startRepoA(t *testing.T) string {
	t.Helper()
	ctx := t.Context()
	h.f.dirStockCreatesVisible.Store(true)
	state, _ := h.store.ReadBrokerGrantState(ctx)
	profA := state.PoolProfiles[h.f.poolA]
	osName, arch, toolURL := string(common.Linux), string(common.Amd64), "https://stock.invalid/runner-linux-x64.tar.gz"
	bootA := common.BootstrapInstance{
		Name: "runner-original", PoolID: h.f.poolA, RepoURL: h.jitA.GitHubURL, MetadataURL: h.jitA.MetadataURL,
		JitConfigEnabled: true, InstanceToken: "fixture-token", CallbackURL: "https://stock.invalid/api/callback",
		OSType: common.Linux, OSArch: common.Amd64, Flavor: profA.Execution.Flavor, Image: profA.Execution.Image,
		Tools: []common.RunnerApplicationDownload{{OS: &osName, Architecture: &arch, DownloadURL: &toolURL}},
	}
	opA := admission.Tier1GatewayCreateOperationID(h.f.authA, bootA.Name)
	_, _ = h.provider.CreateStockProvider(ctx, opA, 1, bootA, h.f.authA)
	recA, err := h.provider.RecoverStockProviderCreate(ctx, 1, bootA, h.f.authA)
	if err != nil || recA.Handle == "" {
		t.Fatalf("recover START for repo A failed: %+v %v", recA, err)
	}
	return recA.Handle
}

func TestProspectiveBirthPolicyNeverAdmitsRunnableWork(t *testing.T) {
	p := GuardedDirRolloutPolicy{
		Mode:                 GuardedDirModeCommissionedLive,
		AllowedRepositoryIDs: []int64{101},
		AllowedWorkflowIDs:   []int64{40},
		AdmittedHosts: map[string]GuardedDirHostAdmission{
			"host-a": {Host: "host-a", HostMode: dircustody.HostModeDedicated, OnboardingConfigSHA256: strings.Repeat("a", 64), ProspectiveBirth: true},
		},
	}
	if err := p.AuthorizeProspectiveBirth("host-a", 101, []int64{40}); err != nil {
		t.Fatal(err)
	}
	if p.CommissionedLiveReady() || p.AuthorizeAdmission("host-a", 101, []int64{40}) == nil {
		t.Fatal("prospective scope authorized runnable work")
	}
	if !errors.Is(p.AuthorizeProspectiveBirth("host-a", 999, []int64{40}), ErrRolloutRepositoryDenied) ||
		!errors.Is(p.AuthorizeProspectiveBirth("host-a", 101, []int64{99}), ErrRolloutWorkflowDenied) ||
		p.AuthorizeProspectiveBirth("host-b", 101, []int64{40}) == nil {
		t.Fatal("prospective scope broadened identity or allowlists")
	}
	h := p.AdmittedHosts["host-a"]
	h.ProspectiveBirth = false
	p.AdmittedHosts["host-a"] = h
	if p.AuthorizeProspectiveBirth("host-a", 101, []int64{40}) == nil {
		t.Fatal("missing explicit opt-in accepted")
	}
	h.ProspectiveBirth, h.Eligible = true, true
	p.AdmittedHosts["host-a"] = h
	if p.Validate() == nil {
		t.Fatal("contradictory rollout states accepted")
	}
	h.Eligible = false
	p.AdmittedHosts["host-a"] = h
	p.Mode = GuardedDirModeObservationOnly
	if p.AuthorizeProspectiveBirth("host-a", 101, []int64{40}) == nil {
		t.Fatal("observation mode allowed a first reservation")
	}
}

func TestGuardedDirRolloutControlsAllowlistPauseAndDrain(t *testing.T) {
	validDigest := strings.Repeat("a", 64)
	basePolicy := GuardedDirRolloutPolicy{
		Mode:                 GuardedDirModeCommissionedLive,
		AllowedRepositoryIDs: []int64{101, 202},
		AllowedWorkflowIDs:   []int64{40, 41},
		AdmittedHosts: map[string]GuardedDirHostAdmission{
			"host-a": {
				Host:                   "host-a",
				HostMode:               dircustody.HostModeCoexistenceScoped,
				OnboardingConfigSHA256: validDigest,
				Eligible:               true,
				Commissioned:           true,
			},
			"host-b": {
				Host:                   "host-b",
				HostMode:               dircustody.HostModeDedicated,
				OnboardingConfigSHA256: strings.Repeat("b", 64),
				Eligible:               true,
				Commissioned:           true,
			},
		},
	}

	if err := basePolicy.AuthorizeAdmission("host-a", 101, []int64{40}); err != nil {
		t.Fatalf("expected commissioned coexistence_scoped host + allowlisted repo/workflow to pass: %v", err)
	}
	if err := basePolicy.AuthorizeAdmission("host-b", 202, []int64{40, 41}); err != nil {
		t.Fatalf("expected commissioned dedicated_host + allowlisted repo/workflow to pass: %v", err)
	}
	if err := basePolicy.AuthorizeAdmission("host-a", 999, []int64{40}); !errors.Is(err, ErrRolloutRepositoryDenied) {
		t.Fatalf("expected ErrRolloutRepositoryDenied, got %v", err)
	}
	if err := basePolicy.AuthorizeAdmission("host-a", 101, []int64{99}); !errors.Is(err, ErrRolloutWorkflowDenied) {
		t.Fatalf("expected ErrRolloutWorkflowDenied, got %v", err)
	}
	if err := basePolicy.AuthorizeAdmission("host-unqualified", 101, []int64{40}); !errors.Is(err, ErrRolloutHostUnqualified) {
		t.Fatalf("expected ErrRolloutHostUnqualified, got %v", err)
	}
	uncommissioned := basePolicy
	uncommissioned.AdmittedHosts = map[string]GuardedDirHostAdmission{
		"host-a": {Host: "host-a", HostMode: dircustody.HostModeCoexistenceScoped, OnboardingConfigSHA256: validDigest, Eligible: false, Commissioned: true},
	}
	if err := uncommissioned.AuthorizeAdmission("host-a", 101, []int64{40}); !errors.Is(err, ErrRolloutHostUnqualified) {
		t.Fatalf("expected ErrRolloutHostUnqualified for ineligible host, got %v", err)
	}
	obs := basePolicy
	obs.Mode = GuardedDirModeObservationOnly
	if err := obs.AuthorizeAdmission("host-a", 101, []int64{40}); !errors.Is(err, ErrRolloutObservationOnly) {
		t.Fatalf("expected ErrRolloutObservationOnly, got %v", err)
	}
	arb := basePolicy
	arb.AllowArbitrarySharedWorkflows = true
	if err := arb.AuthorizeAdmission("host-a", 101, []int64{40}); !errors.Is(err, ErrArbitrarySharedWorkflowsDenied) {
		t.Fatalf("expected ErrArbitrarySharedWorkflowsDenied, got %v", err)
	}

	// End-to-end writer check: denied repo 999 refused before admission;
	// allowlisted repo 101 admitted; operator pause blocks new admissions while
	// preserving A's charge AND allowing safe drain, retirement, and exact release!
	rollout := &GuardedDirRolloutPolicy{
		Mode:                 GuardedDirModeCommissionedLive,
		AllowedRepositoryIDs: []int64{101},
		AllowedWorkflowIDs:   []int64{40},
		AdmittedHosts: map[string]GuardedDirHostAdmission{
			"host-a": {Host: "host-a", HostMode: dircustody.HostModeCoexistenceScoped, OnboardingConfigSHA256: validDigest, Eligible: true, Commissioned: true},
			"host-b": {Host: "host-b", HostMode: dircustody.HostModeCoexistenceScoped, OnboardingConfigSHA256: validDigest, Eligible: true, Commissioned: true},
		},
	}
	h := setupCloseoutFixture(t, rollout, 101, 999, []int64{40}, []int64{40})
	ctx := t.Context()

	// Denied numeric repo ID 999 MUST be refused!
	if err := h.issueGrant(t, h.b, h.f.authB, h.f.dirHostBindingSeqB, "denied-repo-999"); err == nil {
		t.Fatal("denied numeric repository ID 999 was granted capacity")
	}
	// Allowlisted repo 101 on host-a succeeds.
	if err := h.issueGrant(t, h.a, h.f.authA, h.f.hostBindingSeq, "allowed-repo-101"); err != nil {
		t.Fatalf("allowlisted repo 101 grant failed: %v", err)
	}
	handleA := h.startRepoA(t)

	// Operator pauses new admissions -> charge stays intact, new grants refused,
	// AND in-flight original still safely drains, retires storage, and releases!
	if _, err := h.operator.SetGrantsPaused(ctx, DeterministicOperationID("pause-rollout", "1"), 1, true); err != nil {
		t.Fatalf("SetGrantsPaused(true) failed: %v", err)
	}
	stPaused, err := h.store.ReadBrokerGrantState(ctx)
	if err != nil || stPaused.Allocated.Global.Runners != 1 {
		t.Fatalf("pause altered occupied charge: %+v %v", stPaused.Allocated, err)
	}
	if err := h.issueGrant(t, h.a, h.f.authA, h.f.hostBindingSeq, "blocked-while-paused"); err == nil {
		t.Fatal("new grant succeeded while paused")
	}

	observeFixtureDirJob(t, h.store, h.pinA, defaultFixtureJob(h.f), 1)
	dirOwnerClientLeaf := nativeidentity.Fingerprint(h.f.dirOwnerTLS.Certificates[0].Certificate[0])
	target, err := h.store.ReadActiveGuardedDirDrainTarget(ctx, h.pinA, 1, dirOwnerClientLeaf)
	if err != nil {
		t.Fatalf("ReadActiveGuardedDirDrainTarget while paused failed: %v", err)
	}
	h.intakeBackend.settled.Store(true)
	if _, err := h.ownerIntake.CloseAndSettle(ctx, target); err != nil {
		t.Fatalf("CloseAndSettle while paused failed: %v", err)
	}
	h.allowStorage.Store(true)
	delOpA, err := gatewayDeleteOperationID(h.f.authA, handleA)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := h.provider.DeleteStockProviderWithReason(ctx, delOpA, 1, handleA, h.f.authA)
	if err != nil || rel.Receipt.Outcome != gateway.DeletionReleased {
		t.Fatalf("safe drain/release while paused failed: %+v %v", rel, err)
	}
	stAfter, err := h.store.ReadBrokerGrantState(ctx)
	if err != nil || stAfter.Allocated.Global.Runners != 0 {
		t.Fatalf("expected 0 runners after safe release while paused, got %+v %v", stAfter.Allocated, err)
	}
}

func TestGuardedDirTwoRepoNegativeQueuedUntilValidRetirementProof(t *testing.T) {
	rollout := &GuardedDirRolloutPolicy{
		Mode:                 GuardedDirModeCommissionedLive,
		AllowedRepositoryIDs: []int64{101, 202},
		AllowedWorkflowIDs:   []int64{40},
		AdmittedHosts: map[string]GuardedDirHostAdmission{
			"host-a": {Host: "host-a", HostMode: dircustody.HostModeCoexistenceScoped, OnboardingConfigSHA256: strings.Repeat("a", 64), Eligible: true, Commissioned: true},
			"host-b": {Host: "host-b", HostMode: dircustody.HostModeCoexistenceScoped, OnboardingConfigSHA256: strings.Repeat("b", 64), Eligible: true, Commissioned: true},
		},
	}
	h := setupCloseoutFixture(t, rollout, 101, 202, []int64{40}, []int64{40})
	ctx := t.Context()

	// 1. Repo A acquires sole slot and runs.
	if err := h.issueGrant(t, h.a, h.f.authA, h.f.hostBindingSeq, "repo-a"); err != nil {
		t.Fatalf("repo A grant failed: %v", err)
	}
	handleA := h.startRepoA(t)

	// 2. Repo A completes work & closes intake, BUT storage retirement is NOT yet
	//    proven (busy/unretired storage)!
	observeFixtureDirJob(t, h.store, h.pinA, defaultFixtureJob(h.f), 1)
	dirOwnerClientLeaf := nativeidentity.Fingerprint(h.f.dirOwnerTLS.Certificates[0].Certificate[0])
	target, err := h.store.ReadActiveGuardedDirDrainTarget(ctx, h.pinA, 1, dirOwnerClientLeaf)
	if err != nil {
		t.Fatalf("ReadActiveGuardedDirDrainTarget failed: %v", err)
	}
	h.intakeBackend.settled.Store(true)
	if _, err := h.ownerIntake.CloseAndSettle(ctx, target); err != nil {
		t.Fatalf("CloseAndSettle failed: %v", err)
	}

	delOpA, err := gatewayDeleteOperationID(h.f.authA, handleA)
	if err != nil {
		t.Fatal(err)
	}
	// Missing/busy storage retirement proof holds A's charge!
	if resp, err := h.provider.DeleteStockProviderWithReason(ctx, delOpA, 1, handleA, h.f.authA); err == nil || resp.Receipt.Outcome == gateway.DeletionReleased {
		t.Fatalf("charge released without valid storage retirement proof: %+v %v", resp, err)
	}
	// Forged/mismatched retirement proof with altered DiskSequence (index replacement) fails closed!
	forgedOriginal := target.Original
	forgedOriginal.PreStart.Allocation.DiskSequence++
	if _, err := h.ownerClient.ReleaseGuardedDir(ctx, GuardedDirReleaseRequest{
		MutationHeader: MutationHeader{OperationID: DeterministicOperationID("forged-release", "1"), Generation: 1},
		Original: dircustody.RetainedReceiptRequest{
			Original:    forgedOriginal,
			Challenge:   strings.Repeat("7", 64),
			DeleteClaim: strings.Repeat("8", 64),
			DeleteID:    "99999999-9999-4999-8999-999999999999",
		},
		OwnerProof: json.RawMessage(`{}`),
	}); err == nil {
		t.Fatal("forged/mismatched retirement proof released charge")
	}

	// NEGATIVE CASE: Repo B MUST stay queued at cap 1 until valid retirement proof arrives!
	if err := h.issueGrant(t, h.b, h.f.authB, h.f.dirHostBindingSeqB, "repo-b-queued-no-proof"); err == nil {
		t.Fatal("repo B acquired slot before valid storage retirement proof arrived")
	}
	heldState, err := h.store.ReadBrokerGrantState(ctx)
	if err != nil || heldState.Allocated.Global.Runners != 1 || heldState.Allocated.Pools[h.f.poolA].Runners != 1 || heldState.Allocated.Pools[h.f.poolB].Runners != 0 {
		t.Fatalf("unexpected allocation state while held: %+v %v", heldState.Allocated, err)
	}

	// NEGATIVE CASE 2: Storage retirement receipt signed for a STALE policy_generation
	// MUST be rejected by the writer, preserving A's charge and keeping Repo B queued!
	h.allowStorage.Store(true)
	h.stalePolicyGen.Store(true)
	if resp, err := h.provider.DeleteStockProviderWithReason(ctx, delOpA, 1, handleA, h.f.authA); err == nil || resp.Receipt.Outcome == gateway.DeletionReleased {
		t.Fatalf("charge released on stale policy_generation storage retirement receipt: %+v %v", resp, err)
	}
	if err := h.issueGrant(t, h.b, h.f.authB, h.f.dirHostBindingSeqB, "repo-b-queued-stale-policy-gen"); err == nil {
		t.Fatal("repo B acquired slot despite stale policy_generation retirement receipt")
	}

	// 3. POSITIVE RESOLUTION: valid independent storage retirement proof with exact
	//    current policy_generation arrives -> A releases exactly once, replay is
	//    idempotent, and Repo B takes the sole slot!
	h.stalePolicyGen.Store(false)
	rel1, err := h.provider.DeleteStockProviderWithReason(ctx, delOpA, 1, handleA, h.f.authA)
	if err != nil || rel1.Receipt.Outcome != gateway.DeletionReleased {
		t.Fatalf("expected atomic release once valid proof arrived, got %+v %v", rel1, err)
	}
	rel2, err := h.provider.DeleteStockProviderWithReason(ctx, delOpA, 1, handleA, h.f.authA)
	if err != nil || rel2.Receipt != rel1.Receipt {
		t.Fatalf("replayed DELETE did not return exact idempotent receipt: %+v %v", rel2, err)
	}
	if err := h.issueGrant(t, h.b, h.f.authB, h.f.dirHostBindingSeqB, "repo-b-after-valid-proof"); err != nil {
		t.Fatalf("repo B failed to acquire slot after valid retirement proof: %v", err)
	}
	finalState, err := h.store.ReadBrokerGrantState(ctx)
	if err != nil || finalState.Allocated.Global.Runners != 1 || finalState.Allocated.Pools[h.f.poolA].Runners != 0 || finalState.Allocated.Pools[h.f.poolB].Runners != 1 {
		t.Fatalf("unexpected final turnover state: %+v %v", finalState.Allocated, err)
	}
}

func TestGuardedDirBrokerRejectsDeniedNumericRepositoryAndWorkflow(t *testing.T) {
	ctx := t.Context()
	f := setupActiveTier1BackendFixture(t, nativeidentity.DirStorageBackend, true)
	cfgA := f.lifecycleOwner.Connection
	cfgA.StorageBackend = nativeidentity.DirStorageBackend
	aEpoch, err := nativeidentity.ObserveOwnerEpoch(ctx, cfgA)
	if err != nil {
		t.Fatal(err)
	}
	a := fixtureDirAllocation(f, aEpoch)
	a.Version, a.RequestKey = nativeidentity.DirStagedAllocationVersion, a.ID
	archive, err := protectedboot.ApprovedRunnerArchiveFor(protectedboot.PinnedRunnerRelease, "x64")
	if err != nil {
		t.Fatal(err)
	}
	enroll := dirintake.BrokerEnrollment{
		Allocation: a,
		Paths: remotedisktelemetry.GuardedDirPaths{
			BackingDirectory: "/var/lib/garm-dir-custody/backing",
			BackingFile:      "/var/lib/garm-dir-custody/backing/alloc.img",
			SourceDirectory:  "/var/lib/garm-dir-custody/mounts/alloc",
		},
		RunnerID:               0,
		RunnerName:             "",
		AllowDynamicCommission: true,
		ProxyURL:               "http://127.0.0.1:18443",
		RunnerRelease:          protectedboot.PinnedRunnerRelease,
		RunnerArch:             "x64",
		RunnerArchiveSHA256:    archive.SHA256,
		ProtocolProfile:        protectedboot.PinnedRunnerProtocolProfile,
		WorkflowLane:           protectedboot.WorkflowLaneControlledTest,
		RepositoryNumericID:    101,
		AllowedRepositoryIDs:   []int64{101, 202},
		AllowedWorkflowIDs:     []int64{40},
		AllowedUpstreamHosts:   []string{"broker.actions.githubusercontent.com"},
		MediationCASHA256:      strings.Repeat("a", 64),
		InitialHead:            writeranchor.Head{Epoch: 1, CheckpointSHA256: strings.Repeat("b", 64)},
	}
	if err := enroll.Validate(); err != nil {
		t.Fatalf("valid broker enrollment with numeric repo allowlist rejected: %v", err)
	}
	badRepo := enroll
	badRepo.RepositoryNumericID = 999
	if err := badRepo.Validate(); !errors.Is(err, dirintake.ErrIntakeConflict) {
		t.Fatalf("broker enrollment with repo outside allowlist must fail, got %v", err)
	}
	arbLane := enroll
	arbLane.WorkflowLane = protectedboot.WorkflowLaneSharedCI
	if err := arbLane.Validate(); !errors.Is(err, protectedboot.ErrCredentialIsolationRequired) {
		t.Fatalf("arbitrary shared workflows must fail with ErrCredentialIsolationRequired, got %v", err)
	}
	goodReq := dirintake.CommissionRequest{
		Allocation:           a,
		RunnerID:             77,
		RunnerName:           "runner-77",
		OwnerIncarnation:     a.OwnerIncarnation,
		OwnerScopeSHA256:     a.OwnerScopeSHA256,
		WriterGeneration:     1,
		RequestKey:           a.RequestKey,
		RunnerRelease:        protectedboot.PinnedRunnerRelease,
		RunnerArch:           "x64",
		WorkflowLane:         protectedboot.WorkflowLaneControlledTest,
		RepositoryNumericID:  101,
		AllowedRepositoryIDs: []int64{101, 202},
		AllowedWorkflowIDs:   []int64{40},
	}
	if !goodReq.Valid() {
		t.Fatal("valid CommissionRequest rejected")
	}
	deniedReq := goodReq
	deniedReq.RepositoryNumericID = 999
	if deniedReq.Valid() {
		t.Fatal("CommissionRequest with denied numeric repository ID accepted")
	}
}

func TestGuardedDirPolicyPinsRequiredForAttachRetainedReleaseAndReceiptVerification(t *testing.T) {
	ctx := t.Context()
	rollout := &GuardedDirRolloutPolicy{
		Mode:                 GuardedDirModeCommissionedLive,
		AllowedRepositoryIDs: []int64{101, 202},
		AllowedWorkflowIDs:   []int64{40},
		AdmittedHosts: map[string]GuardedDirHostAdmission{
			"host-a": {Host: "host-a", HostMode: dircustody.HostModeCoexistenceScoped, OnboardingConfigSHA256: strings.Repeat("a", 64), Eligible: true, Commissioned: true},
			"host-b": {Host: "host-b", HostMode: dircustody.HostModeCoexistenceScoped, OnboardingConfigSHA256: strings.Repeat("b", 64), Eligible: true, Commissioned: true},
		},
	}
	h := setupCloseoutFixture(t, rollout, 101, 202, []int64{40}, []int64{40})

	// 1. Run Repo A on the correctly pinned route, complete work, and settle intake.
	if err := h.issueGrant(t, h.a, h.f.authA, h.f.hostBindingSeq, "pinned-a"); err != nil {
		t.Fatalf("pinned repo A grant failed: %v", err)
	}
	handleA := h.startRepoA(t)
	observeFixtureDirJob(t, h.store, h.pinA, defaultFixtureJob(h.f), 1)
	dirOwnerClientLeaf := nativeidentity.Fingerprint(h.f.dirOwnerTLS.Certificates[0].Certificate[0])
	target, err := h.store.ReadActiveGuardedDirDrainTarget(ctx, h.pinA, 1, dirOwnerClientLeaf)
	if err != nil {
		t.Fatalf("ReadActiveGuardedDirDrainTarget failed: %v", err)
	}
	h.intakeBackend.settled.Store(true)
	if _, err := h.ownerIntake.CloseAndSettle(ctx, target); err != nil {
		t.Fatalf("CloseAndSettle failed: %v", err)
	}

	// 2. Restart writer to test AttachGuardedDirWriter policy-pin enforcement across
	//    active and retained-only release routes before re-attaching pinned routes.
	if err := h.srv.Close(); err != nil {
		t.Fatal(err)
	}
	srv2, writerServer2 := startTestWriterServer(t, ctx, h.f, h.f.writer1TLS)

	obsRollout := *rollout
	obsRollout.Mode = GuardedDirModeObservationOnly
	unpinnedActive := h.entries[0]
	unpinnedActive.Route.PolicyGeneration = 0
	unpinnedActive.Route.ExclusionPolicySHA256 = ""

	unpinnedRetained := h.entries[0]
	unpinnedRetained.RetainedOnly = true
	unpinnedRetained.Provider = nil
	unpinnedRetained.OriginalOwner = h.dispatchA
	unpinnedRetained.Route.PolicyGeneration = 0
	unpinnedRetained.Route.ExclusionPolicySHA256 = ""

	for _, tc := range []struct {
		name  string
		entry GuardedDirWriterEnrollment
	}{
		{"commissioned_live_active_unpinned", unpinnedActive},
		{"observation_only_active_unpinned", func() GuardedDirWriterEnrollment {
			e := unpinnedActive
			e.Rollout = &obsRollout
			return e
		}()},
		{"require_policy_pins_active_unpinned", func() GuardedDirWriterEnrollment {
			e := unpinnedActive
			e.Rollout = nil
			e.RequirePolicyPins = true
			return e
		}()},
		{"commissioned_live_retained_only_unpinned", unpinnedRetained},
		{"observation_only_retained_only_unpinned", func() GuardedDirWriterEnrollment {
			e := unpinnedRetained
			e.Rollout = &obsRollout
			return e
		}()},
		{"require_policy_pins_retained_only_unpinned", func() GuardedDirWriterEnrollment {
			e := unpinnedRetained
			e.Rollout = nil
			e.RequirePolicyPins = true
			return e
		}()},
		{"retained_only_all_zero_exclusion_policy_sha256", func() GuardedDirWriterEnrollment {
			e := unpinnedRetained
			e.RequirePolicyPins = true
			e.Route.PolicyGeneration = 3
			e.Route.ExclusionPolicySHA256 = strings.Repeat("0", 64)
			return e
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := srv2.AttachGuardedDirWriter(ctx, []GuardedDirWriterEnrollment{tc.entry}); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("%s: expected ErrUnavailable, got %v", tc.name, err)
			}
		})
	}

	// 3. Re-attach Repo A as a correctly pinned RetainedOnly release route and
	//    Repo B as a correctly pinned active route (both with RequirePolicyPins: true).
	pinnedRetainedA := h.entries[0]
	pinnedRetainedA.RetainedOnly = true
	pinnedRetainedA.RequirePolicyPins = true
	pinnedRetainedA.Provider = nil
	pinnedRetainedA.OriginalOwner = h.dispatchA
	pinnedActiveB := h.entries[1]
	pinnedActiveB.RequirePolicyPins = true
	if err := srv2.AttachGuardedDirWriter(ctx, []GuardedDirWriterEnrollment{pinnedRetainedA, pinnedActiveB}); err != nil {
		t.Fatalf("correctly pinned retained-only + active routes failed to attach: %v", err)
	}

	mkClient := func(trust *tls.Config) *Client {
		c, err := NewClient(ClientConfig{Endpoint: writerServer2.URL, ServerLeafFingerprint: h.f.writer1FP}, trust)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	h.srv = srv2
	h.store = srv2.Store()
	h.allocator = mkClient(h.f.allocatorTLS)
	h.provider = mkClient(h.f.gatewayTLS)
	h.ownerClient = mkClient(h.f.dirOwnerTLS)
	h.owner.writer.Store(h.ownerClient)

	delOpA, err := gatewayDeleteOperationID(h.f.authA, handleA)
	if err != nil {
		t.Fatal(err)
	}
	h.allowStorage.Store(true)

	// 4. Release-verifier regressions over the retained-only release route:
	//    any missing or mismatched policy pin in the signed storage receipt MUST
	//    be rejected, preserving Repo A's original charge and keeping Repo B queued.
	for _, tc := range []struct {
		name string
		flag *atomic.Bool
	}{
		{"missing_policy_pins_in_storage_receipt", h.missingPolicyPins},
		{"stale_policy_generation_in_storage_receipt", h.stalePolicyGen},
		{"mismatched_exclusion_policy_sha256_in_storage_receipt", h.wrongPolicySHA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.flag.Store(true)
			defer tc.flag.Store(false)
			if resp, err := h.provider.DeleteStockProviderWithReason(ctx, delOpA, 1, handleA, h.f.authA); err == nil || resp.Receipt.Outcome == gateway.DeletionReleased {
				t.Fatalf("%s: charge released despite invalid storage receipt policy binding: %+v %v", tc.name, resp, err)
			}
			if err := h.issueGrant(t, h.b, h.f.authB, h.f.dirHostBindingSeqB, "blocked-"+tc.name); err == nil {
				t.Fatalf("%s: repo B acquired slot despite preserved original charge", tc.name)
			}
			st, err := h.store.ReadBrokerGrantState(ctx)
			if err != nil || st.Allocated.Global.Runners != 1 || st.Allocated.Pools[h.f.poolA].Runners != 1 || st.Allocated.Pools[h.f.poolB].Runners != 0 {
				t.Fatalf("%s: original charge altered on rejection: %+v %v", tc.name, st.Allocated, err)
			}
		})
	}

	// 5. Correctly pinned positive case: signed storage receipt matching BOTH
	//    configured policy pins releases Repo A via the retained-only route once,
	//    replays idempotently, and unblocks Repo B.
	rel1, err := h.provider.DeleteStockProviderWithReason(ctx, delOpA, 1, handleA, h.f.authA)
	if err != nil || rel1.Receipt.Outcome != gateway.DeletionReleased {
		t.Fatalf("correctly pinned retained-only release failed: %+v %v", rel1, err)
	}
	rel2, err := h.provider.DeleteStockProviderWithReason(ctx, delOpA, 1, handleA, h.f.authA)
	if err != nil || rel2.Receipt != rel1.Receipt {
		t.Fatalf("replayed retained-only DELETE did not return exact idempotent receipt: %+v %v", rel2, err)
	}
	if err := h.issueGrant(t, h.b, h.f.authB, h.f.dirHostBindingSeqB, "repo-b-after-retained-release"); err != nil {
		t.Fatalf("repo B grant failed after correctly pinned retained-only release: %v", err)
	}
	finalState, err := h.store.ReadBrokerGrantState(ctx)
	if err != nil || finalState.Allocated.Global.Runners != 1 || finalState.Allocated.Pools[h.f.poolA].Runners != 0 || finalState.Allocated.Pools[h.f.poolB].Runners != 1 {
		t.Fatalf("unexpected final allocation state: %+v %v", finalState.Allocated, err)
	}
}
