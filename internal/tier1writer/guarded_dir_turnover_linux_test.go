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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	common "github.com/cloudbase/garm-provider-common/params"
)

func dirFixtureSign(key ed25519.PrivateKey, domain string, v any) string {
	raw, _ := json.Marshal(v)
	return hex.EncodeToString(ed25519.Sign(key, append([]byte(domain+"\x00"), raw...)))
}

type turnoverDirOwner struct {
	writer       atomic.Pointer[Client]
	private      ed25519.PrivateKey
	original     atomic.Pointer[nativeidentity.DirIncarnation]
	closed       atomic.Bool
	creates      atomic.Int32
	retireWrites atomic.Int32
	retirementMu sync.Mutex
	deleteClaim  string
	completedAt  time.Time
}

func (o *turnoverDirOwner) Prepare(context.Context, nativeidentity.DirAllocation) (dircustody.LeaseRequest, error) {
	return dircustody.LeaseRequest{Challenge: strings.Repeat("c", 64)}, nil
}

// Only the disposable fixture synthesizes the Incus and retained-process
// results. The owner HTTP handler and every writer phase endpoint are real.
func (o *turnoverDirOwner) Create(ctx context.Context, generation uint64, a nativeidentity.DirAllocation, plan admission.ExecutionPlan, _ string) (nativeidentity.DirIncarnation, error) {
	var zero nativeidentity.DirIncarnation
	if o.creates.Add(1) != 1 {
		return zero, ErrConflict
	}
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
	re := nativeidentity.DirBootstrapReceipt{Version: nativeidentity.DirBootstrapReceiptVersion, PreStartSHA256: pre.Digest(),
		ClaimSHA256: boot.Claim.Authority.Statement.ClaimSHA256, DispatchSHA256: boot.Claim.Authority.Statement.DispatchSHA256,
		ManifestSHA256: strings.Repeat("1", 64), JITSHA256: strings.Repeat("2", 64), CompletedAt: time.Now().UTC()}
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
	// Lose the result after durable START; only exact provider recovery may
	// publish the original handle. A repeated CREATE must never reach here.
	return zero, ErrUnavailable
}

func (o *turnoverDirOwner) Observe(_ context.Context, i nativeidentity.DirIncarnation) error {
	if original := o.original.Load(); original == nil || i != *original || o.retireWrites.Load() != 0 {
		return ErrConflict
	}
	return nil
}

func (o *turnoverDirOwner) VerifyClosed(_ context.Context, target admission.GuardedDirDrainTarget) (string, error) {
	if original := o.original.Load(); !o.closed.Load() || original == nil || target.Original != *original || target.RunnerID != 123 || target.Job.JobID != 60 || target.Job.Attempt.Attempt != 2 {
		return "", ErrConflict
	}
	return strings.Repeat("a", 64), nil
}

func (o *turnoverDirOwner) Retire(ctx context.Context, generation uint64, i nativeidentity.DirIncarnation) error {
	const stopID = "12345678-1234-4234-9234-123456789005"
	const deleteID = "12345678-1234-4234-9234-123456789006"
	o.retirementMu.Lock()
	defer o.retirementMu.Unlock()
	if original := o.original.Load(); original == nil || i != *original {
		return ErrConflict
	}
	challenge, err := dirOwnerChallenge()
	if err != nil {
		return err
	}
	key := i.PreStart.Allocation.RequestKey
	if o.deleteClaim == "" {
		in := guardedDirRetirementClaimRequest{GuardedDirRetainedDeleteRequest: GuardedDirRetainedDeleteRequest{Generation: generation, RequestKey: key},
			Challenge: challenge, Phase: "stop"}
		if _, err := o.writer.Load().dirRetirementClaim(ctx, in); err != nil {
			return err
		}
		in.Phase, in.StopOperation, in.NamespaceExit = "delete", stopID, nativeidentity.DirNamespaceExitCommitment(i, stopID)
		claim, err := o.writer.Load().dirRetirementClaim(ctx, in)
		if err != nil {
			return err
		}
		o.retireWrites.Add(1)
		o.deleteClaim = claim.Authority.Statement.ClaimSHA256
		o.completedAt = time.Now().UTC()
	}
	retained := nativeidentity.DirRetainedProcess{Version: nativeidentity.DirRetainedProcessVersion, OriginalSHA256: i.Digest(),
		DeleteClaim: o.deleteClaim, DeleteID: deleteID, CompletedAt: o.completedAt}
	retainedRaw, _ := json.Marshal(nativeidentity.DirRetainedProcessEnvelope{Statement: retained, Signature: dirFixtureSign(o.private, retained.Version, retained)})
	now := time.Now().UTC()
	process := nativeidentity.DirProcessRetirement{Version: nativeidentity.DirProcessRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
		OriginalSHA256: i.Digest(), DeleteClaim: o.deleteClaim, DeleteOperation: deleteID, DeleteOutcome: "succeeded",
		ResourceID: i.PreStart.ResourceID, CgroupInode: i.CgroupInode, PIDNamespaceInode: i.PIDNamespaceInode,
		CgroupRemoved: true, NamespaceEnded: true, TerminalRecord: retained.TerminalRecord(), Challenge: challenge,
		CompletedAt: o.completedAt, ObservedAt: now, ExpiresAt: now.Add(8 * time.Second)}
	processRaw, _ := json.Marshal(nativeidentity.DirProcessRetirementEnvelope{Statement: process, Signature: dirFixtureSign(o.private, process.Version, process)})
	report := admission.GuardedDirLifecycleReport{Challenge: challenge, OwnerProof: processRaw, Delete: &admission.DirDeleteRecord{
		Claim: o.deleteClaim, Operation: deleteID, ProcessRecord: retained.TerminalRecord(), RetainedProcess: retainedRaw}}
	_, err = o.writer.Load().RecordGuardedDir(ctx, GuardedDirRecordRequest{MutationHeader: MutationHeader{
		OperationID: DeterministicOperationID("dir-owner-terminal", key+"\x00"+challenge), Generation: generation}, RequestKey: key, Report: report})
	if err != nil {
		return err
	}
	_, err = o.writer.Load().ReleaseGuardedDir(ctx, GuardedDirReleaseRequest{MutationHeader: MutationHeader{
		OperationID: DeterministicOperationID("dir-owner-release", key+"\x00"+challenge), Generation: generation},
		Original:   dircustody.RetainedReceiptRequest{Original: i, Challenge: challenge, DeleteClaim: o.deleteClaim, DeleteID: deleteID},
		OwnerProof: processRaw})
	if err != nil {
		return err
	}
	return ErrUnavailable // lose the owner's first successful release ACK
}

func observeFixtureDirJob(t *testing.T, store *admission.SQLiteStore, pin admission.GuardedDirRoute) {
	t.Helper()
	begin := time.Now().UTC()
	end := time.Now().UTC()
	const attempt = "/repos/example/repo/actions/runs/50/attempts/2"
	const jobPath = "/repos/example/repo/actions/jobs/60"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		job := map[string]any{"id": 60, "run_id": 50, "run_attempt": 2, "runner_id": 123, "runner_name": "runner-original",
			"status": "completed", "conclusion": "success", "started_at": begin, "completed_at": end}
		switch r.URL.Path {
		case attempt:
			writeJSON(w, 200, map[string]any{"id": 50, "workflow_id": 40, "run_attempt": 2, "repository": map[string]any{"id": 30, "full_name": "example/repo"},
				"status": "in_progress", "run_started_at": begin})
		case attempt + "/jobs":
			writeJSON(w, 200, map[string]any{"total_count": 1, "jobs": []any{job}})
		case jobPath:
			origin := "https://" + r.Host
			job["url"], job["run_url"] = origin+jobPath, origin+"/repos/example/repo/actions/runs/50"
			writeJSON(w, 200, job)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	src := httptest.NewTLSServer(handler)
	defer src.Close()
	roots := x509.NewCertPool()
	roots.AddCert(src.Certificate())
	repo := demandrepair.Repository{GarmID: pin.Allocation.RepositoryID, Host: "github.example", Owner: "example", Name: "repo"}
	git, err := demandrepair.NewCIHealthGitHub(src.URL, repo.Host, "test", func(context.Context, string) (string, error) {
		return "fixture-token", nil
	}, &tls.Config{RootCAs: roots}, []demandrepair.Repository{repo})
	if err != nil {
		t.Fatal(err)
	}
	defer git.Close()
	s, err := demandrepair.NewCIHealthSource(git, []demandrepair.CIRepository{{Repository: repo, GitHubID: 30}})
	if err != nil {
		t.Fatal(err)
	}
	target, err := store.ReadGuardedDirJobTarget(t.Context(), pin, 1)
	if err != nil {
		t.Fatal(err)
	}
	exact, err := s.ReadExactJobCompletion(t.Context(), repo.GarmID, demandrepair.ExactJobCompletionQuery{
		Job:      cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: s.SourceID(), RepositoryID: 30, WorkflowID: 40, RunID: 50, Attempt: 2}, JobID: 60},
		RunnerID: 123, RunnerName: "runner-original"})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := store.RecordGuardedDirCompletion(t.Context(), pin, 1, target, s, exact); err != nil {
			t.Fatal(err)
		}
	}
}

// RunStockDirProviderTwoRepositoryTurnover lets the external test enter the
// normal allocator without adding a production writer-to-allocator dependency.
func RunStockDirProviderTwoRepositoryTurnover(t *testing.T, runAllocator func(*testing.T, *Client, *garmapi.DemandClient, func(context.Context, uint64, admission.BrokerGrantBatch) error)) {
	t.Helper()
	ctx := t.Context()
	f := setupActiveTier1BackendFixture(t, nativeidentity.DirStorageBackend, true)
	srv, writerServer := startTestWriterServer(t, ctx, f, f.writer1TLS)
	store := srv.Store()
	client := func(trust *tls.Config) *Client {
		c, err := NewClient(ClientConfig{Endpoint: writerServer.URL, ServerLeafFingerprint: f.writer1FP}, trust)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	owner := &turnoverDirOwner{private: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))}
	owner.writer.Store(client(f.dirOwnerTLS))
	allocator, provider := client(f.allocatorTLS), client(f.gatewayTLS)
	startStockProvider := func() (*httptest.Server, *gatewayrpc.Client, *gatewayrpc.Client) {
		auth := []admission.StockProviderAuthority{f.authA, f.authB}
		bridge, err := NewGatewayStockBridge(provider, f.controllerID, auth)
		if err != nil {
			t.Fatal(err)
		}
		scopes := []gatewayrpc.StockScope{gatewayrpc.StockScope(auth[0]), gatewayrpc.StockScope(auth[1])}
		handler, err := gatewayrpc.NewStandaloneActiveNativeStockHandler(bridge, scopes, nil)
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewUnstartedServer(handler)
		server.TLS, err = gatewayrpc.ServerTLS(f.writer1TLS.Certificates[0], f.pki.roots)
		if err != nil {
			t.Fatal(err)
		}
		server.StartTLS()
		t.Cleanup(server.Close)
		stock := func(conf *tls.Config) *gatewayrpc.Client {
			c, err := gatewayrpc.NewClient(server.URL, conf)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(c.Close)
			return c
		}
		return server, stock(f.dirStockTLSA), stock(f.dirStockTLSB)
	}
	stockServer, stockA, stockB := startStockProvider()
	cfgA := f.lifecycleOwner.Connection
	cfgA.StorageBackend = nativeidentity.DirStorageBackend
	ownerLeaf := nativeidentity.Fingerprint(cfgA.TLS.Certificates[0].Certificate[0])
	dispatchHandler := GuardedDirOwnerHandler(nil, owner, ownerLeaf)
	f.dirOwnerDispatch.Store(&dispatchHandler)
	dispatch, err := NewGuardedDirOwnerClient(cfgA.Endpoint, cfgA.OwnerServerLeaf, cfgA.TLS)
	if err != nil {
		t.Fatal(err)
	}
	cfgB := f.dirOwnerB.Connection
	aEpoch, err := nativeidentity.ObserveOwnerEpoch(ctx, cfgA)
	if err != nil {
		t.Fatal(err)
	}
	bEpoch, err := nativeidentity.ObserveOwnerEpoch(ctx, cfgB)
	if err != nil {
		t.Fatal(err)
	}
	a, b := fixtureDirAllocation(f, aEpoch), fixtureDirAllocation(f, bEpoch)
	a.Version, a.RequestKey = nativeidentity.DirStagedAllocationVersion, a.ID
	b.Version, b.ID, b.RequestKey = nativeidentity.DirStagedAllocationVersion, strings.Repeat("b", 64), strings.Repeat("b", 64)
	b.Host, b.RepositoryID, b.GARMPoolID = "host-b", f.repoB, f.poolB
	var allowStorage, competingHolder, diskPressure atomic.Bool
	storageKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	makeCustody := func(a nativeidentity.DirAllocation) *dircustody.Client {
		server, trust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			now := time.Now().UTC()
			send := func(value any) {
				raw, _ := json.Marshal(value)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(raw)
			}
			if r.URL.Path == "/v1/lease" {
				var in dircustody.LeaseRequest
				if json.NewDecoder(r.Body).Decode(&in) != nil {
					w.WriteHeader(400)
					return
				}
				lease := nativeidentity.DirLeaseStatement{Version: nativeidentity.DirLeaseVersion, StorageBackend: nativeidentity.DirStorageBackend,
					AllocationSHA256: a.Digest(), Challenge: in.Challenge, ObservedAt: now, ExpiresAt: now.Add(8 * time.Second)}
				if in.PreStart != nil {
					lease.PreStartSHA256 = in.PreStart.Digest()
				}
				free := uint64(64 << 30)
				if a.Host == b.Host && diskPressure.Load() {
					free = 1 << 20
				}
				sample := nativeidentity.DirHeadroomStatement{Version: nativeidentity.DirHeadroomVersion, StorageBackend: nativeidentity.DirStorageBackend,
					AllocationSHA256: a.Digest(), BackingDirectory: a.BackingDirectory, AvailableBytes: free, Challenge: in.Challenge,
					ObservedAt: now, ExpiresAt: now.Add(8 * time.Second)}
				send(dircustody.LeaseReply{Lease: nativeidentity.DirLeaseEnvelope{Statement: lease, Signature: dirFixtureSign(storageKey, lease.Version, lease)},
					Headroom: nativeidentity.DirHeadroomEnvelope{Statement: sample, Signature: dirFixtureSign(storageKey, sample.Version, sample)}})
				return
			}
			var in dircustody.RetainedReceiptRequest
			if !allowStorage.Load() || competingHolder.Load() || a.Host != "host-a" || json.NewDecoder(r.Body).Decode(&in) != nil || in.Original.PreStart.Allocation != a {
				w.WriteHeader(409)
				return
			}
			head := writeranchor.Head{Epoch: 2, CheckpointSHA256: strings.Repeat("e", 64)}
			switch r.URL.Path {
			case "/v1/checkpoint":
				send(head)
			case "/v1/receipt":
				s := nativeidentity.DirStorageRetirement{Version: nativeidentity.DirStorageRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
					OriginalSHA256: in.Original.Digest(), AllocationSHA256: a.Digest(), DeleteClaim: in.DeleteClaim, DeleteOperation: in.DeleteID,
					LoopIndex: a.LoopIndex, OriginalDiskSeq: a.DiskSequence, LoopResult: nativeidentity.DirLoopWithdrawn, BackingResult: nativeidentity.DirBackingRetired,
					TerminalRecord: strings.Repeat("f", 64), CheckpointSHA256: head.CheckpointSHA256, CheckpointEpoch: head.Epoch, Challenge: in.Challenge,
					CompletedAt: now, ObservedAt: now, ExpiresAt: now.Add(10 * time.Second)}
				send(nativeidentity.DirStorageRetirementEnvelope{Statement: s, Signature: dirFixtureSign(storageKey, s.Version, s)})
			default:
				w.WriteHeader(409)
			}
		}))
		out, err := dircustody.NewClient(server.URL, writeranchor.CheckpointKey(server.Certificate()), trust)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	pins := func(a nativeidentity.DirAllocation) admission.GuardedDirRoute {
		return admission.GuardedDirRoute{Allocation: a, OwnerKey: hex.EncodeToString(owner.private.Public().(ed25519.PublicKey)),
			StorageKey: hex.EncodeToString(storageKey.Public().(ed25519.PublicKey)), FreeFloor: 1 << 20}
	}
	jit := stockjit.Policy{MetadataURL: "https://stock.invalid/api/v1/metadata", ControllerID: f.controllerID, PoolID: f.poolA, GitHubURL: "https://github.example/example/repo"}
	metadata, err := stockjit.NewManaged(ctx, jit, f.dirStockSource)
	if err != nil {
		t.Fatal(err)
	}
	defer metadata.Close()
	sourceB := f.dirStockSource
	sourceB.Pool = f.poolB
	jitB := jit
	jitB.PoolID, jitB.GitHubURL = f.poolB, "https://github.example/example/repo-b"
	metadataB, err := stockjit.NewManaged(ctx, jitB, sourceB)
	if err != nil {
		t.Fatal(err)
	}
	defer metadataB.Close()
	ownerB := &lostDirProviderAcknowledgement{}
	custodyA, custodyB := makeCustody(a), makeCustody(b)
	pinA, pinB := pins(a), pins(b)
	observe := func(source stockidentity.Configuration) func(context.Context, admission.StockProviderAuthority) (stockidentity.Observation, error) {
		return func(ctx context.Context, _ admission.StockProviderAuthority) (stockidentity.Observation, error) {
			return stockidentity.Observe(ctx, source)
		}
	}
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	entries := []GuardedDirWriterEnrollment{
		{Route: pinA, Lease: custodyA, Reader: custodyA, OwnerEndpoint: cfgA.Endpoint, OwnerTLS: cfgA.TLS, Intake: owner, CreateSigner: signer,
			Provider: &GuardedDirProviderEnrollment{Policy: f.lifecycleOwner.Policy, Metadata: metadata, Stock: f.dirStockSource, Owner: dispatch}, ObservePool: observe(f.dirStockSource)},
		{Route: pinB, Lease: custodyB, Reader: custodyB, OwnerEndpoint: cfgB.Endpoint, OwnerTLS: cfgB.TLS, ObservePool: observe(sourceB),
			Provider: &GuardedDirProviderEnrollment{Policy: f.dirOwnerB.Policy, Metadata: metadataB, Stock: sourceB, Owner: ownerB}},
	}
	if err := srv.AttachGuardedDirWriter(ctx, entries); err != nil {
		t.Fatal(err)
	}
	issue := func(a nativeidentity.DirAllocation, auth admission.StockProviderAuthority, hostSequence int64, attempt string) (admission.BrokerPoolProfile, error) {
		state, err := store.ReadBrokerGrantState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		p := state.PoolProfiles[a.GARMPoolID]
		now := time.Now().UTC()
		batch := admission.BrokerGrantBatch{ID: DeterministicOperationID("turnover-grant", attempt), PolicyRevision: state.Policy.Revision,
			ExpectedSequence: state.Sequence, EvidenceNotBefore: &now, Grants: []admission.BrokerGrantSpec{{
				Authority: auth, Host: a.Host, HostBindingSequence: hostSequence, Resources: p.Resources, Execution: p.Execution, ExpiresAt: now.Add(time.Minute)}}}
		_, err = allocator.IssueGuardedDirGrant(ctx, GuardedDirGrantRequest{MutationHeader: MutationHeader{OperationID: batch.ID, Generation: 1},
			RequestKey: a.RequestKey, Batch: batch, LeaseRequest: dircustody.LeaseRequest{Challenge: strings.Repeat("c", 64)}})
		return p, err
	}
	source := f.dirStockSource
	demand, err := garmapi.NewManagedDemand(source.Endpoint, source.ManagedServerKeyPin, f.controllerID, source.TLS,
		[]string{"stock"}, []string{f.repoA, f.repoB})
	if err != nil {
		t.Fatal(err)
	}
	defer demand.Close()
	stagedIssuer := func(allocation nativeidentity.DirAllocation, authority admission.StockProviderAuthority) func(context.Context, uint64, admission.BrokerGrantBatch) error {
		return func(ctx context.Context, generation uint64, batch admission.BrokerGrantBatch) error {
			if len(batch.Grants) != 1 || batch.Grants[0].Authority != authority || batch.Grants[0].Host != allocation.Host {
				return ErrConflict
			}
			_, err := allocator.IssueGuardedDirGrant(ctx, GuardedDirGrantRequest{MutationHeader: MutationHeader{
				OperationID: batch.ID, Generation: generation}, RequestKey: allocation.RequestKey, Batch: batch,
				LeaseRequest: dircustody.LeaseRequest{Challenge: strings.Repeat("c", 64)}})
			return err
		}
	}
	runAllocator(t, allocator, demand, stagedIssuer(a, f.authA))
	state, err := store.ReadBrokerGrantState(ctx)
	if err != nil || len(state.Grants) != 1 || state.Allocated.Pools[f.poolA].Runners != 1 || owner.creates.Load() != 0 {
		t.Fatalf("authenticated backlog did not stage one A grant before stock CREATE: %v", err)
	}
	f.dirStockCreatesVisible.Store(true)
	p := state.PoolProfiles[f.poolA]
	osName, arch, toolURL := string(common.Linux), string(common.Amd64), "https://stock.invalid/runner-linux-x64.tar.gz"
	boot := common.BootstrapInstance{Name: "runner-original", PoolID: f.poolA, RepoURL: jit.GitHubURL, MetadataURL: jit.MetadataURL,
		JitConfigEnabled: true, InstanceToken: "fixture-token", CallbackURL: "https://stock.invalid/api/callback", OSType: common.Linux, OSArch: common.Amd64,
		Flavor: p.Execution.Flavor, Image: p.Execution.Image, Tools: []common.RunnerApplicationDownload{{OS: &osName, Architecture: &arch, DownloadURL: &toolURL}}}
	op := admission.Tier1GatewayCreateOperationID(f.authA, boot.Name)
	if _, err := provider.CreateStockProvider(ctx, op, 1, boot, f.authA); err == nil {
		t.Fatal("missing CREATE ACK was reported successful")
	}
	recovered, err := provider.RecoverStockProviderCreate(ctx, 1, boot, f.authA)
	if err != nil || recovered.Handle == "" || owner.creates.Load() != 1 {
		t.Fatalf("exact START recovery failed: %v", err)
	}
	inst, err := stockA.CreateNativeStockProvider(ctx, boot)
	if err != nil || inst.Status != common.InstanceRunning || inst.Name != boot.Name || inst.ProviderID != recovered.Handle || owner.creates.Load() != 1 {
		t.Fatalf("original read-back failed: %v", err)
	}
	if _, err := stockB.GetNativeStockProvider(ctx, gatewayrpc.NativeStockIdentity{PoolID: f.poolB, Handle: recovered.Handle}); err == nil {
		t.Fatal("second provider scope resolved the original handle")
	}
	list, err := stockA.ListNativeStockProvider(ctx, f.poolA)
	if err != nil || len(list) != 1 || list[0].ProviderID != recovered.Handle {
		t.Fatalf("stock List did not return the original handle: %v", err)
	}
	if _, err := issue(b, f.authB, f.dirHostBindingSeqB, "b-waits"); err == nil {
		t.Fatal("second repository took the charged shared slot")
	}
	deleteOp, err := gatewayDeleteOperationID(f.authA, recovered.Handle)
	if err != nil {
		t.Fatal(err)
	}
	remove := func() (GatewayDeleteResponse, error) {
		return provider.DeleteStockProviderWithReason(ctx, deleteOp, 1, recovered.Handle, f.authA)
	}
	if resp, err := remove(); err == nil || resp.BlockedReason != gateway.NativeStockBlockedDirIntake || owner.retireWrites.Load() != 0 {
		t.Fatalf("unassigned original was allowed to drain: %+v %v", resp, err)
	}
	observeFixtureDirJob(t, store, pinA)
	var held *gatewayrpc.NativeStockDeleteHold
	deleteRequest := gatewayrpc.NativeStockDeletionRequest{Controller: f.controllerID, PoolID: f.poolA, Handle: recovered.Handle}
	if _, err := stockA.DeleteNativeStockProvider(ctx, deleteRequest); !errors.As(err, &held) || held.Reason != gateway.NativeStockBlockedDirIntake {
		t.Fatalf("stock DELETE did not preserve the exact intake hold: %v", err)
	}
	if resp, err := remove(); err == nil || resp.BlockedReason != gateway.NativeStockBlockedDirIntake || owner.retireWrites.Load() != 0 {
		t.Fatalf("job completion implied intake closure: %+v %v", resp, err)
	}

	// Model stock removing its row after a refused DELETE. The job and
	// original owner remain unchanged.
	original, err := store.ReadGuardedDirProviderOriginal(ctx, f.authA, recovered.Handle, nil)
	if err != nil {
		t.Fatal(err)
	}
	if row, err := stockidentity.ObserveInstance(ctx, f.dirStockSource, boot.Name); err != nil || !row.Valid() {
		t.Fatalf("could not observe the fixture stock row before removal: %v", err)
	}
	f.dirStockCreatesVisible.Store(false)
	if row, err := stockidentity.ObserveInstance(ctx, f.dirStockSource, boot.Name); !errors.Is(err, stockidentity.ErrObservation) || row.Valid() {
		t.Fatalf("removed stock row was still readable: %v", err)
	}
	if _, err := stockA.DeleteNativeStockProvider(ctx, deleteRequest); !errors.As(err, &held) || held.Reason != gateway.NativeStockBlockedDirIntake {
		t.Fatalf("stock row disappearance changed the DELETE refusal: %v", err)
	}
	afterRemoval, err := store.ReadGuardedDirProviderOriginal(ctx, f.authA, recovered.Handle, nil)
	if err != nil || afterRemoval.Original != original.Original || afterRemoval.Handle != original.Handle ||
		afterRemoval.DeleteRecorded || afterRemoval.Release != nil || owner.retireWrites.Load() != 0 || owner.creates.Load() != 1 {
		t.Fatalf("stock row disappearance changed the original or its retirement state: %v", err)
	}
	state, err = store.ReadBrokerGrantState(ctx)
	if err != nil || state.Allocated.Global.Runners != 1 || state.Allocated.Pools[f.poolA].Runners != 1 || state.Allocated.Pools[f.poolB].Runners != 0 {
		t.Fatalf("stock row disappearance changed the shared charge: %+v, %v", state.Allocated, err)
	}
	if _, err := issue(b, f.authB, f.dirHostBindingSeqB, "b-waits-after-stock-row-removal"); err == nil {
		t.Fatal("stock row disappearance credited the original slot")
	}
	owner.closed.Store(true)
	if resp, err := remove(); err == nil || resp.BlockedReason != gateway.NativeStockBlockedDirRetirement || owner.retireWrites.Load() != 1 {
		t.Fatalf("missing storage proof did not hold the slot: %+v %v", resp, err)
	}
	if _, err := issue(b, f.authB, f.dirHostBindingSeqB, "b-still-waits"); err == nil {
		t.Fatal("native DELETE allowed reuse without custody")
	}
	if _, err := provider.DeleteStockProviderWithReason(ctx, deleteOp, 2, recovered.Handle, f.authA); err == nil {
		t.Fatal("stale writer generation could retire the original")
	}
	stockServer.Close()
	writerServer.Close()
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	srv, writerServer = startTestWriterServer(t, ctx, f, f.writer1TLS)
	store = srv.Store()
	if err := srv.AttachGuardedDirWriter(ctx, entries); err != nil {
		t.Fatal(err)
	}
	allocator, provider = client(f.allocatorTLS), client(f.gatewayTLS)
	owner.writer.Store(client(f.dirOwnerTLS))
	_, stockA, stockB = startStockProvider()
	competingHolder.Store(true)
	allowStorage.Store(true)
	if resp, err := remove(); err == nil || resp.BlockedReason != gateway.NativeStockBlockedDirRetirement || owner.retireWrites.Load() != 1 {
		t.Fatalf("competing storage holder released or redispatched the original: %+v %v", resp, err)
	}
	competingHolder.Store(false)
	if _, err := stockA.DeleteNativeStockProvider(ctx, deleteRequest); err != nil {
		t.Fatalf("stock DELETE lost a committed release: %v", err)
	}
	first, err := remove()
	if err != nil || first.Receipt.Outcome != gateway.DeletionReleased {
		t.Fatalf("release read-back lost the committed original: %+v %v", first, err)
	}
	second, err := remove()
	if err != nil || second.Receipt != first.Receipt || owner.retireWrites.Load() != 1 {
		t.Fatalf("repeat DELETE changed the original result: %+v %v", second, err)
	}
	if _, err := provider.GetStockProvider(ctx, recovered.Handle, f.authA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("released original did not return exact absence: %v", err)
	}
	diskPressure.Store(true)
	if _, err := issue(b, f.authB, f.dirHostBindingSeqB, "b-disk-pressure"); err == nil {
		t.Fatal("released accounting slot bypassed physical headroom")
	}
	diskPressure.Store(false)
	f.dirStockOriginalRetired.Store(true)
	runAllocator(t, allocator, demand, stagedIssuer(b, f.authB))
	f.dirStockNextCreateVisible.Store(true)
	bootB := boot
	bootB.Name, bootB.PoolID, bootB.RepoURL = "runner-successor", f.poolB, jitB.GitHubURL
	opB := admission.Tier1GatewayCreateOperationID(f.authB, bootB.Name)
	if _, err := stockB.CreateNativeStockProvider(ctx, bootB); err == nil || ownerB.creates.Load() != 1 {
		t.Fatalf("second stock CREATE did not consume the reused slot before dispatch: %v", err)
	}
	if _, err := provider.CreateStockProvider(ctx, opB, 1, bootB, f.authB); !errors.Is(err, errGatewayCreateRecoveryRequired) || ownerB.creates.Load() != 1 {
		t.Fatalf("second stock CREATE redispatched after missing ACK: %v", err)
	}
	state, err = store.ReadBrokerGrantState(ctx)
	if err != nil || state.Allocated.Global.Runners != 1 || state.Allocated.Pools[f.poolB].Runners != 1 {
		t.Fatalf("shared slot was not charged once to B: %+v, %v", state.Allocated, err)
	}
}
