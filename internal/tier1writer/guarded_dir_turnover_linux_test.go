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
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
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
	writer            atomic.Pointer[Client]
	private           ed25519.PrivateKey
	original          atomic.Pointer[nativeidentity.DirIncarnation]
	closed            atomic.Bool
	creates           atomic.Int32
	retireWrites      atomic.Int32
	diskSample        atomic.Uint64
	retirementMu      sync.Mutex
	deleteClaim       string
	completedAt       time.Time
	acknowledgeCreate bool
	logError          func(error)
	wantRunnerID      int64
	wantJobID         int64
	wantAttempt       int
}

func (o *turnoverDirOwner) wantDrain() (int64, int64, int64) {
	runnerID, jobID, attempt := o.wantRunnerID, o.wantJobID, o.wantAttempt
	if runnerID == 0 {
		runnerID = 123
	}
	if jobID == 0 {
		jobID = 60
	}
	var attempt64 int64 = 2
	if attempt != 0 {
		attempt64 = int64(attempt)
	}
	return runnerID, jobID, attempt64
}

func (o *turnoverDirOwner) Prepare(context.Context, nativeidentity.DirAllocation) (dircustody.LeaseRequest, error) {
	return dircustody.LeaseRequest{Challenge: strings.Repeat("c", 64)}, nil
}

// Only the disposable fixture synthesizes the Incus and retained-process
// results. The owner HTTP handler and every writer phase endpoint are real.
func (o *turnoverDirOwner) Create(ctx context.Context, generation uint64, a nativeidentity.DirAllocation, plan admission.ExecutionPlan, _ string) (_ nativeidentity.DirIncarnation, failure error) {
	if o.logError != nil {
		defer func() { o.logError(failure) }()
	}
	var zero nativeidentity.DirIncarnation
	if o.creates.Add(1) != 1 {
		return zero, ErrConflict
	}
	r := GuardedDirCreateClaimRequest{Generation: generation, RequestKey: a.RequestKey,
		LeaseRequest: dircustody.LeaseRequest{Challenge: strings.Repeat("c", 64)}}
	create, err := o.writer.Load().ClaimGuardedDirCreate(ctx, r)
	if err != nil {
		return zero, fmt.Errorf("create claim: %w", err)
	}
	root := a.SourceDirectory
	root.Inode++
	pre := nativeidentity.DirPreStart{Allocation: a, ParentClaim: create.Claim.ParentClaim, CreateClaim: create.Claim.Authority.Statement.ClaimSHA256,
		CreateOperation: "12345678-1234-4234-9234-123456789001", ResourceID: "12345678-1234-4234-9234-123456789002", Root: root, NativeName: plan.Execution.Name}
	if _, err := o.writer.Load().RecordGuardedDirPreStart(ctx, generation, pre); err != nil {
		return zero, fmt.Errorf("pre-start record: %w", err)
	}
	r.LeaseRequest.PreStart = &pre
	boot, err := o.writer.Load().ClaimGuardedDirBootstrap(ctx, r)
	if err != nil {
		return zero, fmt.Errorf("bootstrap claim: %w", err)
	}
	re := nativeidentity.DirBootstrapReceipt{Version: nativeidentity.DirBootstrapReceiptVersion, PreStartSHA256: pre.Digest(),
		ClaimSHA256: boot.Claim.Authority.Statement.ClaimSHA256, DispatchSHA256: boot.Claim.Authority.Statement.DispatchSHA256,
		ManifestSHA256: strings.Repeat("1", 64), JITSHA256: strings.Repeat("2", 64), CompletedAt: time.Now().UTC()}
	if _, err := o.writer.Load().RecordGuardedDirBootstrap(ctx, generation, a.RequestKey,
		nativeidentity.DirBootstrapReceiptEnvelope{Statement: re, Signature: dirFixtureSign(o.private, re.Version, re)}); err != nil {
		return zero, fmt.Errorf("bootstrap record: %w", err)
	}
	start, err := o.writer.Load().ClaimGuardedDirStart(ctx, r)
	if err != nil {
		return zero, fmt.Errorf("START claim: %w", err)
	}
	original := nativeidentity.DirIncarnation{PreStart: pre, StartClaim: start.Claim.Authority.Statement.ClaimSHA256,
		StartOperation: "12345678-1234-4234-9234-123456789003", RootGeneration: "12345678-1234-4234-9234-123456789004",
		PIDNamespaceInode: 111, CgroupInode: 222}
	o.original.Store(&original)
	if _, err := o.writer.Load().RecordGuardedDirStarted(ctx, generation, original); err != nil {
		return zero, fmt.Errorf("START record: %w", err)
	}
	if o.acknowledgeCreate {
		return original, nil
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
	runnerID, jobID, attempt := o.wantDrain()
	if original := o.original.Load(); !o.closed.Load() || original == nil || target.Original != *original || target.RunnerID != runnerID || target.Job.JobID != jobID || target.Job.Attempt.Attempt != attempt {
		return "", ErrConflict
	}
	return strings.Repeat("a", 64), nil
}

const fixtureDeleteID = "12345678-1234-4234-9234-123456789006"

func (o *turnoverDirOwner) Retire(ctx context.Context, generation uint64, i nativeidentity.DirIncarnation) error {
	const stopID = "12345678-1234-4234-9234-123456789005"
	const deleteID = fixtureDeleteID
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

type fixtureJobParams struct {
	AllocationDigest, OriginalDigest, StageRequest string
	RepositoryGarmID                               string
	GitHubID                                       int64
	WorkflowID                                     int64
	RunID                                          int64
	Attempt                                        int64
	JobID                                          int64
	RunnerID                                       int64
	RunnerName                                     string
	Owner                                          string
	Name                                           string
}

// muxTurnoverDirOwner serves several one-shot turnover owners from one native
// owner endpoint, dispatching on the exact staged allocation identity. It is
// the test mirror of an operator running successive one-shot lanes per
// pre-enrolled allocation on the same host: repeated scaling is manual
// per-allocation enrollment, never an unattended shared lane.
type muxTurnoverDirOwner struct {
	byAllocation map[string]*turnoverDirOwner
}

func (m *muxTurnoverDirOwner) lookup(a nativeidentity.DirAllocation) *turnoverDirOwner {
	return m.byAllocation[a.ID]
}

func (m *muxTurnoverDirOwner) Prepare(ctx context.Context, a nativeidentity.DirAllocation) (dircustody.LeaseRequest, error) {
	if o := m.lookup(a); o != nil {
		return o.Prepare(ctx, a)
	}
	return dircustody.LeaseRequest{}, ErrConflict
}

func (m *muxTurnoverDirOwner) Create(ctx context.Context, generation uint64, a nativeidentity.DirAllocation, plan admission.ExecutionPlan, boot string) (nativeidentity.DirIncarnation, error) {
	if o := m.lookup(a); o != nil {
		return o.Create(ctx, generation, a, plan, boot)
	}
	return nativeidentity.DirIncarnation{}, ErrConflict
}

// The owner fixture supplies kernel readings. The writer still verifies the
// mTLS peer, held original, active generation, stock registration and GitHub
// job window and performs all durable accounting and projection itself.
func (o *turnoverDirOwner) AllocationCounters(ctx context.Context, i nativeidentity.DirIncarnation) (cihealth.AllocationCounterPoint, error) {
	if err := o.Observe(ctx, i); err != nil {
		return cihealth.AllocationCounterPoint{}, err
	}
	now := time.Now().UTC()
	// A different disk workload per job exposes accidental joins across
	// successive occupants of the same host. Start above zero to distinguish
	// the measured delta from the final absolute counter.
	_, jobID, _ := o.wantDrain()
	step := uint64(jobID) << 10
	n := o.diskSample.Add(1)
	return cihealth.AllocationCounterPoint{Before: now, After: now, Device: 4, Inode: i.CgroupInode,
		CPUTimeNanos:   cihealth.ResourceValue{Known: true, Value: uint64(now.UnixNano())},
		MemoryBytes:    cihealth.ResourceValue{Known: true, Value: 256},
		DiskReadBytes:  cihealth.ResourceValue{Known: true, Value: 4096 + n*step},
		DiskWriteBytes: cihealth.ResourceValue{Known: true, Value: 8192 + 2*n*step},
		DiskUsedBytes:  cihealth.ResourceValue{Known: true, Value: step << 10},
	}, nil
}

func (m *muxTurnoverDirOwner) AllocationCounters(ctx context.Context, i nativeidentity.DirIncarnation) (cihealth.AllocationCounterPoint, error) {
	if o := m.lookup(i.PreStart.Allocation); o != nil {
		return o.AllocationCounters(ctx, i)
	}
	return cihealth.AllocationCounterPoint{}, ErrConflict
}

func (m *muxTurnoverDirOwner) Observe(ctx context.Context, i nativeidentity.DirIncarnation) error {
	if o := m.lookup(i.PreStart.Allocation); o != nil {
		return o.Observe(ctx, i)
	}
	return ErrConflict
}

func (m *muxTurnoverDirOwner) Retire(ctx context.Context, generation uint64, i nativeidentity.DirIncarnation) error {
	if o := m.lookup(i.PreStart.Allocation); o != nil {
		return o.Retire(ctx, generation, i)
	}
	return ErrConflict
}

func defaultFixtureJob(f *activeWriterFixture) fixtureJobParams {
	return fixtureJobParams{RepositoryGarmID: f.repoA, GitHubID: 30, WorkflowID: 40, RunID: 50, Attempt: 2, JobID: 60, RunnerID: 123, RunnerName: "runner-original", Owner: "example", Name: "repo"}
}

func observeFixtureDirJob(t *testing.T, store *admission.SQLiteStore, pin admission.GuardedDirRoute, p fixtureJobParams, generation uint64, sampler ...*Server) func(*admission.SQLiteStore) {
	t.Helper()
	repo := demandrepair.Repository{GarmID: p.RepositoryGarmID, Host: "github.example", Owner: p.Owner, Name: p.Name}
	history := newTurnoverHistorySource(t, []demandrepair.CIRepository{{Repository: repo, GitHubID: p.GitHubID}})
	return history.observe(t, store, pin, p, generation, sampler...)
}

func (h *turnoverHistorySource) observe(t *testing.T, store *admission.SQLiteStore, pin admission.GuardedDirRoute, p fixtureJobParams, generation uint64, sampler ...*Server) func(*admission.SQLiteStore) {
	t.Helper()
	begin := time.Now().UTC()
	if len(sampler) == 1 {
		for range 2 {
			if err := sampler[0].SampleGuardedDirCounters(t.Context(), pin, generation); err != nil {
				t.Fatalf("original mTLS sampler: %v", err)
			}
		}
	}
	end := time.Now().UTC()
	h.mu.Lock()
	row := turnoverHistoryJob{params: p, begin: begin, end: end}
	if i := h.jobIndex(p.RepositoryGarmID, p.JobID); i >= 0 {
		original := h.jobs[i]
		if !original.end.IsZero() || original.params.GitHubID != p.GitHubID || original.params.RunID != p.RunID || original.params.Attempt != p.Attempt || original.params.WorkflowID != p.WorkflowID {
			h.mu.Unlock()
			t.Fatalf("completed job differs from queued parent: queued %+v completed %+v", original.params, p)
		}
		row.labels = original.labels
		h.jobs[i] = row
	} else {
		h.jobs = append(h.jobs, row)
	}
	h.mu.Unlock()
	s, repo := h.exact, demandrepair.Repository{GarmID: p.RepositoryGarmID, Host: "github.example", Owner: p.Owner, Name: p.Name}
	target, err := store.ReadGuardedDirJobTarget(t.Context(), pin, generation)
	if err != nil {
		t.Fatalf("job target (gen %d): %v", generation, err)
	}
	exact, err := s.ReadExactJobCompletion(t.Context(), repo.GarmID, demandrepair.ExactJobCompletionQuery{
		Job:      cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: s.SourceID(), RepositoryID: p.GitHubID, WorkflowID: p.WorkflowID, RunID: p.RunID, Attempt: p.Attempt}, JobID: p.JobID},
		RunnerID: p.RunnerID, RunnerName: p.RunnerName})
	if err != nil {
		t.Fatalf("exact completion: %v", err)
	}
	for range 2 {
		if err := store.RecordGuardedDirCompletion(t.Context(), pin, generation, target, s, exact); err != nil {
			t.Fatal(err)
		}
	}
	scope := cihealth.TrendScope{Source: s.SourceID(), RepositoryID: p.GitHubID, WorkflowID: p.WorkflowID}
	return func(reopened *admission.SQLiteStore) {
		t.Helper()
		rows, _, err := reopened.GuardedDirJobHistory(t.Context(), scope, demandrepair.CIRepository{Repository: repo, GitHubID: p.GitHubID}, time.Now())
		i := slices.IndexFunc(rows, func(row admission.DirJobHistoryRow) bool {
			return row.Job.JobID == p.JobID && row.Job.Attempt.RunID == p.RunID
		})
		if err != nil || i < 0 || rows[i].Job.Attempt.Attempt != p.Attempt || rows[i].Host != pin.Allocation.Host || rows[i].RunnerID != p.RunnerID || rows[i].CompletedAt.IsZero() {
			t.Fatalf("retired original job attribution lost: %+v, %v", rows, err)
		}
		if len(sampler) == 0 {
			for _, stage := range []string{"placement", "created_observed", "started_observed", "registration_observed", "assignment_observed", "process_retired", "released"} {
				if rows[i].Timeline[stage].IsZero() {
					t.Fatalf("missing %s in original history: %+v", stage, rows[i].Timeline)
				}
			}
		}
		if len(sampler) == 1 {
			m := rows[i].Usage
			if m == nil || m.Job != rows[i].Job || m.Semantics != cihealth.DedicatedAllocationMetric || m.Samples != 2 ||
				m.CPU == nil || m.CPU.AverageMilliCPU == 0 || m.CPU.PeakIntervalMilliCPU != m.CPU.AverageMilliCPU || m.RAMMean == nil || m.RAMMean.Bytes != 256 || m.RAM == nil || m.RAM.SampleMax != 256 || !m.Partial {
				t.Fatalf("retired exact allocation metrics: %+v", m)
			}
		}
	}
}

// RunStockDirProviderTwoRepositoryTurnover lets the external test enter the
// normal allocator without adding a production writer-to-allocator dependency.
func RunStockDirProviderTwoRepositoryTurnover(t *testing.T, runAllocator func(*testing.T, *Client, *garmapi.DemandClient, func(context.Context, uint64, admission.BrokerGrantBatch) error)) {
	t.Helper()
	ctx := t.Context()
	f := setupActiveTier1ThreeDirFixture(t)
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
	allocator, provider := client(f.allocatorTLS), client(f.gatewayTLS)
	startStockProvider := func() (*httptest.Server, *gatewayrpc.Client, *gatewayrpc.Client, *gatewayrpc.Client) {
		auth := []admission.StockProviderAuthority{f.authA, f.authB, f.authC}
		bridge, err := NewGatewayStockBridge(provider, f.controllerID, auth)
		if err != nil {
			t.Fatal(err)
		}
		scopes := []gatewayrpc.StockScope{gatewayrpc.StockScope(auth[0]), gatewayrpc.StockScope(auth[1]), gatewayrpc.StockScope(auth[2])}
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
		return server, stock(f.dirStockTLSA), stock(f.dirStockTLSB), stock(f.dirStockTLSC)
	}
	stockServer, stockA, stockB, stockC := startStockProvider()
	cfgA := f.lifecycleOwner.Connection
	cfgA.StorageBackend = nativeidentity.DirStorageBackend
	ownerLeaf := nativeidentity.Fingerprint(cfgA.TLS.Certificates[0].Certificate[0])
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
	cfgC := f.dirOwnerC.Connection
	cEpoch, err := nativeidentity.ObserveOwnerEpoch(ctx, cfgC)
	if err != nil {
		t.Fatal(err)
	}
	a, b := fixtureDirAllocation(f, aEpoch), fixtureDirAllocation(f, bEpoch)
	a.Version, a.RequestKey = nativeidentity.DirStagedAllocationVersion, a.ID
	b.Version, b.ID, b.RequestKey = nativeidentity.DirStagedAllocationVersion, strings.Repeat("b", 64), strings.Repeat("b", 64)
	b.Host, b.RepositoryID, b.GARMPoolID = "host-b", f.repoB, f.poolB
	c := fixtureDirAllocation(f, cEpoch)
	c.Version, c.ID, c.RequestKey = nativeidentity.DirStagedAllocationVersion, strings.Repeat("c", 64), strings.Repeat("c", 64)
	c.Host, c.RepositoryID, c.GARMPoolID = "host-c", f.repoC, f.poolC
	owner := &turnoverDirOwner{private: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))}
	owner.writer.Store(client(f.dirOwnerTLS))
	dispatchHandler := GuardedDirOwnerHandler(nil, owner, ownerLeaf)
	f.dirOwnerDispatch.Store(&dispatchHandler)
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
			if !allowStorage.Load() || competingHolder.Load() || json.NewDecoder(r.Body).Decode(&in) != nil || in.Original.PreStart.Allocation != a {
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
					SurvivingReferences: nativeidentity.DirSurvivingReferencesNone,
					TerminalRecord:      strings.Repeat("f", 64), CheckpointSHA256: head.CheckpointSHA256, CheckpointEpoch: head.Epoch, Challenge: in.Challenge,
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
	sourceC := f.dirStockSource
	sourceC.Pool = f.poolC
	jitC := jit
	jitC.PoolID, jitC.GitHubURL = f.poolC, "https://github.example/example/repo-c"
	metadataC, err := stockjit.NewManaged(ctx, jitC, sourceC)
	if err != nil {
		t.Fatal(err)
	}
	defer metadataC.Close()
	ownerB := &turnoverDirOwner{private: owner.private, acknowledgeCreate: true, logError: func(err error) {
		if err != nil {
			t.Logf("B native fixture returned: %v", err)
		}
	}}
	ownerB.writer.Store(client(f.dirOwnerTLSB))
	leafB := nativeidentity.Fingerprint(cfgB.TLS.Certificates[0].Certificate[0])
	handlerB := GuardedDirOwnerHandler(nil, ownerB, leafB)
	f.dirOwnerDispatchB.Store(&handlerB)
	dispatchB, err := NewGuardedDirOwnerClient(cfgB.Endpoint, cfgB.OwnerServerLeaf, cfgB.TLS)
	if err != nil {
		t.Fatal(err)
	}
	ownerC := &turnoverDirOwner{private: owner.private, logError: func(err error) {
		if err != nil {
			t.Logf("C native fixture returned: %v", err)
		}
	}}
	ownerC.writer.Store(client(f.dirOwnerTLSC))
	leafC := nativeidentity.Fingerprint(cfgC.TLS.Certificates[0].Certificate[0])
	handlerC := GuardedDirOwnerHandler(nil, ownerC, leafC)
	f.dirOwnerDispatchC.Store(&handlerC)
	dispatchC, err := NewGuardedDirOwnerClient(cfgC.Endpoint, cfgC.OwnerServerLeaf, cfgC.TLS)
	if err != nil {
		t.Fatal(err)
	}
	custodyA, custodyB, custodyC := makeCustody(a), makeCustody(b), makeCustody(c)
	pinA, pinB, pinC := pins(a), pins(b), pins(c)
	observe := func(source stockidentity.Configuration) func(context.Context, admission.StockProviderAuthority) (stockidentity.Observation, error) {
		return func(ctx context.Context, _ admission.StockProviderAuthority) (stockidentity.Observation, error) {
			return stockidentity.Observe(ctx, source)
		}
	}
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	_ = signer
	entries := []GuardedDirWriterEnrollment{
		{Route: pinA, Lease: custodyA, Reader: custodyA, OwnerEndpoint: cfgA.Endpoint, OwnerTLS: cfgA.TLS, Intake: owner, CreateSigner: signer,
			Provider: &GuardedDirProviderEnrollment{Policy: f.lifecycleOwner.Policy, Metadata: metadata, Stock: f.dirStockSource, Owner: dispatch}, ObservePool: observe(f.dirStockSource)},
		{Route: pinB, Lease: custodyB, Reader: custodyB, OwnerEndpoint: cfgB.Endpoint, OwnerTLS: cfgB.TLS, CreateSigner: signer, ObservePool: observe(sourceB), Intake: ownerB,
			Provider: &GuardedDirProviderEnrollment{Policy: f.dirOwnerB.Policy, Metadata: metadataB, Stock: sourceB, Owner: dispatchB}},
		{Route: pinC, Lease: custodyC, Reader: custodyC, OwnerEndpoint: cfgC.Endpoint, OwnerTLS: cfgC.TLS, CreateSigner: signer, ObservePool: observe(sourceC), Intake: ownerC,
			Provider: &GuardedDirProviderEnrollment{Policy: f.dirOwnerC.Policy, Metadata: metadataC, Stock: sourceC, Owner: dispatchC}},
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
		[]string{"stock"}, []string{f.repoA, f.repoB, f.repoC})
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
	historyA := observeFixtureDirJob(t, store, pinA, defaultFixtureJob(f), 1)
	var held *gatewayrpc.NativeStockDeleteHold
	deleteRequest := gatewayrpc.NativeStockDeletionRequest{Controller: f.controllerID, PoolID: f.poolA, Handle: recovered.Handle}
	if _, err := stockA.DeleteNativeStockProvider(ctx, deleteRequest); !errors.As(err, &held) || held.Reason != gateway.NativeStockBlockedDirIntake {
		t.Fatalf("stock DELETE did not preserve the exact intake hold: %v", err)
	}
	if resp, err := remove(); err == nil || resp.BlockedReason != gateway.NativeStockBlockedDirIntake || owner.retireWrites.Load() != 0 {
		t.Fatalf("job completion implied intake closure: %+v %v", resp, err)
	}
	// #913: the upstream stock row then disappears (removed upstream, outside
	// the writer). A DELETE refusal while the row still exists does not cover
	// this case: the already-disappeared row must not free the original
	// charge. The normal provider still returns the exact intake hold, the
	// ledger retains the original and its single charge, no retirement runs,
	// and repository B remains blocked.
	original, err := store.ReadGuardedDirProviderOriginal(ctx, f.authA, recovered.Handle, nil)
	if err != nil {
		t.Fatal(err)
	}
	if row, err := stockidentity.ObserveInstance(ctx, f.dirStockSource, boot.Name); err != nil || !row.Valid() {
		t.Fatalf("could not observe the fixture stock row before removal: %v", err)
	}
	f.dirStockRowRemoved.Store(true)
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

	if resp, err := remove(); err == nil || resp.BlockedReason != gateway.NativeStockBlockedDirIntake || owner.retireWrites.Load() != 0 {
		t.Fatalf("disappeared stock row weakened the intake hold: %+v %v", resp, err)
	}
	if _, err := provider.GetStockProvider(ctx, recovered.Handle, f.authA); err != nil {
		t.Fatalf("disappeared stock row freed or lost the charged original: %v", err)
	}
	midState, err := store.ReadBrokerGrantState(ctx)
	if err != nil || midState.Allocated.Global.Runners != 1 || midState.Allocated.Pools[f.poolA].Runners != 1 {
		t.Fatalf("ledger lost the original charge after stock row removal: %+v %v", midState.Allocated, err)
	}
	if _, err := issue(b, f.authB, f.dirHostBindingSeqB, "b-row-removed"); err == nil {
		t.Fatal("disappeared stock row freed the shared slot for repo B")
	}
	f.dirStockRowRemoved.Store(false)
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
	ownerB.writer.Store(client(f.dirOwnerTLSB))
	ownerC.writer.Store(client(f.dirOwnerTLSC))
	_, stockA, stockB, stockC = startStockProvider()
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
	bInstance, err := stockB.CreateNativeStockProvider(ctx, bootB)
	if err != nil || bInstance.Status != common.InstanceRunning || bInstance.ProviderID == "" || ownerB.creates.Load() != 1 {
		t.Fatalf("second original did not START after the committed slot release: %+v %v", bInstance, err)
	}
	repeated, err := stockB.CreateNativeStockProvider(ctx, bootB)
	if err != nil || repeated.ProviderID != bInstance.ProviderID || ownerB.creates.Load() != 1 {
		t.Fatalf("second stock CREATE did not recover the original result: %+v %v", repeated, err)
	}
	state, err = store.ReadBrokerGrantState(ctx)
	if err != nil || state.Allocated.Global.Runners != 1 || state.Allocated.Pools[f.poolB].Runners != 1 {
		t.Fatalf("shared slot was not charged once to B: %+v, %v", state.Allocated, err)
	}

	// Turn 2: B's original completes, retires, and releases the shared cap.
	// Each turn drains through the exact same custody and intake boundaries as
	// the first; repeated scaling is a sequence of one-shot lanes, never an
	// unattended shared lane.
	bJob := fixtureJobParams{RepositoryGarmID: f.repoB, GitHubID: 31, WorkflowID: 41, RunID: 51, Attempt: 2, JobID: 61, RunnerID: 456, RunnerName: "runner-successor", Owner: "example", Name: "repo-b"}
	ownerB.wantRunnerID, ownerB.wantJobID, ownerB.wantAttempt = 456, 61, 2
	historyB := observeFixtureDirJob(t, store, pinB, bJob, 1)
	bDeleteOp, err := gatewayDeleteOperationID(f.authB, bInstance.ProviderID)
	if err != nil {
		t.Fatal(err)
	}
	bRemove := func() (GatewayDeleteResponse, error) {
		return provider.DeleteStockProviderWithReason(ctx, bDeleteOp, 1, bInstance.ProviderID, f.authB)
	}
	if resp, err := bRemove(); err == nil || resp.BlockedReason != gateway.NativeStockBlockedDirIntake || ownerB.retireWrites.Load() != 0 {
		t.Fatalf("unassigned B original was allowed to drain: %+v %v", resp, err)
	}
	ownerB.closed.Store(true)
	firstB, err := bRemove()
	if err != nil || firstB.Receipt.Outcome != gateway.DeletionReleased || ownerB.retireWrites.Load() != 1 {
		t.Fatalf("B release did not commit exactly once: %+v %v", firstB, err)
	}
	secondB, err := bRemove()
	if err != nil || secondB.Receipt != firstB.Receipt {
		t.Fatalf("repeat B DELETE changed the original result: %+v %v", secondB, err)
	}
	bStockDelete := gatewayrpc.NativeStockDeletionRequest{Controller: f.controllerID, PoolID: f.poolB, Handle: bInstance.ProviderID}
	if _, err := stockB.DeleteNativeStockProvider(ctx, bStockDelete); err != nil {
		t.Fatalf("stock DELETE lost B's committed release: %v", err)
	}
	state, err = store.ReadBrokerGrantState(ctx)
	if err != nil || state.Allocated.Global.Runners != 0 || state.Allocated.Pools[f.poolB].Runners != 0 {
		t.Fatalf("B release did not free the shared cap: %+v, %v", state.Allocated, err)
	}

	// Turn 3: a third successive allocation on host C against the same shared
	// cap, with an interrupted stock CREATE whose registration stock then
	// tries to remove: the removal holds on the charged dir intake, the exact
	// original survives, and recovery returns it before any replacement can
	// occupy the slot.
	if _, err := issue(c, f.authC, f.dirHostBindingSeqC, "c-grant"); err != nil {
		t.Fatalf("third allocation grant was not issued on the freed cap: %v", err)
	}
	f.dirStockThirdCreateVisible.Store(true)
	bootC := boot
	bootC.Name, bootC.PoolID, bootC.RepoURL = "runner-third", f.poolC, jitC.GitHubURL
	opC := admission.Tier1GatewayCreateOperationID(f.authC, bootC.Name)
	if _, err := provider.CreateStockProvider(ctx, opC, 1, bootC, f.authC); err == nil {
		t.Fatal("missing C CREATE ACK was reported successful")
	}
	if ownerC.creates.Load() != 1 {
		t.Fatalf("C interrupted CREATE ran %d times, want 1", ownerC.creates.Load())
	}
	recoveredC, err := provider.RecoverStockProviderCreate(ctx, 1, bootC, f.authC)
	if err != nil || recoveredC.Handle == "" || ownerC.creates.Load() != 1 {
		t.Fatalf("C recovery after interrupted CREATE failed: %v", err)
	}
	// Stock then tries to remove the recovered registration while the original
	// is charged: the removal holds on the dir intake boundary, the exact
	// original survives, and the read-back still returns it.
	listC, err := stockC.ListNativeStockProvider(ctx, f.poolC)
	if err != nil || len(listC) != 1 || listC[0].Name != bootC.Name || listC[0].ProviderID != recoveredC.Handle {
		t.Fatalf("recovered C CREATE was not listed by stock: %v %+v", err, listC)
	}
	cStockDelete := gatewayrpc.NativeStockDeletionRequest{Controller: f.controllerID, PoolID: f.poolC, Handle: recoveredC.Handle}
	var cHeld *gatewayrpc.NativeStockDeleteHold
	if _, err := stockC.DeleteNativeStockProvider(ctx, cStockDelete); !errors.As(err, &cHeld) || cHeld.Reason != gateway.NativeStockBlockedDirIntake {
		t.Fatalf("stock removal of the charged original did not hold: %v", err)
	}
	instC, err := stockC.CreateNativeStockProvider(ctx, bootC)
	if err != nil || instC.Status != common.InstanceRunning || instC.ProviderID != recoveredC.Handle {
		t.Fatalf("C original read-back failed: %+v %v", instC, err)
	}
	cJob := fixtureJobParams{RepositoryGarmID: f.repoC, GitHubID: 33, WorkflowID: 43, RunID: 53, Attempt: 2, JobID: 63, RunnerID: 789, RunnerName: "runner-third", Owner: "example", Name: "repo-c"}
	ownerC.wantRunnerID, ownerC.wantJobID, ownerC.wantAttempt = 789, 63, 2
	historyC := observeFixtureDirJob(t, store, pinC, cJob, 1)
	cDeleteOp, err := gatewayDeleteOperationID(f.authC, instC.ProviderID)
	if err != nil {
		t.Fatal(err)
	}
	cRemove := func() (GatewayDeleteResponse, error) {
		return provider.DeleteStockProviderWithReason(ctx, cDeleteOp, 1, instC.ProviderID, f.authC)
	}
	if resp, err := cRemove(); err == nil || resp.BlockedReason != gateway.NativeStockBlockedDirIntake || ownerC.retireWrites.Load() != 0 {
		t.Fatalf("unassigned C original was allowed to drain: %+v %v", resp, err)
	}
	ownerC.closed.Store(true)
	firstC, err := cRemove()
	if err != nil || firstC.Receipt.Outcome != gateway.DeletionReleased || ownerC.retireWrites.Load() != 1 {
		t.Fatalf("C release did not commit exactly once: %+v %v", firstC, err)
	}
	secondC, err := cRemove()
	if err != nil || secondC.Receipt != firstC.Receipt {
		t.Fatalf("repeat C DELETE changed the original result: %+v %v", secondC, err)
	}
	if _, err := stockC.DeleteNativeStockProvider(ctx, cStockDelete); err != nil {
		t.Fatalf("stock DELETE lost C's committed release: %v", err)
	}
	state, err = store.ReadBrokerGrantState(ctx)
	if err != nil || state.Allocated.Global.Runners != 0 || state.Allocated.Pools[f.poolA].Runners != 0 || state.Allocated.Pools[f.poolB].Runners != 0 || state.Allocated.Pools[f.poolC].Runners != 0 {
		t.Fatalf("three turnovers did not return the shared cap to zero: %+v, %v", state.Allocated, err)
	}
	historyA(store)
	historyB(store)
	historyC(store)
	if a.RequestKey == b.RequestKey || b.RequestKey == c.RequestKey || a.RequestKey == c.RequestKey {
		t.Fatal("successive allocations reused a request key")
	}
	if owner.creates.Load() != 1 || ownerB.creates.Load() != 1 || ownerC.creates.Load() != 1 {
		t.Fatalf("a lane ran a destructive create more than once: %d %d %d", owner.creates.Load(), ownerB.creates.Load(), ownerC.creates.Load())
	}
}
