//go:build linux

package admission

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	common "github.com/cloudbase/garm-provider-common/params"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDisposableExactAttemptWithCanonicalNeutralCapture(t *testing.T) {
	t.Run("exact active retained", func(t *testing.T) {
		exerciseDisposableExactAttemptWithCanonicalNeutralCapture(t, false)
	})
	t.Run("legacy replay cannot promote", func(t *testing.T) {
		exerciseDisposableExactAttemptWithCanonicalNeutralCapture(t, true)
	})
}

type exactAttemptReadPause struct {
	entered, interrupted, release chan struct{}
}

func exerciseDisposableExactAttemptWithCanonicalNeutralCapture(t *testing.T, legacy bool) {
	t.Helper()
	ctx := context.Background()
	name := "job-runner"
	files := map[string]string{"bin/Runner.Listener": strings.Repeat("1", 64), "bin/Runner.Listener.dll": strings.Repeat("2", 64)}
	raw, _ := json.Marshal(files)
	image := protectedboot.ImageDescriptor{InitSHA256: strings.Repeat("3", 64), LauncherSHA256: strings.Repeat("3", 64), BundleDigest: protectedboot.Hash(raw), RunnerRelease: "2.321.0", UID: 1001, GID: 1001, Files: files}
	f, profileRequest, _, policies := poolProfileFixture(t, image)
	s := f.store
	policy := policies[f.binding.Sequence]
	var endpoint string
	started := time.Now()
	completed := time.Now()
	status := "in_progress"
	wrongRunner := false
	sourceRepo := profileRepo
	var githubReads atomic.Uint64
	var pauseAttempt atomic.Pointer[exactAttemptReadPause]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/repos/") {
			githubReads.Add(1)
		}
		switch r.URL.Path {
		case "/api/v1/pools/" + profilePool:
			json.NewEncoder(w).Encode(map[string]any{"id": profilePool, "repo_id": sourceRepo, "provider_name": "stock-provider", "flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64"})
		case "/api/v1/instances/" + name:
			json.NewEncoder(w).Encode(map[string]any{"id": "33333333-3333-4333-8333-333333333333", "name": name, "pool_id": profilePool, "provider_name": "stock-provider", "agent_id": 17, "status": "creating", "runner_status": "pending"})
		case "/api/v1/metadata/credentials/runner":
			json.NewEncoder(w).Encode(map[string]any{"agentId": 17, "agentName": name, "gitHubUrl": "https://github.example/owner/repo", "ephemeral": true, "disableUpdate": true, "workFolder": "_work"})
		case "/api/v1/metadata/credentials/credentials":
			fmt.Fprint(w, `{"scheme":"OAuth","data":"fixture"}`)
		case "/api/v1/metadata/credentials/credentials_rsaparams":
			fmt.Fprint(w, `{"D":"fixture"}`)
		case "/repos/owner/repo/actions/runs/12/attempts/1":
			if hold := pauseAttempt.Swap(nil); hold != nil {
				close(hold.entered)
				select {
				case <-r.Context().Done():
					close(hold.interrupted)
				case <-hold.release:
				}
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"id": 12, "workflow_id": 110, "run_attempt": 1,
				"repository": map[string]any{"id": 42, "full_name": "owner/repo"},
				"status":     "in_progress", "run_started_at": started})
		case "/repos/owner/repo/actions/runs/12/attempts/1/jobs":
			var conclusion, end any
			if status == "completed" {
				conclusion, end = "success", completed
			}
			json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "jobs": []any{
				map[string]any{"id": 91, "run_id": 12, "run_attempt": 1, "runner_id": 17, "runner_name": name,
					"status": status, "conclusion": conclusion, "started_at": started, "completed_at": end},
			}})
		case "/repos/owner/repo/actions/jobs/91":
			var conclusion, end any
			if status == "completed" {
				conclusion = "success"
				end = completed
			}
			runner := 17
			if wrongRunner {
				runner = 18
			}
			json.NewEncoder(w).Encode(map[string]any{"id": 91, "run_id": 12, "run_attempt": 1, "runner_id": runner, "runner_name": name, "url": endpoint + r.URL.Path, "run_url": endpoint + "/repos/owner/repo/actions/runs/12", "status": status, "conclusion": conclusion, "started_at": started, "completed_at": end})
		default:
			t.Error("unexpected endpoint", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	endpoint = server.URL
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	trust := &tls.Config{RootCAs: roots}
	metadata, e := stockjit.New(stockjit.Policy{MetadataURL: endpoint + "/api/v1/metadata", ControllerID: "controller", PoolID: profilePool, GitHubURL: "https://github.example/owner/repo"}, trust)
	if e != nil {
		t.Fatal(e)
	}
	defer metadata.Close()
	source, e := metadata.FetchProtected(ctx, "controller", common.BootstrapInstance{Name: name, PoolID: profilePool, MetadataURL: endpoint + "/api/v1/metadata", RepoURL: "https://github.example/owner/repo", InstanceToken: "fixture", JitConfigEnabled: true}, image, stockidentity.Configuration{Endpoint: endpoint, Token: "fixture", Provider: "stock-provider", Pool: profilePool, TLS: trust})
	if e != nil {
		t.Fatal(e)
	}
	otherServer := httptest.NewTLSServer(server.Config.Handler)
	defer otherServer.Close()
	otherRoots := x509.NewCertPool()
	otherRoots.AddCert(otherServer.Certificate())
	otherTrust := &tls.Config{RootCAs: otherRoots}
	otherMetadata, e := stockjit.New(stockjit.Policy{MetadataURL: otherServer.URL + "/api/v1/metadata", ControllerID: "controller", PoolID: profilePool, GitHubURL: "https://github.example/owner/repo"}, otherTrust)
	if e != nil {
		t.Fatal(e)
	}
	defer otherMetadata.Close()
	wrongSource, e := otherMetadata.FetchProtected(ctx, "controller", common.BootstrapInstance{Name: name, PoolID: profilePool, MetadataURL: otherServer.URL + "/api/v1/metadata", RepoURL: "https://github.example/owner/repo", InstanceToken: "fixture", JitConfigEnabled: true}, image, stockidentity.Configuration{Endpoint: otherServer.URL, Token: "fixture", Provider: "stock-provider", Pool: profilePool, TLS: otherTrust})
	if e != nil {
		t.Fatal(e)
	}
	sourceRepo = "44444444-4444-4444-8444-444444444444"
	wrongRepository, e := metadata.FetchProtected(ctx, "controller", common.BootstrapInstance{Name: name, PoolID: profilePool, MetadataURL: endpoint + "/api/v1/metadata", RepoURL: "https://github.example/owner/repo", InstanceToken: "fixture", JitConfigEnabled: true}, image, stockidentity.Configuration{Endpoint: endpoint, Token: "fixture", Provider: "stock-provider", Pool: profilePool, TLS: trust})
	if e != nil {
		t.Fatal(e)
	}
	sourceRepo = profileRepo
	repo := demandrepair.Repository{GarmID: profileRepo, Host: "github.example", Owner: "owner", Name: "repo"}
	github, e := demandrepair.NewGitHub(endpoint, "github.example", "fixture", func(context.Context, string) (string, error) { return "fixture", nil }, trust, []demandrepair.Repository{repo})
	if e != nil {
		t.Fatal(e)
	}
	defer github.Close()
	ciSource, e := demandrepair.NewCIHealthSource(github, []demandrepair.CIRepository{{Repository: repo, GitHubID: 42}})
	if e != nil {
		t.Fatal(e)
	}
	request := placementRequest(name)
	request.Pool = profilePool
	request.Key = executionKey(request.Execution, profilePool)
	request.Resources.Disk = 4096
	authority := stockAuthority()
	authority.PoolID = profilePool
	observed, e := stockidentity.Observe(ctx, stockidentity.Configuration{Endpoint: endpoint, Token: "fixture", Provider: "stock-provider", Pool: profilePool, TLS: trust})
	if e != nil {
		t.Fatal(e)
	}
	profileRequest.Authority = authority
	profileRequest.SourceIdentity = observed.SourceIdentity()
	if _, e = s.RegisterBrokerPoolProfile(ctx, profileRequest, observed, policies); e != nil {
		t.Fatal(e)
	}
	state, e := s.ReadBrokerGrantState(ctx)
	if e != nil {
		t.Fatal(e)
	}
	host, e := s.LookupHostBinding(ctx, "a")
	if e != nil {
		t.Fatal(e)
	}
	execution := request.Execution
	execution.Name = ""
	if _, e = s.IssueBrokerGrants(ctx, BrokerGrantBatch{ID: strings.Repeat("1", 64), ExpectedSequence: state.Sequence, PolicyRevision: state.Policy.Revision, Grants: []BrokerGrantSpec{{Authority: authority, Host: "a", HostBindingSequence: host.Sequence, Resources: request.Resources, Execution: execution, ExpiresAt: s.now().Add(time.Hour)}}}); e != nil {
		t.Fatal(e)
	}
	plan, e := s.AdmitStockProviderPlacement(ctx, request, authority, stockDigest())
	if e != nil {
		t.Fatal(e)
	}
	var permit string
	_, e = s.ExecuteStockProviderDispatch(ctx, plan, host, authority, stockDigest(), func(ctx context.Context, d DispatchPermit) (DispatchReceipt, error) {
		permit = d.ID()
		env, digest := protectedEnvelope(t, f, d, policy, source.Payload())
		parent, e := s.ConsumeNativeExecution(ctx, f.owner, permit, digest)
		if e != nil {
			t.Fatal(e)
		}
		create, e := s.ClaimNativeCreate(ctx, f.owner, permit, digest, parent.ClaimID)
		if e != nil {
			t.Fatal(e)
		}
		for _, outcome := range []string{"accepted", "succeeded"} {
			resource := ""
			if outcome == "succeeded" {
				resource = nativeResource
			}
			if e = s.RecordNativeOperation(ctx, nativeStepReceipt(t, f, create, env, outcome, nativeCreateOp, resource)); e != nil {
				t.Fatal(e)
			}
		}
		if e = s.RecordNativeQuota(ctx, nativeStepQuota(t, f, create, env, nativeCreateOp, nativeResource)); e != nil {
			t.Fatal(e)
		}
		bootstrapProof(t, f, env, policy, source.Payload())
		if _, e = s.BindNativeRunner(ctx, permit, stockjit.ProtectedBootstrap{}, policy); e == nil {
			t.Fatal("fabricated producer accepted")
		}
		for _, bad := range []stockjit.ProtectedBootstrap{wrongSource, wrongRepository} {
			if bad.Payload() != source.Payload() {
				t.Fatal("fixture must isolate source authority")
			}
			if _, e = s.BindNativeRunner(ctx, permit, bad, policy); e == nil {
				t.Fatal("different source/repository accepted")
			}
		}
		if _, e = s.db.Exec("CREATE TRIGGER refuse_runner_audit BEFORE INSERT ON audit WHEN NEW.kind='native_runner_bound' BEGIN SELECT RAISE(ABORT,'fixture'); END"); e != nil {
			t.Fatal(e)
		}
		if _, e = s.BindNativeRunner(ctx, permit, source, policy); e == nil {
			t.Fatal("binding without audit")
		}
		var rows int
		if e = s.db.QueryRow("SELECT count(*) FROM native_runner_bindings").Scan(&rows); e != nil || rows != 0 {
			t.Fatal("partial binding")
		}
		if _, e = s.db.Exec("DROP TRIGGER refuse_runner_audit"); e != nil {
			t.Fatal(e)
		}
		binding, e := s.BindNativeRunner(ctx, permit, source, policy)
		if e != nil || binding.Runner.RunnerID != 17 || binding.ResourceID != nativeResource {
			t.Fatal("binding", binding, e)
		}
		if again, e := s.BindNativeRunner(ctx, permit, source, policy); e != nil || !reflect.DeepEqual(binding, again) {
			t.Fatal("binding replay", e)
		}
		start, e := s.ClaimNativeStart(ctx, f.owner, permit, digest, parent.ClaimID)
		if e != nil {
			t.Fatal(e)
		}
		for _, outcome := range []string{"accepted", "succeeded"} {
			if e = s.RecordNativeOperation(ctx, nativeStepReceipt(t, f, start, env, outcome, nativeStartOp, nativeResource)); e != nil {
				t.Fatal(e)
			}
		}
		exerciseNeutralLaunchRecord(t, s, binding, start, &f.ownerState)
		started = start.ClaimedAt
		completed = time.Now().UTC()
		return DispatchReceipt{State: "confirmed", OperationID: nativeStartOp, ResourceID: nativeResource}, nil
	})
	if e != nil {
		t.Fatal(e)
	}
	proof, e := ciSource.ResolveExactRunnerActive(ctx, profileRepo, 91, 17, name)
	if e != nil {
		t.Fatal("exact active", e)
	}
	o, ok := proof.Observation(ciSource)
	if !ok || o.Record().ExactJob == nil {
		t.Fatal("missing verified full active key")
	}

	if legacy {
		old, err := github.ObserveExactJob(ctx, repo, 91)
		if err != nil || !old.Valid() || old.Record().ExactJob != nil {
			t.Fatal("fixture did not obtain a legacy active observation", err)
		}
		if err := s.RecordNativeJob(ctx, permit, old); err != nil {
			t.Fatal("record legacy active", err)
		}
		if err := s.RecordNativeJob(ctx, permit, o); err != nil {
			t.Fatal("replay exact active without promotion", err)
		}
		if err := s.readTransaction(ctx, func(tx *sql.Tx) error {
			row, err := nativeJobRecord(tx, permit, "in_progress")
			if err == nil && row.Observation.ExactJob != nil {
				t.Fatal("legacy row was promoted")
			}
			return err
		}); err != nil {
			t.Fatal("read legacy row after replay", err)
		}
		return
	}

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- s.RecordNativeJob(ctx, permit, o) }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal("concurrent progress", err)
		}
	}
	var recorded int
	if e = s.db.QueryRow("SELECT count(*) FROM native_job_observations").Scan(&recorded); e != nil || recorded != 1 {
		t.Fatal("duplicate concurrent history")
	}

	backup := filepath.Join(sqliteBackupDir(t), "before-terminal.db")
	if e = s.BackupSQLite(ctx, backup); e != nil {
		t.Fatal(e)
	}
	wrongRunner = true
	o, e = github.ObserveExactJob(ctx, repo, 91)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.RecordNativeJob(ctx, permit, o); e == nil {
		t.Fatal("different runner admitted")
	}
	wrongRunner = false
	status = "completed"
	completed = time.Now().UTC()
	o, e = ciSource.ResolveExactRunnerCompletion(ctx, profileRepo, 91, 17, name)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.RecordNativeJob(ctx, permit, o); e != nil {
		t.Fatal("terminal", e)
	}
	if e = s.RecordNativeJob(ctx, permit, o); e != nil {
		t.Fatal("exact terminal retry", e)
	}
	restored := filepath.Join(sqliteBackupDir(t), "restored-job.db")
	if e = RestoreSQLite(ctx, backup, restored); e != nil {
		t.Fatal(e)
	}
	copy, e := OpenSQLite(restored, Config{})
	if e != nil {
		t.Fatal(e)
	}
	defer copy.Close()
	if e = copy.RecordNativeJob(ctx, permit, o); !errors.Is(e, ErrFence) {
		t.Fatal("unreconciled restore wrote lifecycle", e)
	}
	fence, e := copy.BeginReconciliation(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if e = copy.CompleteReconciliation(ctx, fence, InventorySnapshot{Hosts: observations(sqliteSnapshot(t, copy).Config, copy.now())}); e != nil {
		t.Fatal(e)
	}
	if e = copy.RecordNativeJob(ctx, permit, o); !errors.Is(e, ErrFence) {
		t.Fatal("restored old lineage wrote lifecycle", e)
	}
	bound, e := s.LookupNativeRunnerBinding(ctx, permit)
	if e != nil {
		t.Fatal(e)
	}
	journal := nativeidentity.ProtectedJournalRecord{PermitID: permit, EnvelopeDigest: bound.EnvelopeDigest, DomainID: bound.DomainID, PolicyDigest: bound.PolicyDigest, NativeName: name, ResourceID: nativeResource, ImageFingerprint: strings.Repeat("a", 64), InitSHA256: image.InitSHA256, State: "process_tree_exited_unqualified", RecordAt: time.Now().UTC(), ExitCode: 0}
	f.setEvidence("/v1/native/executions/"+permit+"/journal", journal)
	jo, e := nativeidentity.ObserveProtectedJournal(ctx, f.evidenceConfig, permit)
	if e != nil {
		t.Fatal(e)
	}
	correlation, e := s.CorrelateProtectedJournal(ctx, jo, policy)
	if e != nil || !correlation.RootJournalAndTerminalJobObserved || correlation.ReleaseAuthorized || correlation.AcceptanceFenceQualified || correlation.PhysicalDeletionProven {
		t.Fatal("unqualified correlation", correlation, e)
	}
	if e = s.RecordNativeRootFence(ctx, jo, policy); e == nil {
		t.Fatal("unclosed network became fence")
	}
	journal.GuestNetworkClosed = true
	f.setEvidence("/v1/native/executions/"+permit+"/journal", journal)
	jo, e = nativeidentity.ObserveProtectedJournal(ctx, f.evidenceConfig, permit)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Exec("CREATE TRIGGER fence_audit_failure BEFORE INSERT ON audit WHEN NEW.kind='native_root_fence_observed' BEGIN SELECT RAISE(ABORT,'fault'); END;"); e != nil {
		t.Fatal(e)
	}
	if e = s.RecordNativeRootFence(ctx, jo, policy); e == nil {
		t.Fatal("audit failure accepted")
	}
	if _, e = s.LookupNativeRootFence(ctx, permit); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("partial fence", e)
	}
	if _, e = s.db.Exec("DROP TRIGGER fence_audit_failure"); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e = s.RecordNativeRootFence(ctx, jo, policy); e != nil {
			t.Fatal(e)
		}
	}
	var fenceWG sync.WaitGroup
	fenceErrors := make(chan error, 8)
	for i := 0; i < 8; i++ {
		fenceWG.Add(1)
		go func() { defer fenceWG.Done(); fenceErrors <- s.RecordNativeRootFence(ctx, jo, policy) }()
	}
	fenceWG.Wait()
	close(fenceErrors)
	for err := range fenceErrors {
		if err != nil {
			t.Fatal("concurrent receipt retry", err)
		}
	}
	changedJournal := journal
	changedJournal.ExitCode = 1
	f.setEvidence("/v1/native/executions/"+permit+"/journal", changedJournal)
	changedProof, err := nativeidentity.ObserveProtectedJournal(ctx, f.evidenceConfig, permit)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordNativeRootFence(ctx, changedProof, policy); !errors.Is(err, ErrConflict) {
		t.Fatal("changed closure replaced original", err)
	}
	f.setEvidence("/v1/native/executions/"+permit+"/journal", journal)
	rootFence, e := s.LookupNativeRootFence(ctx, permit)
	if e != nil || rootFence.JobID != o.Record().JobID || rootFence.Qualification != "local_network_closed_containment_unqualified" {
		t.Fatal(rootFence, e)
	}
	if e = copy.RecordNativeRootFence(ctx, jo, policy); !errors.Is(e, ErrFence) {
		t.Fatal("restored lineage minted fence", e)
	}
	if e = s.checkNativeRootFences(ctx); e != nil {
		t.Fatal(e)
	}
	exerciseNativeRetirement(t, f, permit, jo, policy)
	checkAttempt := func(ledger *SQLiteStore) {
		t.Helper()
		unverified := f.ownerState
		unverified.HandshakeComplete = false
		before := githubReads.Load()
		if err := ledger.CheckDisposableNeutralAttempt(ctx, &unverified, permit, ciSource); !errors.Is(err, errNeutralPermit) {
			t.Fatal("unverified owner reached the exact neutral attempt check", err)
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if err := ledger.CheckDisposableNeutralAttempt(cancelled, &f.ownerState, permit, ciSource); !errors.Is(err, errNeutralPermit) {
			t.Fatal("canceled exact neutral attempt accepted", err)
		}
		// The fixture server genuinely authenticated this controller leaf
		// with mTLS, but it was never enrolled as the native owner.
		wrongOwner, err := AuthenticateNativeOwner(&f.controllerState)
		if err != nil || wrongOwner.leaf == "" || wrongOwner.leaf == f.binding.Spec.OwnerClientLeaf {
			t.Fatal("fixture does not hold a verified but unenrolled owner leaf", err)
		}
		if err := ledger.CheckDisposableNeutralAttempt(ctx, &f.controllerState, permit, ciSource); !errors.Is(err, errNeutralPermit) {
			t.Fatal("valid but unenrolled certificate entered the exact neutral attempt check", err)
		}
		if githubReads.Load() != before {
			t.Fatal("unauthorized or canceled verification made a GitHub request")
		}

		// Pause an actual authenticated GitHub fixture request after its
		// arrival. Cancel while it is blocked, not during preflight.
		hold := &exactAttemptReadPause{make(chan struct{}), make(chan struct{}), make(chan struct{})}
		pauseAttempt.Store(hold)
		defer close(hold.release)
		flight, stopFlight := context.WithCancel(ctx)
		defer stopFlight()
		done := make(chan error, 1)
		go func() {
			done <- ledger.CheckDisposableNeutralAttempt(flight, &f.ownerState, permit, ciSource)
		}()
		wait, stopWait := context.WithTimeout(ctx, 5*time.Second)
		defer stopWait()
		select {
		case <-hold.entered:
		case <-wait.Done():
			t.Fatal("verification did not reach the exact attempt GET")
		}
		atCancel := githubReads.Load()
		if atCancel <= before {
			t.Fatal("fixture did not observe the in-flight request")
		}
		stopFlight()
		select {
		case err := <-done:
			if !errors.Is(err, errNeutralPermit) {
				t.Fatal("cancellation in flight produced an exact binding", err)
			}
		case <-wait.Done():
			t.Fatal("verification did not return after cancellation")
		}
		select {
		case <-hold.interrupted:
		case <-wait.Done():
			t.Fatal("cancellation was not propagated to the GitHub request")
		}
		if githubReads.Load() != atCancel {
			t.Fatal("canceled verification made a follow-up GitHub request")
		}
		if err := ledger.CheckDisposableNeutralAttempt(ctx, &f.ownerState, permit, ciSource); err != nil || githubReads.Load() <= atCancel {
			t.Fatal("authenticated handoff did not freshly read and join exact completion", err)
		}
		pending, err := ledger.readPendingNeutralCapture(ctx, permit)
		if err != nil {
			t.Fatal("sealed bytes unavailable", err)
		}
		locator, err := ledger.pendingNeutralAttemptQuery(ctx, permit, ciSource)
		if err != nil {
			t.Fatal("exact lookup unavailable", err)
		}
		fresh, err := ciSource.ReadExactJobCompletion(ctx, locator.garmRepo, locator.query)
		if err != nil {
			t.Fatal("fresh authenticated completion", err)
		}
		bound, err := ledger.bindPendingNeutralAttempt(ctx, permit, ciSource, fresh)
		if err != nil {
			t.Fatal("combined exact attempt and owner seal unavailable", err)
		}
		got, ok := bound.facts()
		if !ok || got.PayloadDigest != pending.Digest || got.Completion.Job != locator.query.Job ||
			got.Completion.RunnerID != 17 || got.Completion.ResourceID != nativeResource ||
			got.Capture.Scope.PermitID != permit || got.Capture.Scope.RunnerAgentID != 17 ||
			!got.Completion.CompletedAt.Equal(completed) {
			t.Fatal("inconsistent exact binding after audited handoff")
		}
		got.Capture.Points[0].Inode++
		next, ok := bound.facts()
		if !ok || next.Capture.Points[0].Inode != neutralFixtureCgroupInode {
			t.Fatal("mutable observation altered original bound payload")
		}
	}
	checkAttempt(s)

	journal.ResourceID = "22222222-2222-4222-8222-222222222222"
	f.setEvidence("/v1/native/executions/"+permit+"/journal", journal)
	jo, e = nativeidentity.ObserveProtectedJournal(ctx, f.evidenceConfig, permit)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CorrelateProtectedJournal(ctx, jo, policy); e == nil {
		t.Fatal("wrong incarnation correlated")
	}
	if e = s.checkNativeJobs(ctx); e != nil {
		t.Fatal(e)
	}
	if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
		t.Fatal("job completion released capacity")
	}
	path := s.path
	s.Close()
	reopened, e := OpenSQLite(path, Config{})
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	checkAttempt(reopened)
	if _, _, e = reopened.LookupNativeRetirement(ctx, permit); e != nil {
		t.Fatal("retirement lost on reopen", e)
	}
	if e = reopened.checkNativeRetirements(ctx); e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.LookupNativeRootFence(ctx, permit); e != nil {
		t.Fatal("fence lost on reopen", e)
	}
	if e = reopened.RecordNativeJob(ctx, permit, o); e != nil {
		t.Fatal("restart retry", e)
	}
	if _, e = reopened.db.Exec("UPDATE native_job_observations SET state='in_progress'"); e == nil {
		t.Fatal("mutable job history")
	}
	if _, e = reopened.db.Exec("DROP TRIGGER native_job_observation_permanent; DELETE FROM native_job_observations WHERE state='completed'"); e != nil {
		t.Fatal(e)
	}
	if e = reopened.RecordNativeJob(ctx, permit, o); e == nil {
		t.Fatal("recreated deleted terminal evidence")
	}
	if e = reopened.checkNativeRootFences(ctx); e == nil {
		t.Fatal("fence retained without terminal job")
	}
	if e = reopened.checkNativeJobs(ctx); e == nil {
		t.Fatal("missing history ignored")
	}
}
