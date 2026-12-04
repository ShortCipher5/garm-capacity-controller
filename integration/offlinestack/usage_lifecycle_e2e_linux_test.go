//go:build linux

package offlinestack

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	common "github.com/cloudbase/garm-provider-common/params"
)

func provisionRealNativeRunnerBinding(t *testing.T, controller, repository string) (nativeBridgeFixture, string, *garmapi.DemandClient, garmapi.ManagedRunningRegistrationScope) {
	t.Helper()
	ctx := context.Background()
	f := nativeBridgeSetupConfigured(t, "success", controller)
	const stockSourceHeader = "1111111111111111111111111111111111111111111111111111111111111111"
	const instanceRowID = "33333333-3333-4333-8333-333333333333"
	var pending atomic.Bool
	var running atomic.Bool
	var providerID atomic.Value
	providerID.Store("")
	pool := map[string]any{
		"id": bridgePool, "repo_id": repository, "provider_name": "stock",
		"generation": 1, "enabled": true, "max_runners": 1, "min_idle_runners": 0,
		"tags": []map[string]string{{"name": "linux"}}, "flavor": "small",
		"image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	originalRunner := `{"agentId":123,"agentName":"runner-test","gitHubUrl":"https://github.com/example/disposable","ephemeral":true,"workFolder":"_work","disableUpdate":true}`
	stock, trust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(managedsource.SourceHeader, stockSourceHeader)
		w.Header().Set(managedsource.ControllerHeader, controller)
		if r.Method == http.MethodPost {
			prefix := "/v1/managed/metadata/" + bridgePool + "/runner-test/"
			if !pending.Load() || !strings.HasPrefix(r.URL.Path, prefix) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch strings.TrimPrefix(r.URL.Path, prefix) {
			case "runner":
				fmt.Fprint(w, originalRunner)
			case "credentials":
				fmt.Fprint(w, `{"scheme":"OAuth","secret":"offline-fixture"}`)
			case "credentials_rsaparams":
				fmt.Fprint(w, `{"D":"offline-rsa-fixture"}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		status := "creating"
		runnerStatus := "pending"
		if running.Load() {
			status = "running"
			runnerStatus = "active"
		}
		inst := map[string]any{
			"id": instanceRowID, "name": "runner-test", "pool_id": bridgePool,
			"provider_name": "stock", "agent_id": 123, "generation": 1,
			"status": status, "runner_status": runnerStatus,
		}
		if pid, _ := providerID.Load().(string); pid != "" {
			inst["provider_id"] = pid
		}
		switch r.URL.Path {
		case "/api/v1/pools":
			_ = json.NewEncoder(w).Encode([]any{pool})
		case "/api/v1/pools/" + bridgePool:
			_ = json.NewEncoder(w).Encode(pool)
		case "/api/v1/instances":
			if pending.Load() || running.Load() {
				_ = json.NewEncoder(w).Encode([]any{inst})
				return
			}
			_ = json.NewEncoder(w).Encode([]any{})
		case "/api/v1/instances/" + instanceRowID:
			_ = json.NewEncoder(w).Encode(inst)
		case "/api/v1/jobs":
			_ = json.NewEncoder(w).Encode([]any{map[string]any{
				"workflow_job_id": 1, "repo_id": repository, "status": "queued",
				"labels": []string{"linux"}, "created_at": time.Now().Add(-time.Minute),
				"locked_by": "00000000-0000-0000-0000-000000000000",
			}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(stock.Close)

	pin := sha256.Sum256(stock.Certificate().RawSubjectPublicKeyInfo)
	ownership := stockidentity.Configuration{
		Endpoint:            stock.URL,
		Provider:            "stock",
		Pool:                bridgePool,
		TLS:                 trust,
		ManagedServerKeyPin: hex.EncodeToString(pin[:]),
		ManagedControllerID: controller,
	}
	observed, err := stockidentity.Observe(ctx, ownership)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	execution := admission.ExecutionImage{
		Controller: controller, Flavor: "small", Image: "prebuilt",
		Fingerprint: strings.Repeat("d", 64), Profiles: []string{"runner"},
		Type: "container", Arch: "amd64",
	}
	if _, err := f.s.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
		SourceIdentity: observed.SourceIdentity(),
		SizeProfile:    "small",
		Authority:      f.auth,
		Execution:      execution,
	}, observed, map[int64]nativeapi.Policy{f.config.DomainBindingSequence: f.config.Policy}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{
		Repositories: []admission.BrokerRepositoryPolicy{{
			ID: repository, Weight: 1, MaxRunners: 1,
			Pools: []admission.BrokerPoolPolicy{{ID: bridgePool, MaxRunners: 1}},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	demand, err := garmapi.NewManagedDemand(stock.URL, ownership.ManagedServerKeyPin, controller, trust, []string{"stock"}, []string{repository})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(demand.Close)
	if _, err := brokerinput.GrantCycle(ctx, f.s, demand, capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 10}, time.Minute); err != nil {
		t.Fatal(err)
	}
	pending.Store(true)
	policy := stockjit.Policy{
		MetadataURL: "https://stock.invalid/api/v1/metadata", ControllerID: controller,
		PoolID: bridgePool, GitHubURL: "https://github.com/example/disposable",
	}
	metadata, err := stockjit.NewManaged(ctx, policy, ownership)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(metadata.Close)
	facade, err := gateway.NewNativeStock(ctx, f.s, controller, map[string]gateway.NativeStockPool{
		bridgePool: {Metadata: metadata, Ownership: ownership, Hosts: map[string]nativecontroller.Configuration{"a": f.config}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b := bootstrap("runner-test", bridgePool)
	b.Flavor = "small"
	b.Image = "prebuilt"
	b.MetadataURL = policy.MetadataURL
	b.InstanceToken = "instance-secret"
	b.OSType = common.Linux
	res, err := facade.CreateStockProvider(ctx, b, f.auth)
	if err != nil || res.Status != common.InstanceRunning {
		t.Fatalf("CreateStockProvider failed: %+v %v", res, err)
	}
	providerID.Store(res.ProviderID)
	running.Store(true)
	f.owner.mu.Lock()
	permit := f.owner.parent.Envelope.PermitID
	f.owner.mu.Unlock()
	scope := garmapi.ManagedRunningRegistrationScope{
		SourceIdentity:       observed.SourceIdentity(),
		ControllerID:         controller,
		RepositoryID:         repository,
		PoolID:               bridgePool,
		ProviderName:         "stock",
		OwnershipFingerprint: observed.Facts().Fingerprint(),
	}
	return f, permit, demand, scope
}

func TestTier3UsageLifecycleEndToEndAndRegressions(t *testing.T) {
	const controller = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const repository = bridgeRepo
	const githubRepoID int64 = 22
	const workflowID int64 = 11
	const runID int64 = 9
	const jobID int64 = 7
	const runnerID int64 = 123

	f, permit, garmDemand, scope := provisionRealNativeRunnerBinding(t, controller, repository)
	binding, err := f.s.LookupNativeRunnerBinding(t.Context(), permit)
	if err != nil {
		t.Fatal(err)
	}
	jobStart := time.Now().UTC().Truncate(time.Second)
	for !jobStart.After(binding.BoundAt) {
		jobStart = jobStart.Add(time.Second)
	}
	if wait := time.Until(jobStart.Add(20 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}

	var mu sync.Mutex
	status := "in_progress"
	var jobEnd time.Time
	var api string
	ghSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		st := status
		ended := jobEnd
		mu.Unlock()
		switch r.URL.Path {
		case "/repos/example/disposable":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": githubRepoID, "full_name": "example/disposable"})
		case "/repos/example/disposable/actions/runs":
			run := map[string]any{
				"id": runID, "workflow_id": workflowID, "run_attempt": 1, "name": "CI",
				"repository":     map[string]any{"id": githubRepoID, "full_name": "example/disposable"},
				"created_at":     jobStart.Add(-2 * time.Second).Format(time.RFC3339),
				"run_started_at": jobStart.Format(time.RFC3339),
				"status":         st,
			}
			if st == "completed" {
				run["conclusion"] = "success"
			}
			rows := []any{}
			qStatus := r.URL.Query().Get("status")
			if qStatus == "" || qStatus == st {
				rows = append(rows, run)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(rows), "workflow_runs": rows})
		case "/repos/example/disposable/actions/runs/9/jobs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 1,
				"jobs":        []any{map[string]any{"id": jobID, "run_id": runID, "status": st, "labels": []string{"linux"}}},
			})
		case "/repos/example/disposable/actions/runs/9", "/repos/example/disposable/actions/runs/9/attempts/1":
			run := map[string]any{
				"id": runID, "workflow_id": workflowID, "run_attempt": 1, "name": "CI",
				"repository":     map[string]any{"id": githubRepoID, "full_name": "example/disposable"},
				"created_at":     jobStart.Add(-2 * time.Second).Format(time.RFC3339),
				"run_started_at": jobStart.Format(time.RFC3339),
				"status":         st,
			}
			if st == "completed" {
				run["conclusion"] = "success"
			}
			_ = json.NewEncoder(w).Encode(run)
		case "/repos/example/disposable/actions/runs/9/attempts/1/jobs":
			j := map[string]any{
				"id": jobID, "run_id": runID, "run_attempt": 1, "name": "build",
				"runner_id": runnerID, "runner_name": "runner-test",
				"status": st, "started_at": jobStart.Format(time.RFC3339),
			}
			if st == "completed" {
				j["conclusion"] = "success"
				j["completed_at"] = ended.Format(time.RFC3339)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "jobs": []any{j}})
		case "/repos/example/disposable/actions/jobs/7":
			var conclusion, completedAt any
			if st == "completed" {
				conclusion = "success"
				completedAt = ended.Format(time.RFC3339)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": jobID, "run_id": runID, "run_attempt": 1,
				"runner_id": runnerID, "runner_name": "runner-test",
				"url":     api + "/repos/example/disposable/actions/jobs/7",
				"run_url": api + "/repos/example/disposable/actions/runs/9",
				"status":  st, "conclusion": conclusion,
				"started_at": jobStart.Format(time.RFC3339), "completed_at": completedAt,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()
	api = ghSrv.URL

	ghRoots := x509.NewCertPool()
	ghRoots.AddCert(ghSrv.Certificate())
	repo := demandrepair.Repository{GarmID: repository, Host: "github.com", Owner: "example", Name: "disposable"}
	ghClient, err := demandrepair.NewGitHub(ghSrv.URL, "github.com", "fixture", func(context.Context, string) (string, error) {
		return "fixture-token", nil
	}, &tls.Config{RootCAs: ghRoots}, []demandrepair.Repository{repo})
	if err != nil {
		t.Fatal(err)
	}
	defer ghClient.Close()

	credDir := t.TempDir()
	if err := os.Chmod(credDir, 0700); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(credDir, "token")
	caFile := filepath.Join(credDir, "ca")
	if err := os.WriteFile(tokenFile, []byte("fixture-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ghSrv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	obsSource, err := demandobserver.NewCIHealthSource(demandobserver.Config{
		Enabled: true, GitHubEndpoint: ghSrv.URL, GitHubAuthority: "github.com",
		GitHubTokenFile: tokenFile, GitHubCAFile: caFile,
		Repositories: []demandrepair.Repository{repo}, CheckpointPath: filepath.Join(credDir, "unused"),
		InitialFrom: time.Now().UTC().Add(-time.Hour), IntervalSeconds: 60, MaxBackoffSeconds: 60,
	}, demandobserver.CIHealthInput{
		Enabled:      true,
		Repositories: []demandobserver.CIHealthRepositoryPin{{GarmID: repository, GitHubID: githubRepoID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer obsSource.Close()

	// Build real TLS 1.3 counter-window server mimicking ownerCounterBridge.
	var counterMode atomic.Value
	var counterHits atomic.Int32
	counterMode.Store("valid-zero-cpu")
	ownerSrv, ownerClientTLS, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		counterHits.Add(1)
		mode := counterMode.Load().(string)
		if mode == "revoked" {
			http.Error(w, "counter window unavailable", http.StatusConflict)
			return
		}
		var req nativecontrol.CounterWindowRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		zero := uint64(0)
		ramPeak := uint64(64 << 20)
		uuid := binding.ResourceID
		instName := binding.Instance.Name
		if mode == "replacement-uuid" {
			uuid = "99999999-9999-4999-8999-999999999999"
		}
		if mode == "replacement-name" {
			instName = "runner-impostor"
		}
		pt1 := req.StartedAt.Add(1 * time.Second)
		pt2 := req.EndedAt
		resp := nativecontrol.CounterWindowResponse{
			Request:    req,
			OwnerEpoch: strings.Repeat("f", 64),
			Runtime: cihealth.StockRunnerIncarnation{
				PeerFingerprint:   strings.Repeat("5", 64),
				Member:            "host-a",
				Project:           "default",
				InstanceName:      instName,
				UUID:              uuid,
				Generation:        "66666666-6666-4666-8666-666666666666",
				BootID:            "11111111-2222-4333-8444-555555555555",
				ProcessStartTicks: 4242,
				StartedAt:         binding.BoundAt.Add(-time.Minute),
			},
			InstanceCreatedAt:    binding.BoundAt.Add(-2 * time.Minute),
			AllocationObservedAt: binding.BoundAt,
			OpeningObservedAt:    req.StartedAt.Add(-1 * time.Second),
			ClosingObservedAt:    time.Now().UTC(),
			Points: []nativecontrol.CounterWindowPoint{
				{Before: pt1.Add(-5 * time.Millisecond), After: pt1, CPUNanos: &zero, MemoryBytes: &ramPeak},
				{Before: pt2.Add(-5 * time.Millisecond), After: pt2, CPUNanos: &zero, MemoryBytes: &ramPeak},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer ownerSrv.Close()

	counterClient, err := nativecontrol.NewCounterWindowClient(nativeidentity.Configuration{
		Endpoint:        ownerSrv.URL,
		TLS:             ownerClientTLS,
		DomainID:        f.config.Owner.DomainID,
		PolicyDigest:    f.config.Owner.PolicyDigest,
		OwnerServerLeaf: nativeidentity.Fingerprint(ownerSrv.TLS.Certificates[0].Certificate[0]),
		OwnerClientLeaf: nativeidentity.Fingerprint(ownerClientTLS.Certificates[0].Certificate[0]),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Prepare offline-initialized history and qualified private usage sidecar.
	histDir := t.TempDir()
	usageDir := t.TempDir()
	if err := os.Chmod(histDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(usageDir, 0700); err != nil {
		t.Fatal(err)
	}
	histRoot, err := os.OpenRoot(histDir)
	if err != nil {
		t.Fatal(err)
	}
	defer histRoot.Close()
	usageRoot, err := os.OpenRoot(usageDir)
	if err != nil {
		t.Fatal(err)
	}
	defer usageRoot.Close()

	seedHist, err := cihealth.OpenHistory(t.Context(), cihealth.HistoryInput{Enabled: true, Root: histRoot, Initialize: true})
	if err != nil {
		t.Fatal(err)
	}
	seedUsage, err := cihealth.OpenQualifiedUsageAttachments(t.Context(), cihealth.UsageAttachmentInput{
		Enabled: true, Root: usageRoot, History: seedHist, Initialize: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := seedUsage.Close(); err != nil {
		t.Fatal(err)
	}
	if err := seedHist.Close(); err != nil {
		t.Fatal(err)
	}

	wfScope := cihealth.HistoryScope{Source: obsSource.SourceID(), RepositoryID: githubRepoID, WorkflowID: workflowID}
	owned, expect, err := cihealthsource.OpenOwnedCycleHistory(t.Context(), obsSource, cihealthsource.OwnedCycleHistoryInput{
		Enabled:   true,
		Root:      histRoot,
		Workflows: []cihealth.HistoryScope{wfScope},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer owned.Close()
	usageStore, err := owned.OpenQualifiedUsageAttachments(t.Context(), usageRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer usageStore.Close()
	if err := usageStore.SetEnrolled(t.Context(), cihealth.UsageAttachmentScope{
		Source:       obsSource.SourceID(),
		RepositoryID: githubRepoID,
	}, true); err != nil {
		t.Fatal(err)
	}
	bg, err := owned.BindBackground(obsSource, expect)
	if err != nil {
		t.Fatal(err)
	}
	defer bg.Close()

	// Build strict jobobserver.Service and attach the usage lifecycle hook.
	svc, err := jobobserver.New(jobobserver.Configuration{
		Store:              f.s,
		GitHub:             ghClient,
		Repositories:       []demandrepair.Repository{repo},
		ExactRepositoryIDs: map[string]int64{repository: githubRepoID},
		Owners:             []jobobserver.Owner{{Connection: f.config.Owner, Policy: f.config.Policy}},
		Lookback:           time.Hour,
		Interval:           time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.CloseUsageBridge()

	events := make(chan jobobserver.ExactCompletionUsageEvent, 4)
	var emitCount atomic.Int32
	if err := svc.SetExactUsageCompletionHook(t.Context(), func(ev jobobserver.ExactCompletionUsageEvent) bool {
		emitCount.Add(1)
		events <- ev
		return true
	}); err != nil {
		t.Fatal(err)
	}

	// Cycle 1: job is in_progress -> active registration bound, no completion emitted.
	if _, err := svc.Cycle(t.Context()); err != nil {
		t.Fatalf("in_progress cycle failed: %v", err)
	}
	if emitCount.Load() != 0 {
		t.Fatalf("in_progress emitted completion: %d", emitCount.Load())
	}
	afterCycle1 := time.Now().UTC()

	// Wait past the attachedAt second boundary so CompletedAt > attachedAt and CompletedAt <= now.
	mu.Lock()
	jobEnd = time.Now().UTC().Truncate(time.Second)
	for !jobEnd.After(jobStart.Add(time.Second)) || !jobEnd.After(afterCycle1) {
		mu.Unlock()
		time.Sleep(200 * time.Millisecond)
		mu.Lock()
		jobEnd = time.Now().UTC().Truncate(time.Second)
	}
	status = "completed"
	mu.Unlock()

	// Persist completed job in CI Health timing history first (as runCycle does).
	now := time.Now().UTC()
	cycle, err := cihealthsource.ReadCycle(t.Context(), obsSource, []string{repository}, now.Add(-time.Hour), now)
	if err != nil {
		t.Fatalf("ReadCycle failed: %v", err)
	}
	if receipt, err := bg.PersistCycle(t.Context(), cycle); err != nil || len(receipt.Commits) != 1 {
		t.Fatalf("PersistCycle failed: state=%v commits=%d err=%v", cycle.State(), len(receipt.Commits), err)
	}

	// Cycle 2: authoritative exact completion -> hook emits exactly once.
	if _, err := svc.Cycle(t.Context()); err != nil {
		t.Fatalf("completed cycle failed: %v", err)
	}
	if emitCount.Load() != 1 {
		t.Fatalf("expected 1 completion event, got %d", emitCount.Load())
	}
	ev := <-events
	defer ev.Release()
	if ev.PageNumber != 1 || ev.Job.JobID != jobID || ev.Binding.PermitID != permit {
		t.Fatalf("unexpected completion event: %+v", ev)
	}

	// Regression: replacement UUID from owner is refused at the transport boundary.
	counterMode.Store("replacement-uuid")
	if reason := bg.CollectRemoteProviderJobUsage(ev.Ctx, usageStore, scope, garmDemand, ev.Job, ev.Binding.Instance.ID, ev.PageNumber, cihealthsource.RemoteOwnerUsageRequest{
		Owner:        counterClient,
		Ledger:       f.s,
		Registration: ev.Registration,
		Completion:   ev.Completion,
	}); reason != cihealth.UsageOmissionCollectionUnavailable {
		t.Fatalf("replacement UUID not refused at transport: %q", reason)
	}

	// Regression: mismatched instance name from owner is refused with evidence mismatch.
	counterMode.Store("replacement-name")
	if reason := bg.CollectRemoteProviderJobUsage(ev.Ctx, usageStore, scope, garmDemand, ev.Job, ev.Binding.Instance.ID, ev.PageNumber, cihealthsource.RemoteOwnerUsageRequest{
		Owner:        counterClient,
		Ledger:       f.s,
		Registration: ev.Registration,
		Completion:   ev.Completion,
	}); reason != cihealth.UsageOmissionEvidenceMismatch {
		t.Fatalf("mismatched instance name not refused with mismatch: %q (counterHits=%d)", reason, counterHits.Load())
	}

	// Regression: owner restart/revocation (409) is refused fail-closed.
	counterMode.Store("revoked")
	if reason := bg.CollectRemoteProviderJobUsage(ev.Ctx, usageStore, scope, garmDemand, ev.Job, ev.Binding.Instance.ID, ev.PageNumber, cihealthsource.RemoteOwnerUsageRequest{
		Owner:        counterClient,
		Ledger:       f.s,
		Registration: ev.Registration,
		Completion:   ev.Completion,
	}); reason != cihealth.UsageOmissionCollectionUnavailable {
		t.Fatalf("revoked owner not refused with unavailable: %q", reason)
	}

	// Happy path: valid remote counter window with measured zero CPU + 64 MiB RAM peak.
	counterMode.Store("valid-zero-cpu")
	if reason := bg.CollectRemoteProviderJobUsage(ev.Ctx, usageStore, scope, garmDemand, ev.Job, ev.Binding.Instance.ID, ev.PageNumber, cihealthsource.RemoteOwnerUsageRequest{
		Owner:        counterClient,
		Ledger:       f.s,
		Registration: ev.Registration,
		Completion:   ev.Completion,
	}); reason != cihealth.UsageOmissionNone {
		t.Fatalf("valid remote usage collection failed: %q", reason)
	}

	// Verify retained sidecar projects measured zero CPU and sampled RAM peak honestly
	// on a fresh cycle observed after attachment.
	now2 := time.Now().UTC()
	cycle2, err := cihealthsource.ReadCycle(t.Context(), obsSource, []string{repository}, now2.Add(-time.Hour), now2)
	if err != nil {
		t.Fatalf("ReadCycle after attachment failed: %v", err)
	}
	obsUsage, ok := bg.ObserveJobUsage(t.Context(), cycle2, usageStore, ev.Job)
	if !ok {
		t.Fatalf("retained usage projection missing: ok=%v", ok)
	}
	gotKey, rawWire, ok := obsUsage.ForCycle(cycle2, obsSource)
	if !ok || gotKey != ev.Job {
		t.Fatalf("ForCycle failed: ok=%v key=%+v", ok, gotKey)
	}
	var wire struct {
		State    string `json:"state"`
		Measured *struct {
			Samples int `json:"samples"`
			CPU     *struct {
				AverageMilliCPU string `json:"average_millicpu"`
				PeakMilliCPU    string `json:"peak_interval_millicpu"`
			} `json:"cpu"`
			RAM *struct {
				SamplePeakBytes string `json:"sample_peak_bytes"`
				GaugeSamples    int    `json:"gauge_samples"`
			} `json:"ram"`
			Disk *struct {
				State  string `json:"state"`
				Reason string `json:"reason"`
			} `json:"disk"`
		} `json:"measured"`
	}
	if err := json.Unmarshal(rawWire, &wire); err != nil {
		t.Fatalf("unmarshal usage wire failed: %v", err)
	}
	if wire.Measured == nil || wire.Measured.CPU == nil || wire.Measured.RAM == nil || wire.Measured.Disk == nil {
		t.Fatalf("incomplete usage wire: %s", string(rawWire))
	}
	if wire.Measured.CPU.AverageMilliCPU != "0" || wire.Measured.CPU.PeakMilliCPU != "0" {
		t.Fatalf("measured zero CPU not preserved in wire: %s", string(rawWire))
	}
	if wire.Measured.RAM.SamplePeakBytes != "67108864" || wire.Measured.RAM.GaugeSamples != 2 {
		t.Fatalf("RAM peak mismatch in wire: %s", string(rawWire))
	}
	if wire.Measured.Disk.State != "unavailable" || wire.Measured.Disk.Reason != string(cihealth.UsageOmissionDiskUnmeasured) {
		t.Fatalf("unexpected disk omission in wire: %s", string(rawWire))
	}

	// Regression: duplicate completion cycle must not emit a second event.
	if _, err := svc.Cycle(t.Context()); err != nil {
		t.Fatalf("repeat completed cycle failed: %v", err)
	}
	if emitCount.Load() != 1 {
		t.Fatalf("duplicate completion cycle re-emitted event: %d", emitCount.Load())
	}

	// Regression: missing prior active registration (job already completed on a fresh observer) must NOT emit.
	svc2, err := jobobserver.New(jobobserver.Configuration{
		Store:              f.s,
		GitHub:             ghClient,
		Repositories:       []demandrepair.Repository{repo},
		ExactRepositoryIDs: map[string]int64{repository: githubRepoID},
		Owners:             []jobobserver.Owner{{Connection: f.config.Owner, Policy: f.config.Policy}},
		Lookback:           time.Hour,
		Interval:           time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc2.CloseUsageBridge()
	var unexpectedEmit atomic.Bool
	if err := svc2.SetExactUsageCompletionHook(t.Context(), func(ev jobobserver.ExactCompletionUsageEvent) bool {
		unexpectedEmit.Store(true)
		return false
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc2.Cycle(t.Context()); err != nil {
		t.Fatalf("svc2 completed cycle failed: %v", err)
	}
	if unexpectedEmit.Load() {
		t.Fatal("completion without prior active registration emitted usage event")
	}
}

func TestTier3UsageLifecycleQueueSaturationReleasesReceipt(t *testing.T) {
	const controller = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const repository = bridgeRepo
	const githubRepoID int64 = 22
	const workflowID int64 = 11
	const runID int64 = 9
	const jobID int64 = 7
	const runnerID int64 = 123

	f, permit, _, _ := provisionRealNativeRunnerBinding(t, controller, repository)
	binding, err := f.s.LookupNativeRunnerBinding(t.Context(), permit)
	if err != nil {
		t.Fatal(err)
	}
	jobStart := time.Now().UTC().Truncate(time.Second)
	for !jobStart.After(binding.BoundAt) {
		jobStart = jobStart.Add(time.Second)
	}
	if wait := time.Until(jobStart.Add(20 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}

	var mu sync.Mutex
	status := "in_progress"
	var jobEnd time.Time
	var api string
	ghSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		st := status
		ended := jobEnd
		mu.Unlock()
		switch r.URL.Path {
		case "/repos/example/disposable":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": githubRepoID, "full_name": "example/disposable"})
		case "/repos/example/disposable/actions/runs":
			run := map[string]any{
				"id": runID, "workflow_id": workflowID, "run_attempt": 1, "name": "CI",
				"repository":     map[string]any{"id": githubRepoID, "full_name": "example/disposable"},
				"created_at":     jobStart.Add(-2 * time.Second).Format(time.RFC3339),
				"run_started_at": jobStart.Format(time.RFC3339),
				"status":         st,
			}
			if st == "completed" {
				run["conclusion"] = "success"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "workflow_runs": []any{run}})
		case "/repos/example/disposable/actions/runs/9/jobs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 1,
				"jobs":        []any{map[string]any{"id": jobID, "run_id": runID, "status": st, "labels": []string{"linux"}}},
			})
		case "/repos/example/disposable/actions/runs/9", "/repos/example/disposable/actions/runs/9/attempts/1":
			run := map[string]any{
				"id": runID, "workflow_id": workflowID, "run_attempt": 1, "name": "CI",
				"repository":     map[string]any{"id": githubRepoID, "full_name": "example/disposable"},
				"created_at":     jobStart.Add(-2 * time.Second).Format(time.RFC3339),
				"run_started_at": jobStart.Format(time.RFC3339),
				"status":         st,
			}
			if st == "completed" {
				run["conclusion"] = "success"
			}
			_ = json.NewEncoder(w).Encode(run)
		case "/repos/example/disposable/actions/runs/9/attempts/1/jobs":
			j := map[string]any{
				"id": jobID, "run_id": runID, "run_attempt": 1, "name": "build",
				"runner_id": runnerID, "runner_name": "runner-test",
				"status": st, "started_at": jobStart.Format(time.RFC3339),
			}
			if st == "completed" {
				j["conclusion"] = "success"
				j["completed_at"] = ended.Format(time.RFC3339)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "jobs": []any{j}})
		case "/repos/example/disposable/actions/jobs/7":
			var conclusion, completedAt any
			if st == "completed" {
				conclusion = "success"
				completedAt = ended.Format(time.RFC3339)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": jobID, "run_id": runID, "run_attempt": 1,
				"runner_id": runnerID, "runner_name": "runner-test",
				"url":     api + "/repos/example/disposable/actions/jobs/7",
				"run_url": api + "/repos/example/disposable/actions/runs/9",
				"status":  st, "conclusion": conclusion,
				"started_at": jobStart.Format(time.RFC3339), "completed_at": completedAt,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()
	api = ghSrv.URL

	ghRoots := x509.NewCertPool()
	ghRoots.AddCert(ghSrv.Certificate())
	repo := demandrepair.Repository{GarmID: repository, Host: "github.com", Owner: "example", Name: "disposable"}
	ghClient, err := demandrepair.NewGitHub(ghSrv.URL, "github.com", "fixture", func(context.Context, string) (string, error) {
		return "fixture-token", nil
	}, &tls.Config{RootCAs: ghRoots}, []demandrepair.Repository{repo})
	if err != nil {
		t.Fatal(err)
	}
	defer ghClient.Close()

	svc, err := jobobserver.New(jobobserver.Configuration{
		Store:              f.s,
		GitHub:             ghClient,
		Repositories:       []demandrepair.Repository{repo},
		ExactRepositoryIDs: map[string]int64{repository: githubRepoID},
		Owners:             []jobobserver.Owner{{Connection: f.config.Owner, Policy: f.config.Policy}},
		Lookback:           time.Hour,
		Interval:           time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.CloseUsageBridge()

	var dropped atomic.Pointer[jobobserver.ExactCompletionUsageEvent]
	if err := svc.SetExactUsageCompletionHook(t.Context(), func(ev jobobserver.ExactCompletionUsageEvent) bool {
		dropped.Store(&ev)
		return false // simulate full worker queue; must not block Cycle
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.Cycle(t.Context()); err != nil {
		t.Fatalf("in_progress cycle failed: %v", err)
	}
	afterCycle1 := time.Now().UTC()
	mu.Lock()
	jobEnd = time.Now().UTC().Truncate(time.Second)
	for !jobEnd.After(jobStart.Add(time.Second)) || !jobEnd.After(afterCycle1) {
		mu.Unlock()
		time.Sleep(200 * time.Millisecond)
		mu.Lock()
		jobEnd = time.Now().UTC().Truncate(time.Second)
	}
	status = "completed"
	mu.Unlock()

	if _, err := svc.Cycle(t.Context()); err != nil {
		t.Fatalf("completed cycle failed under queue saturation: %v", err)
	}
	ev := dropped.Load()
	if ev == nil {
		t.Fatal("completion hook was not invoked")
	}
	if ev.Ctx.Err() == nil {
		t.Fatal("dropped event did not cancel receipt context immediately")
	}
	if ev.Registration.Current() {
		t.Fatal("dropped event did not revoke counter registration immediately")
	}
}
