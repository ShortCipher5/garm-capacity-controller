//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

func dirPin(t *testing.T, dir string) (uint64, uint64) {
	t.Helper()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	return uint64(stat.Dev), stat.Ino
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

// TestQualifiedUsageStartupWiringAndCIHealthViews exercises the real opt-in
// service startup wiring (attachConfiguredCIHistoryWithQualifiedUsage),
// verifies stock startup remains fail-closed, attaches verified per-job CPU/RAM
// (including measured zero) across two runs of the same workflow, serves both
// the exact job view and workflow history view through /admin/api/v1/ci-health,
// and proves retained records survive a full runtime restart.
func TestQualifiedUsageStartupWiringAndCIHealthViews(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	run1Start := now.Add(-18 * time.Second)
	run1End := run1Start.Add(6 * time.Second)
	run2Start := now.Add(-10 * time.Second)
	run2End := run2Start.Add(6 * time.Second)

	const (
		repoGarmID   = "22222222-2222-4222-8222-222222222222"
		controllerID = "11111111-1111-4111-8111-111111111111"
		poolID       = "33333333-3333-4333-8333-333333333333"
		row1ID       = "44444444-4444-4444-8444-444444444444"
		row2ID       = "44444444-4444-4444-8444-444444444445"
		ghRepoID     = int64(621)
		workflowID   = int64(622)
		run1ID       = int64(701)
		run2ID       = int64(702)
		job1ID       = int64(9007199254741001)
		job2ID       = int64(9007199254741002)
		agent1ID     = int64(81)
		agent2ID     = int64(82)
	)

	repoData := map[string]any{"id": ghRepoID, "full_name": "fixture/example"}
	run1 := map[string]any{
		"id": run1ID, "workflow_id": workflowID, "run_attempt": 1, "repository": repoData,
		"status": "completed", "conclusion": "success",
		"created_at": run1Start.Add(-time.Second), "run_started_at": run1Start,
	}
	run2 := map[string]any{
		"id": run2ID, "workflow_id": workflowID, "run_attempt": 1, "repository": repoData,
		"status": "completed", "conclusion": "success",
		"created_at": run2Start.Add(-time.Second), "run_started_at": run2Start,
	}

	ghServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/fixture/example":
			_ = json.NewEncoder(w).Encode(repoData)
		case "/repos/fixture/example/actions/runs":
			rows := []map[string]any{}
			if r.URL.Query().Get("status") == "" {
				rows = append(rows, run1, run2)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"workflow_runs": rows, "total_count": len(rows)})
		case fmt.Sprintf("/repos/fixture/example/actions/runs/%d/attempts/1", run1ID):
			_ = json.NewEncoder(w).Encode(run1)
		case fmt.Sprintf("/repos/fixture/example/actions/runs/%d/attempts/1/jobs", run1ID):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 1,
				"jobs": []map[string]any{{
					"id": job1ID, "run_id": run1ID, "run_attempt": 1,
					"status": "completed", "conclusion": "success",
					"runner_id": agent1ID, "runner_name": "runner-1",
					"started_at": run1Start, "completed_at": run1End,
				}},
			})
		case fmt.Sprintf("/repos/fixture/example/actions/runs/%d/attempts/1", run2ID):
			_ = json.NewEncoder(w).Encode(run2)
		case fmt.Sprintf("/repos/fixture/example/actions/runs/%d/attempts/1/jobs", run2ID):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 1,
				"jobs": []map[string]any{{
					"id": job2ID, "run_id": run2ID, "run_attempt": 1,
					"status": "completed", "conclusion": "success",
					"runner_id": agent2ID, "runner_name": "runner-2",
					"started_at": run2Start, "completed_at": run2End,
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghServer.Close()

	// Minimal GARM HTTPS fixture for managed DemandClient construction.
	garmServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/controller-info":
			_ = json.NewEncoder(w).Encode(map[string]any{"controller_id": controllerID})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer garmServer.Close()

	credDir := t.TempDir()
	if err := os.Chmod(credDir, 0700); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(credDir, "token")
	caFile := filepath.Join(credDir, "ca")
	if err := os.WriteFile(tokenFile, []byte("fixture-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ghServer.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	garmClient, err := garmapi.NewDemand(garmServer.URL, "fixture-token", garmServer.Client().Transport.(*http.Transport).TLSClientConfig, []string{"native-provider"}, []string{repoGarmID})
	if err != nil {
		t.Fatal(err)
	}

	ownerFP := (stockidentity.Facts{
		Pool: poolID, Repository: repoGarmID, Provider: "native-provider",
		Flavor: "small", Image: "prebuilt", OSType: "linux", OSArch: "amd64",
	}).Fingerprint()
	garmScope := garmapi.ManagedRunningRegistrationScope{
		SourceIdentity:       garmClient.SourceIdentity(),
		ControllerID:         controllerID,
		RepositoryID:         repoGarmID,
		PoolID:               poolID,
		ProviderName:         "native-provider",
		OwnershipFingerprint: ownerFP,
	}

	repo := demandrepair.Repository{GarmID: repoGarmID, Host: "github.example", Owner: "fixture", Name: "example"}
	demandCfg := demandobserver.Config{
		Enabled: true, GitHubEndpoint: ghServer.URL, GitHubAuthority: repo.Host,
		GitHubTokenFile: tokenFile, GitHubCAFile: caFile,
		Repositories: []demandrepair.Repository{repo}, CheckpointPath: filepath.Join(credDir, "unused"),
		InitialFrom: now.Add(-time.Hour), IntervalSeconds: 60, MaxBackoffSeconds: 60,
	}

	historyDir := testReviewDirectory(t)
	usageDir := testReviewDirectory(t)

	// Initialize reviewed history and qualified usage sidecar offline (reopen-only startup contract).
	hRoot, err := os.OpenRoot(historyDir)
	if err != nil {
		t.Fatal(err)
	}
	uRoot, err := os.OpenRoot(usageDir)
	if err != nil {
		hRoot.Close()
		t.Fatal(err)
	}
	seedHist, err := cihealth.OpenHistory(ctx, cihealth.HistoryInput{Enabled: true, Root: hRoot, Initialize: true})
	if err != nil {
		t.Fatal(err)
	}
	seedUsage, err := cihealth.OpenQualifiedUsageAttachments(ctx, cihealth.UsageAttachmentInput{
		Enabled: true, Root: uRoot, History: seedHist, Initialize: true,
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
	_ = uRoot.Close()
	_ = hRoot.Close()

	hDev, hIno := dirPin(t, historyDir)
	uDev, uIno := dirPin(t, usageDir)

	makeConfig := func(sourceID, snapSHA string, rev, cp int64) configuration {
		r, c := rev, cp
		return configuration{
			EnableCIHealth:           true,
			EnableCIHealthHistory:    true,
			EnableCIHealthUsage:      true,
			DemandObserverConfigFile: "fixture",
			Admin:                    &adminConfiguration{Listen: "127.0.0.1:0"},
			CIHealth: &ciHealthConfiguration{
				Repositories: []demandobserver.CIHealthRepositoryPin{{GarmID: repoGarmID, GitHubID: ghRepoID}},
				History: &ciHealthHistoryConfiguration{
					Directory: historyDir, Device: hDev, Inode: hIno,
					SnapshotSHA256: snapSHA, SourceID: sourceID,
					Workflows: []ciHealthHistoryScope{{RepositoryID: ghRepoID, WorkflowID: workflowID, Revision: &r, Checkpoint: &c}},
				},
				Usage: &ciHealthUsageConfiguration{Directory: usageDir, Device: uDev, Inode: uIno},
			},
		}
	}

	// Probe exact source ID without starting background workers.
	probeRuntime, err := buildCIHealth(makeConfig(strings.Repeat("a", 64), strings.Repeat("b", 64), 0, 0), &demandCfg)
	if err != nil {
		t.Fatal(err)
	}
	sourceID := probeRuntime.source.SourceID()
	probeRuntime.close()

	initSHA := fileSHA256(t, filepath.Join(historyDir, testHistorySnapshot))
	conf := makeConfig(sourceID, initSHA, 0, 0)

	// 1. Stock path (install == nil) MUST stay fail-closed even with a valid qualified sidecar on disk.
	stockRuntime, err := buildCIHealth(conf, &demandCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := attachConfiguredCIHistory(ctx, conf, stockRuntime); !errors.Is(err, errCIHealthConfiguration) ||
		gatewayStartupFailureMessage(err) != testUsageRefusal {
		t.Fatalf("stock startup accepted qualified sidecar without explicit installation: %v", err)
	}
	stockRuntime.close()

	// 2. Qualified install with usage flag OFF must fail closed.
	badConf := conf
	badConf.EnableCIHealthUsage = false
	badConf.CIHealth = &ciHealthConfiguration{
		Repositories: conf.CIHealth.Repositories,
		History:      conf.CIHealth.History,
	}
	badRuntime, err := buildCIHealth(badConf, &demandCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := attachConfiguredCIHistoryWithQualifiedUsage(ctx, badConf, badRuntime, &qualifiedUsageCustodyInstall{
		Scope: garmScope, GARM: garmClient,
	}); !errors.Is(err, errCIHealthConfiguration) {
		t.Fatalf("qualified install accepted with EnableCIHealthUsage=false: %v", err)
	}
	badRuntime.close()

	// 3. Real opt-in qualified startup succeeds and opens both timing history + qualified usage sidecar + worker.
	var workerResults atomic.Int32
	install := &qualifiedUsageCustodyInstall{
		Scope:    garmScope,
		GARM:     garmClient,
		OnResult: func(cihealth.UsageOmissionReason) { workerResults.Add(1) },
	}
	runtime, err := buildCIHealth(conf, &demandCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := attachConfiguredCIHistoryWithQualifiedUsage(ctx, conf, runtime, install); err != nil {
		runtime.close()
		t.Fatalf("qualified startup failed: %v", err)
	}

	// Verify off-critical-path submission fails closed for an unclosed producer (never panics or blocks).
	unclosed := &jobcounters.Producer{}
	job1Key := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: sourceID, RepositoryID: ghRepoID, WorkflowID: workflowID, RunID: run1ID, Attempt: 1}, JobID: job1ID}
	job2Key := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: sourceID, RepositoryID: ghRepoID, WorkflowID: workflowID, RunID: run2ID, Attempt: 1}, JobID: job2ID}
	if !runtime.submitCompletedUsage(ctx, unclosed, job1Key, row1ID, 1) {
		t.Fatal("qualified runtime did not accept off-critical-path submission")
	}
	waitDeadline := time.Now().Add(2 * time.Second)
	for workerResults.Load() < 1 && time.Now().Before(waitDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if workerResults.Load() != 1 {
		t.Fatal("bounded worker did not execute off-critical-path submission")
	}

	// First cycle persists both completed runs into the reviewed timing history.
	if !runtime.runCycle(ctx) {
		t.Fatal("initial timing cycle failed")
	}

	// Enroll repository scope and attach two verified records directly to the runtime's
	// opened qualified sidecar: Run 1 with measured CPU/RAM, Run 2 with measured ZERO CPU/RAM.
	store := runtime.activeUsage()
	if store == nil {
		t.Fatal("qualified usage sidecar not attached")
	}
	if err := store.SetEnrolled(ctx, cihealth.UsageAttachmentScope{Source: sourceID, RepositoryID: ghRepoID}, true); err != nil {
		t.Fatal(err)
	}
	attachVerified := func(job cihealth.JobKey, rowID string, agentID int64, start, end time.Time, uuid, gen, boot string, ticks uint64, cpu [3]uint64, ram [3]uint64) {
		t.Helper()
		asOf := end.Add(time.Second)
		inc := cihealth.StockRunnerIncarnation{
			PeerFingerprint: strings.Repeat("3", 64), Member: "member-a", Project: "default",
			InstanceName: "runner-" + rowID[len(rowID)-1:], UUID: uuid, Generation: gen,
			BootID: boot, ProcessStartTicks: ticks, StartedAt: start.Add(-time.Minute),
		}
		row := cihealth.StockRowEvidence{
			SourceIdentity: garmScope.SourceIdentity, ControllerID: controllerID,
			RepositoryID: repoGarmID, PoolID: poolID, RowID: rowID,
			ProviderName: garmScope.ProviderName, OwnershipFingerprint: ownerFP,
			AgentID: agentID, ObservedAt: asOf,
		}
		enrolled := cihealth.EnrolledRowScope{
			GitHubSource: sourceID, GitHubRepositoryID: ghRepoID,
			SourceIdentity: row.SourceIdentity, ControllerID: row.ControllerID,
			RepositoryID: row.RepositoryID, PoolID: row.PoolID,
			ProviderName: row.ProviderName, OwnershipFingerprint: row.OwnershipFingerprint,
		}
		execObs := cihealth.StockJobExecutionObservation{
			Job: job, RunnerAgentID: agentID, State: cihealth.StockJobObservedEnded,
			StartedAt: start, EndedAt: end, ObservedAt: asOf,
		}
		claim := cihealth.JobAttributionClaim{
			Job: job, Enrolled: enrolled, Execution: execObs, Row: row, Incarnation: inc,
			Origin: cihealth.VerifiedProviderOrigin{
				Row: row, Incarnation: inc,
				InstanceCreatedAt: inc.StartedAt.Add(-time.Second), AllocationObservedAt: inc.StartedAt,
			},
		}
		digest := strings.Repeat("4", 64)
		if agentID == agent2ID {
			digest = strings.Repeat("5", 64)
		}
		initial := cihealth.StockJobResourceBinding{
			Job: job, RunnerIncarnation: digest, RunnerAgentID: agentID,
			StockSourceID: row.SourceIdentity, StockInstanceUUID: row.RowID, StockPoolUUID: row.PoolID,
			Runtime: inc, ObservedAt: start.Add(-time.Second), State: cihealth.StockRunnerObservedRunning,
		}
		closing := initial
		closing.ObservedAt = asOf
		mid := start.Add(end.Sub(start) / 2)
		set := cihealth.VerifiedUsageSampleSet{
			Scope: cihealth.JobResourceScope{
				Job: job, RunnerIncarnation: digest, StartedAt: start, EndAt: end, AsOf: asOf, MaxGap: cihealth.MaxJobResourceGap,
			},
			Initial: &initial, Closing: &closing, Execution: &execObs,
			Samples: []cihealth.JobResourceSample{
				{Job: job, RunnerIncarnation: digest, At: start, CPUTimeNanos: cihealth.ResourceValue{Known: true, Value: cpu[0]}, RAMBytes: cihealth.ResourceValue{Known: true, Value: ram[0]}},
				{Job: job, RunnerIncarnation: digest, At: mid, CPUTimeNanos: cihealth.ResourceValue{Known: true, Value: cpu[1]}, RAMBytes: cihealth.ResourceValue{Known: true, Value: ram[1]}},
				{Job: job, RunnerIncarnation: digest, At: end, CPUTimeNanos: cihealth.ResourceValue{Known: true, Value: cpu[2]}, RAMBytes: cihealth.ResourceValue{Known: true, Value: ram[2]}},
			},
		}
		if err := store.Attach(ctx, claim, set); err != nil {
			t.Fatalf("attach job %d failed: %v", job.JobID, err)
		}
	}
	attachVerified(job1Key, row1ID, agent1ID, run1Start, run1End,
		"55555555-5555-4555-8555-555555555555", "66666666-6666-4666-8666-666666666666", "77777777-7777-4777-8777-777777777777", 100,
		[3]uint64{0, 3e9, 6e9}, [3]uint64{64 << 20, 128 << 20, 96 << 20})
	// Run 2: measured ZERO CPU and measured ZERO RAM must survive verbatim!
	attachVerified(job2Key, row2ID, agent2ID, run2Start, run2End,
		"55555555-5555-4555-8555-555555555556", "66666666-6666-4666-8666-666666666667", "77777777-7777-4777-8777-777777777777", 101,
		[3]uint64{0, 0, 0}, [3]uint64{0, 0, 0})

	// Second cycle publishes live timing WITH retained usage AND workflow history trends!
	time.Sleep(1100 * time.Millisecond) // next truncated second for monotonic cycle timestamp
	if !runtime.runCycle(ctx) {
		t.Fatal("second timing cycle with usage failed")
	}

	assertCIHealthAPI := func(t *testing.T, rt *ciHealthRuntime) {
		t.Helper()
		const token = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		budget := admission.Resources{CPU: 1, RAM: 1, Runners: 1}
		policy := admission.Config{
			Global: budget,
			Hosts:  map[string]admission.Host{"a": {Budget: budget, Mode: "enabled", ObservedAt: time.Now()}},
			Pools:  map[string]admission.Pool{"pool": {Budget: budget, Hosts: []string{"a"}}}, MaxObservationAge: time.Minute,
		}
		ledger, err := admission.OpenSQLite(filepath.Join(t.TempDir(), "admission.db"), policy)
		if err != nil {
			t.Fatal(err)
		}
		defer ledger.Close()
		h, err := adminview.New(ledger, token, nil, false)
		if err != nil || h.SetCIHealthSnapshot(rt.snapshot) != nil {
			t.Fatal("adminview setup failed", err)
		}

		// Legacy client without X-GARM-CI-Usage receives timing + workflow history without resource_usage.
		legacyReq := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/ci-health", nil)
		legacyReq.Header.Set("Authorization", "Bearer "+token)
		legacyResp := httptest.NewRecorder()
		h.ServeHTTP(legacyResp, legacyReq)
		if legacyResp.Code != http.StatusOK || strings.Contains(legacyResp.Body.String(), `"resource_usage"`) ||
			!strings.Contains(legacyResp.Body.String(), `"history":`) {
			t.Fatalf("legacy client response unexpected: %d %s", legacyResp.Code, legacyResp.Body.String())
		}

		// Current UI client with X-GARM-CI-Usage: leased-v1 receives exact per-job usage AND workflow history!
		req := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/ci-health", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-GARM-CI-Usage", "leased-v1")
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("CI Health API failed: %d %s", resp.Code, resp.Body.String())
		}
		var payload struct {
			State          string     `json:"state"`
			UsageExpiresAt *time.Time `json:"usage_expires_at"`
			History        *struct {
				Workflows []struct {
					Workflow string `json:"workflow_id"`
				} `json:"workflows"`
			} `json:"history"`
			Timing struct {
				Attempts []struct {
					Run  string `json:"run_id"`
					Jobs []struct {
						ID    string         `json:"id"`
						Usage *cihealth.Wire `json:"resource_usage"`
					} `json:"jobs"`
				} `json:"attempts"`
			} `json:"timing"`
		}
		if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode CI Health API response: %v\n%s", err, resp.Body.String())
		}
		if payload.State != "observed" || payload.UsageExpiresAt == nil || payload.History == nil || len(payload.History.Workflows) != 1 {
			t.Fatalf("missing workflow history or usage lease: %s", resp.Body.String())
		}
		byJob := map[string]*cihealth.Wire{}
		for _, a := range payload.Timing.Attempts {
			for _, j := range a.Jobs {
				byJob[j.ID] = j.Usage
			}
		}
		u1 := byJob[fmt.Sprintf("%d", job1ID)]
		if u1 == nil || u1.State != cihealth.VerifiedUsageVerified || u1.Measured == nil ||
			u1.Measured.CPU == nil || u1.Measured.CPU.AverageMilliCPU != "1000" || u1.Measured.CPU.CoveredNanoseconds != "6000000000" || !u1.Measured.CPU.Complete ||
			u1.Measured.RAM == nil || u1.Measured.RAM.MeanBytes != "109051904" || u1.Measured.RAM.SamplePeakBytes != fmt.Sprintf("%d", 128<<20) || u1.Measured.RAM.GaugeSamples != 3 || !u1.Measured.RAM.Complete ||
			u1.Measured.Disk.State != cihealth.VerifiedUsageUnavailable || u1.Measured.Disk.Reason != cihealth.UsageOmissionDiskUnmeasured {
			t.Fatalf("run 1 verified job usage wrong: wire=%+v cpu=%+v ram=%+v disk=%+v", u1, u1.Measured.CPU, u1.Measured.RAM, u1.Measured.Disk)
		}
		u2 := byJob[fmt.Sprintf("%d", job2ID)]
		if u2 == nil || u2.State != cihealth.VerifiedUsageVerified || u2.Measured == nil ||
			u2.Measured.CPU == nil || u2.Measured.CPU.AverageMilliCPU != "0" || u2.Measured.CPU.PeakMilliCPU != "0" || !u2.Measured.CPU.Complete ||
			u2.Measured.RAM == nil || u2.Measured.RAM.MeanBytes != "0" || u2.Measured.RAM.SamplePeakBytes != "0" || !u2.Measured.RAM.Complete {
			t.Fatalf("run 2 measured zero job usage lost: %+v", u2)
		}
	}

	assertCIHealthAPI(t, runtime)

	// 4. Restart survival: close runtime cleanly, reopen reviewed timing + qualified usage sidecar,
	//    and confirm both runs' exact job usage records survive restart and still serve alongside workflow history.
	runtime.close()
	if runtime.submitCompletedUsage(ctx, unclosed, job1Key, row1ID, 1) {
		t.Fatal("closed runtime accepted usage submission")
	}

	// Read committed revision after persistence to form the honest post-restart review pin.
	reopenRoot, err := os.OpenRoot(historyDir)
	if err != nil {
		t.Fatal(err)
	}
	inspectHist, err := cihealth.OpenHistory(ctx, cihealth.HistoryInput{Enabled: true, Root: reopenRoot})
	if err != nil {
		reopenRoot.Close()
		t.Fatal(err)
	}
	cur, err := inspectHist.Cursor(ctx, cihealth.HistoryScope{Source: sourceID, RepositoryID: ghRepoID, WorkflowID: workflowID})
	if err != nil {
		inspectHist.Close()
		reopenRoot.Close()
		t.Fatal(err)
	}
	_ = inspectHist.Close()
	_ = reopenRoot.Close()

	restartedSHA := fileSHA256(t, filepath.Join(historyDir, testHistorySnapshot))
	restartedConf := makeConfig(sourceID, restartedSHA, cur.Revision, cur.Checkpoint)
	restarted, err := buildCIHealth(restartedConf, &demandCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.close()
	if err := attachConfiguredCIHistoryWithQualifiedUsage(ctx, restartedConf, restarted, install); err != nil {
		t.Fatalf("restarted qualified startup failed: %v", err)
	}
	time.Sleep(1100 * time.Millisecond)
	if !restarted.runCycle(ctx) {
		t.Fatal("post-restart timing cycle failed")
	}
	assertCIHealthAPI(t, restarted)
}
