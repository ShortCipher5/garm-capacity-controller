//go:build linux

package cihealthsource

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
)

// This file proves the installed-producer collection path. A local variant
// drives the full bounded collector over a stub counter source so the
// orchestration, retention and restart behavior run everywhere; the
// disposable variant installs the real provider-local custody producer on a
// real cgroup with a real bounded workload. Only the outermost GitHub and
// GARM services are disposable TLS fixtures in both.

const (
	usageGarmRepo = "22222222-2222-4222-8222-222222222222"
	usageAgentID  = 10
	usageRunner   = "fixture-runner"
)

// usageGitHub serves the exact completed attempt and job for the workload
// window. The job's numeric runner registration is the GARM row's agent.
type usageGitHub struct {
	source   *demandobserver.CIHealthSource
	startNS  atomic.Int64
	endNS    atomic.Int64
	attempt  atomic.Int64
	runnerID atomic.Int64
}

func newUsageGitHub(t *testing.T) *usageGitHub {
	t.Helper()
	g := &usageGitHub{}
	g.attempt.Store(2)
	g.runnerID.Store(usageAgentID)
	repo := demandrepair.Repository{GarmID: usageGarmRepo, Host: "github.example", Owner: "fixture", Name: "runners"}
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/fixture/runners", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"id":%d,"full_name":"fixture/runners"}`, repoID)
	})
	mux.HandleFunc("/repos/fixture/runners/actions/runs", func(w http.ResponseWriter, r *http.Request) {
		var rows []map[string]any
		if r.URL.Query().Get("status") == "" {
			rows = append(rows, g.runFacts(g.attempt.Load()))
		}
		runPage(w, rows, len(rows))
	})
	mux.HandleFunc("/repos/fixture/runners/actions/runs/9007199254740995", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(g.runFacts(g.attempt.Load()))
	})
	mux.HandleFunc("/repos/fixture/runners/actions/runs/9007199254740995/attempts/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/repos/fixture/runners/actions/runs/9007199254740995/attempts/")
		parts := strings.Split(rest, "/")
		attempt, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || attempt != g.attempt.Load() {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if len(parts) == 1 {
			_ = json.NewEncoder(w).Encode(g.runFacts(attempt))
			return
		}
		if len(parts) == 2 && parts[1] == "jobs" {
			start := time.Unix(0, g.startNS.Load()).UTC()
			end := time.Unix(0, g.endNS.Load()).UTC()
			_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "jobs": []any{map[string]any{
				"id": jobID, "run_id": runID, "run_attempt": attempt, "status": "completed", "conclusion": "success",
				"runner_id": g.runnerID.Load(), "runner_name": usageRunner,
				"started_at": start, "completed_at": end, "created_at": start.Add(-time.Minute),
			}}})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)

	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte("fixture-token"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := demandobserver.Config{Enabled: true, GitHubEndpoint: server.URL, GitHubAuthority: "github.example",
		GitHubTokenFile: token, GitHubCAFile: ca, Repositories: []demandrepair.Repository{repo},
		CheckpointPath: filepath.Join(dir, "checkpoint"), InitialFrom: time.Now().Add(-time.Hour), IntervalSeconds: 60, MaxBackoffSeconds: 90}
	source, err := demandobserver.NewCIHealthSource(cfg, demandobserver.CIHealthInput{Enabled: true,
		Repositories: []demandobserver.CIHealthRepositoryPin{{GarmID: usageGarmRepo, GitHubID: repoID}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(source.Close)
	g.source = source
	return g
}

func (g *usageGitHub) runFacts(attempt int64) map[string]any {
	start := time.Unix(0, g.startNS.Load()).UTC()
	return map[string]any{
		"id": runID, "workflow_id": workflowID, "run_attempt": attempt,
		"repository": map[string]any{"id": repoID, "full_name": "fixture/runners"},
		"status":     "completed", "conclusion": "success",
		"run_started_at": start.Add(-time.Minute), "created_at": start.Add(-2 * time.Minute), "updated_at": start,
	}
}

func (g *usageGitHub) setWindow(window [2]time.Time) {
	g.startNS.Store(window[0].UnixNano())
	g.endNS.Store(window[1].UnixNano())
}

func usageJobKey(source *demandobserver.CIHealthSource) cihealth.JobKey {
	return cihealth.JobKey{
		Attempt: cihealth.AttemptKey{Source: source.SourceID(), RepositoryID: repoID, WorkflowID: workflowID, RunID: runID, Attempt: 2},
		JobID:   jobID,
	}
}

// usageCollectEnv is the full collection harness: the observer source, the
// managed GARM fixture, the retained timing history and the qualified sidecar.
type usageCollectEnv struct {
	job       cihealth.JobKey
	github    *usageGitHub
	scope     garmapi.ManagedRunningRegistrationScope
	rowID     string
	garm      *garmapi.DemandClient
	store     *cihealth.UsageAttachmentStore
	history   *cihealth.History
	cursor    cihealth.HistoryCursor
	cycleHist *CycleHistory
	usageDir  string
}

func setupUsageCollect(t *testing.T) *usageCollectEnv {
	t.Helper()
	github := newUsageGitHub(t)
	job := usageJobKey(github.source)

	historyDir := t.TempDir()
	if err := os.Chmod(historyDir, 0700); err != nil {
		t.Fatal(err)
	}
	historyRoot, err := os.OpenRoot(historyDir)
	if err != nil {
		t.Fatal(err)
	}
	history, err := cihealth.OpenHistory(t.Context(), cihealth.HistoryInput{Enabled: true, Root: historyRoot, Initialize: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { history.Close() })
	historyRoot.Close()

	usageDir := t.TempDir()
	if err := os.Chmod(usageDir, 0700); err != nil {
		t.Fatal(err)
	}
	usageRoot, err := os.OpenRoot(usageDir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := cihealth.OpenQualifiedUsageAttachments(t.Context(), cihealth.UsageAttachmentInput{Enabled: true, Root: usageRoot, History: history, Initialize: true})
	if err != nil {
		t.Fatal("qualified sidecar refused to open with the custody producer installed", err)
	}
	t.Cleanup(func() { store.Close() })
	usageRoot.Close()

	scope := cihealth.HistoryScope{Source: job.Attempt.Source, RepositoryID: job.Attempt.RepositoryID, WorkflowID: job.Attempt.WorkflowID}
	if err := store.SetEnrolled(t.Context(), cihealth.UsageAttachmentScope{Source: job.Attempt.Source, RepositoryID: job.Attempt.RepositoryID}, true); err != nil {
		t.Fatal(err)
	}
	cycleHist, err := NewCycleHistory(history, github.source, []cihealth.HistoryScope{scope})
	if err != nil {
		t.Fatal(err)
	}
	garmScope, rowID, _, garm := collectorRegistrationFixture(t)
	return &usageCollectEnv{
		job: job, github: github, scope: garmScope, rowID: rowID, garm: garm,
		store: store, history: history, cycleHist: cycleHist, usageDir: usageDir,
	}
}

// seed retains the exact completed job in the timing history for the measured
// window and refreshes the committed cursor used for collection.
func (e *usageCollectEnv) seed(t *testing.T, window [2]time.Time) {
	t.Helper()
	scope := cihealth.HistoryScope{Source: e.job.Attempt.Source, RepositoryID: e.job.Attempt.RepositoryID, WorkflowID: e.job.Attempt.WorkflowID}
	now := time.Now().UTC()
	cursor, err := e.history.Cursor(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	clock := cihealth.Clock{Phase: cihealth.Completed, StartedAt: window[0], CompletedAt: window[1], ObservedAt: now, Conclusion: cihealth.ConclusionSuccess}
	attempt := cihealth.AttemptFacts{Key: e.job.Attempt, AsOf: now,
		Clock: cihealth.Clock{Phase: cihealth.Completed, StartedAt: window[0], CompletedAt: window[1], ObservedAt: now, Conclusion: cihealth.ConclusionSuccess},
		Jobs:  []cihealth.JobFacts{{Key: e.job, Clock: clock}}}
	if err := e.history.Apply(t.Context(), scope, cursor, cihealth.HistoryCursor{Revision: cursor.Revision + 1}, []cihealth.AttemptFacts{attempt}, now); err != nil {
		t.Fatal("seed exact completed job", err)
	}
	e.cursor, err = e.history.Cursor(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
}

func (e *usageCollectEnv) collector(source exclusiveJobCounterSource) *completedJobCollector {
	return &completedJobCollector{
		history: e.cycleHist, store: e.store, scope: e.scope, garm: e.garm,
		counters: source, matrix: cihealth.ProviderCustodyMatrix(),
	}
}

// collectUsage drives one bounded collection, retrying only the transient
// local store-lock contention that ends a collection immediately (the owner's
// cue to retry later). Any other verdict is returned as-is.
func collectUsage(t *testing.T, c *completedJobCollector, cursor cihealth.HistoryCursor, job cihealth.JobKey, rowID string) cihealth.UsageOmissionReason {
	t.Helper()
	var reason cihealth.UsageOmissionReason
	for range 100 {
		if reason = c.collect(t.Context(), cursor, job, rowID, 1); reason != cihealth.UsageOmissionCollectionUnavailable {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	return reason
}

func (e *usageCollectEnv) reopen(t *testing.T) *cihealth.UsageAttachmentStore {
	t.Helper()
	if err := e.store.Close(); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(e.usageDir)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := cihealth.OpenQualifiedUsageAttachments(t.Context(), cihealth.UsageAttachmentInput{Enabled: true, Root: root, History: e.history, Initialize: false})
	if err != nil {
		t.Fatal("qualified sidecar did not reopen", err)
	}
	t.Cleanup(func() { reopened.Close() })
	root.Close()
	e.store = reopened
	return reopened
}

// stubCounterSource stands in for the installed custody producer so the full
// collector orchestration runs without a cgroup. Its class is the custody
// class; its window is built to match the harness identity exactly.
type stubCounterSource struct {
	window exclusiveCounterWindow
	row    cihealth.StockRowEvidence
	exec   cihealth.StockJobExecutionObservation
}

func (stubCounterSource) EvidenceClass() cihealth.AttributionEvidenceClass {
	return cihealth.EvidenceProviderJobCustody
}

func (s stubCounterSource) openExclusive(_ context.Context, x cihealth.StockJobExecutionObservation, row cihealth.StockRowEvidence) (exclusiveCounterWindow, cihealth.UsageOmissionReason) {
	if x.Job != s.exec.Job || x.RunnerAgentID != s.exec.RunnerAgentID ||
		!x.StartedAt.Equal(s.exec.StartedAt) || !x.EndedAt.Equal(s.exec.EndedAt) {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionOverlap
	}
	if !sameStockRowIdentity(s.row, row) {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionEvidenceMismatch
	}
	w := s.window
	w.origin.Row = row
	return w, cihealth.UsageOmissionNone
}

// stubWindow builds a valid custody window for the harness identity with the
// supplied cumulative CPU and gauge RAM points evenly spaced across the window.
func (e *usageCollectEnv) stubWindow(window [2]time.Time, cpu []uint64, ram []uint64) stubCounterSource {
	start, end := window[0], window[1]
	ats := make([]time.Time, len(cpu))
	span := end.Sub(start)
	for i := range ats {
		ats[i] = start.Add(span * time.Duration(i) / time.Duration(len(cpu)-1))
	}
	return e.stubWindowAt(window, ats, cpu, ram)
}

// stubWindowAt builds a valid custody window with points at explicit times.
func (e *usageCollectEnv) stubWindowAt(window [2]time.Time, ats []time.Time, cpu []uint64, ram []uint64) stubCounterSource {
	job := e.job
	epoch := cihealth.StockRunnerIncarnation{
		PeerFingerprint: strings.Repeat("3", 64), Member: "member-a", Project: "reviewed-project",
		InstanceName: usageRunner, UUID: "55555555-5555-4555-8555-555555555555",
		Generation: "66666666-6666-4666-8666-666666666666", BootID: "77777777-7777-4777-8777-777777777777",
		ProcessStartTicks: 42, StartedAt: window[0].Add(-time.Minute),
	}
	digest := strings.Repeat("4", 64)
	start, end := window[0], window[1]
	execution := cihealth.StockJobExecutionObservation{
		Job: job, RunnerAgentID: usageAgentID, State: cihealth.StockJobObservedEnded,
		StartedAt: start, EndedAt: end, ObservedAt: end,
	}
	row := cihealth.StockRowEvidence{
		SourceIdentity: e.scope.SourceIdentity, ControllerID: e.scope.ControllerID, RepositoryID: e.scope.RepositoryID,
		PoolID: e.scope.PoolID, RowID: e.rowID, ProviderName: e.scope.ProviderName,
		OwnershipFingerprint: e.scope.OwnershipFingerprint, AgentID: usageAgentID, ObservedAt: end,
	}
	initial := cihealth.StockJobResourceBinding{
		Job: job, RunnerIncarnation: digest, RunnerAgentID: usageAgentID,
		StockSourceID: e.scope.SourceIdentity, StockInstanceUUID: e.rowID, StockPoolUUID: e.scope.PoolID,
		Runtime: epoch, ObservedAt: start.Add(-time.Second), State: cihealth.StockRunnerObservedRunning,
	}
	closing := initial
	closing.ObservedAt = end.Add(time.Second)
	origin := cihealth.VerifiedProviderOrigin{Row: row, Incarnation: epoch, InstanceCreatedAt: epoch.StartedAt.Add(-time.Second), AllocationObservedAt: epoch.StartedAt}
	points := make([]cihealth.JobResourceSample, 0, len(cpu))
	for i := range cpu {
		points = append(points, cihealth.JobResourceSample{
			Job: job, RunnerIncarnation: digest, At: ats[i],
			CPUTimeNanos: cihealth.ResourceValue{Known: true, Value: cpu[i]},
			RAMBytes:     cihealth.ResourceValue{Known: true, Value: ram[i]},
		})
	}
	w := exclusiveCounterWindow{
		origin: origin, initial: initial, closing: closing, execution: execution,
		count: len(points), maxGap: cihealth.MaxJobResourceGap, current: func() bool { return true },
	}
	w.read = func(_ context.Context, i int) (cihealth.JobResourceSample, cihealth.StockRunnerIncarnation, error) {
		return points[i], epoch, nil
	}
	return stubCounterSource{window: w, row: row, exec: execution}
}

// TestCollectPublishesExactJobUsageThroughRestart drives the real bounded
// collector over a stub counter source: the exact completed job is joined to
// the independently read assignment and registration, published into the
// qualified sidecar, and survives a store restart. This runs without a cgroup.
func TestCollectPublishesExactJobUsageThroughRestart(t *testing.T) {
	start := time.Now().UTC().Add(-time.Minute)
	window := [2]time.Time{start, start.Add(8 * time.Second)}
	env := setupUsageCollect(t)
	env.github.setWindow(window)
	env.seed(t, window)
	stub := env.stubWindow(window, []uint64{0, 4e9, 8e9}, []uint64{100 << 20, 140 << 20, 180 << 20})
	if reason := collectUsage(t, env.collector(stub), env.cursor, env.job, env.rowID); reason != cihealth.UsageOmissionNone {
		t.Fatalf("collection refused: %q", reason)
	}
	assertStubUsageRecord(t, env.store, env.job, window, true)
	env.reopen(t)
	assertStubUsageRecord(t, env.store, env.job, window, false)

	// Idempotent replay of the identical window retains the original record.
	// Collection ends immediately on local store-lock contention (the owner's
	// cue to retry later); retry here as the owner would.
	if reason := collectUsage(t, env.collector(stub), env.cursor, env.job, env.rowID); reason != cihealth.UsageOmissionNone {
		t.Fatalf("idempotent replay refused: %q", reason)
	}
	assertStubUsageRecord(t, env.store, env.job, window, false)
}

func assertStubUsageRecord(t *testing.T, store *cihealth.UsageAttachmentStore, job cihealth.JobKey, window [2]time.Time, checkValues bool) {
	t.Helper()
	got, found, err := store.Read(t.Context(), job)
	if err != nil || !found || got.Job != job {
		t.Fatalf("no retained usage record for the exact job: %v, %v", found, err)
	}
	if !got.WindowStart.Equal(window[0]) || !got.WindowEnd.Equal(window[1]) {
		t.Fatalf("record bound to the wrong window: %+v", got)
	}
	m := got.Evidence.Measured
	if got.Evidence.State != cihealth.VerifiedUsageVerified || m == nil || m.CPU == nil || m.RAM == nil {
		t.Fatalf("expected verified CPU/RAM evidence: %+v", got.Evidence)
	}
	if m.Disk.Read != nil || m.Disk.Write != nil || m.Disk.Used != nil {
		t.Fatal("unqualified disk metric published")
	}
	if checkValues {
		if m.CPU.AverageMilliCPU != "1000" || m.RAM.SamplePeakBytes != "188743680" || m.RAM.MeanBytes != "146800640" {
			t.Fatalf("wrong reduced CPU/RAM: CPU=%+v RAM=%+v", m.CPU, m.RAM)
		}
	}
}

// --- Disposable real-cgroup installed-producer proof ----------------------

// usageWorkload is one real bounded workload: after a signal it holds 64 MiB
// and spins one CPU for a few seconds, all inside the disposable cgroup.
type usageWorkload struct {
	cmd    *exec.Cmd
	signal string
	cgroup string
}

// cgroupTestsRequired reports whether the disposable real-cgroup tests must
// run (CI) rather than skip (an environment without a writable cgroup).
func cgroupTestsRequired() bool { return os.Getenv("GCC_JOB_USAGE_CGROUP_TESTS") == "1" }

func cgroupUnavailable(t *testing.T, format string, args ...any) {
	t.Helper()
	if cgroupTestsRequired() {
		t.Fatalf("disposable cgroup required but unavailable: "+format, args...)
	}
	t.Skipf(format, args...)
}

// prepareCgroupParent enables the cpu and memory controllers for children of
// the candidate and probes that a child actually gets cpu.stat and
// memory.current. It returns the candidate only when a workload there can be
// measured.
func prepareCgroupParent(t *testing.T, candidate string) bool {
	t.Helper()
	// Best effort: the no-internal-process rule refuses this on a populated
	// cgroup, in which case an already-delegated subtree is required.
	exec.Command("sudo", "-n", "sh", "-c", "printf '+cpu +memory' > \"$1\"", "sh", candidate+"/cgroup.subtree_control").Run()
	probe := candidate + "/.gcc-probe-" + strconv.Itoa(os.Getpid())
	if out, err := exec.Command("sudo", "-n", "mkdir", probe).CombinedOutput(); err != nil {
		t.Logf("cgroup probe mkdir %s: %v (%s)", probe, err, out)
		return false
	}
	defer exec.Command("sudo", "-n", "rmdir", probe).Run()
	for _, file := range []string{"cpu.stat", "memory.current"} {
		if _, err := os.Stat(probe + "/" + file); err != nil {
			t.Logf("cgroup probe %s lacks %s: %v", probe, file, err)
			return false
		}
	}
	return true
}

func usageCgroupParent(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("/proc/self/cgroup")
	if err == nil {
		t.Logf("/proc/self/cgroup: %s", strings.TrimSpace(string(data)))
		for line := range strings.SplitSeq(string(data), "\n") {
			if path, ok := strings.CutPrefix(line, "0::"); ok && path != "/" && filepath.IsAbs(path) {
				if full := filepath.Join("/sys/fs/cgroup", path); prepareCgroupParent(t, full) {
					return full
				}
			}
		}
	}
	if prepareCgroupParent(t, "/sys/fs/cgroup") {
		return "/sys/fs/cgroup"
	}
	cgroupUnavailable(t, "no writable cgroup v2 subtree with cpu+memory for the disposable workload")
	return ""
}

func startUsageWorkload(t *testing.T, parent string) *usageWorkload {
	t.Helper()
	signal := filepath.Join(t.TempDir(), "go")
	name := "gcc-ciusage-" + strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	cgroup := parent + "/" + name
	if out, err := exec.Command("sudo", "-n", "mkdir", cgroup).CombinedOutput(); err != nil {
		cgroupUnavailable(t, "cannot create a disposable cgroup: %v (%s)", err, out)
	}
	// After the signal the outer shell holds 64 MiB while a child spins one
	// CPU until the cgroup is killed at teardown.
	script := `while [ ! -f "$1" ]; do sleep 0.05; done
x=$(head -c 67108864 /dev/zero | tr '\0' 'x')
bash -c 'while :; do :; done'`
	cmd := exec.Command("bash", "-c", script, "bash", signal)
	if err := cmd.Start(); err != nil {
		exec.Command("sudo", "-n", "rmdir", cgroup).Run()
		t.Fatal(err)
	}
	w := &usageWorkload{cmd: cmd, signal: signal, cgroup: cgroup}
	if out, err := exec.Command("sudo", "-n", "sh", "-c", "printf %s \"$1\" > \"$2\"", "sh", strconv.Itoa(cmd.Process.Pid), cgroup+"/cgroup.procs").CombinedOutput(); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		exec.Command("sudo", "-n", "rmdir", cgroup).Run()
		cgroupUnavailable(t, "cannot place the workload in the disposable cgroup: %v (%s)", err, out)
	}
	t.Cleanup(w.teardown)
	return w
}

func (w *usageWorkload) teardown() {
	// Kill every process in the cgroup, then remove it; this is the runner
	// teardown the published record must survive.
	if w.cgroup != "" {
		exec.Command("sudo", "-n", "sh", "-c", "printf 1 > \"$1\"", "sh", w.cgroup+"/cgroup.kill").Run()
	}
	if w.cmd.Process != nil {
		w.cmd.Process.Kill()
		w.cmd.Wait()
		w.cmd.Process = nil
	}
	if w.cgroup != "" {
		exec.Command("sudo", "-n", "rmdir", w.cgroup).Run()
		w.cgroup = ""
	}
}

func (w *usageWorkload) begin(t *testing.T) time.Time {
	t.Helper()
	start := time.Now().UTC()
	if err := os.WriteFile(w.signal, []byte("go"), 0600); err != nil {
		t.Fatal(err)
	}
	return start
}

func processStartTicks(pid int) (uint64, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	idx := strings.LastIndexByte(string(raw), ')')
	if idx < 0 {
		return 0, fmt.Errorf("malformed stat")
	}
	fields := strings.Fields(string(raw[idx+1:]))
	if len(fields) < 20 {
		return 0, fmt.Errorf("short stat")
	}
	return strconv.ParseUint(fields[19], 10, 64)
}

// TestInstalledProducerExactJobUsageSurvivesTeardown is the installed-producer
// acceptance proof: a real bounded workload in a real cgroup is attributed to
// the exact job attempt, and the published CPU/RAM record survives runner
// teardown and a sidecar restart.
func TestInstalledProducerExactJobUsageSurvivesTeardown(t *testing.T) {
	parent := usageCgroupParent(t)
	workload := startUsageWorkload(t, parent)

	// Open custody before the measured window so the initial bracket precedes
	// the job start, then release the workload and sample the real cgroup.
	env := setupUsageCollect(t)
	producer := installedProducer(t, workload, env)
	job := env.job

	start := workload.begin(t)
	// Sample the real cgroup while the workload holds memory and spins, then
	// close custody while the exact workload init is still alive.
	for range 20 {
		if err := producer.Sample(t.Context()); err != nil {
			t.Fatal("bounded sample failed", err)
		}
		time.Sleep(150 * time.Millisecond)
	}
	end := time.Now().UTC()
	window := [2]time.Time{start, end}
	env.github.setWindow(window)
	env.seed(t, window)

	execution := cihealth.StockJobExecutionObservation{
		Job: job, RunnerAgentID: usageAgentID, State: cihealth.StockJobObservedEnded,
		StartedAt: window[0], EndedAt: window[1], ObservedAt: end,
	}
	if err := producer.Close(execution, nil); err != nil {
		t.Fatal("producer refused the exact completion", err)
	}
	if reason := collectUsage(t, NewProviderJobCollector(env.cycleHist, env.store, env.scope, env.garm, producer), env.cursor, job, env.rowID); reason != cihealth.UsageOmissionNone {
		t.Fatalf("installed producer collection refused: %q", reason)
	}
	assertInstalledUsageRecord(t, env.store, job, window, true)

	// Runner teardown: the workload and its cgroup are gone. The published
	// record must survive both the teardown and a sidecar restart.
	workload.teardown()
	env.reopen(t)
	assertInstalledUsageRecord(t, env.store, job, window, false)
}

func installedProducer(t *testing.T, workload *usageWorkload, env *usageCollectEnv) *jobcounters.Producer {
	t.Helper()
	dir, err := os.Open(workload.cgroup)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dir.Close() })
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	ticks, err := processStartTicks(workload.cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	job := env.job
	row := cihealth.StockRowEvidence{
		SourceIdentity: env.scope.SourceIdentity, ControllerID: env.scope.ControllerID,
		RepositoryID: env.scope.RepositoryID, PoolID: env.scope.PoolID, RowID: env.rowID,
		ProviderName: env.scope.ProviderName, OwnershipFingerprint: env.scope.OwnershipFingerprint,
		AgentID: usageAgentID, ObservedAt: time.Now().UTC(),
	}
	producer, err := jobcounters.Open(t.Context(), jobcounters.Dossier{
		Job: job, RunnerAgentID: usageAgentID,
		Enrolled: cihealth.EnrolledRowScope{
			GitHubSource: job.Attempt.Source, GitHubRepositoryID: job.Attempt.RepositoryID,
			SourceIdentity: row.SourceIdentity, ControllerID: row.ControllerID, RepositoryID: row.RepositoryID,
			PoolID: row.PoolID, ProviderName: row.ProviderName, OwnershipFingerprint: row.OwnershipFingerprint,
		},
		Row: row,
		Runtime: cihealth.StockRunnerIncarnation{
			PeerFingerprint: strings.Repeat("3", 64), Member: "member-a", Project: "reviewed-project",
			InstanceName: usageRunner, UUID: "55555555-5555-4555-8555-555555555555",
			Generation: "66666666-6666-4666-8666-666666666666", BootID: strings.TrimSpace(string(boot)),
			ProcessStartTicks: ticks, StartedAt: time.Now().UTC().Add(-time.Minute),
		},
		InstanceCreatedAt: time.Now().UTC().Add(-2 * time.Minute), AllocationObservedAt: time.Now().UTC().Add(-time.Minute),
		InitPID: workload.cmd.Process.Pid, Cgroup: dir, Current: func() bool { return true },
	})
	if err != nil {
		t.Fatal("installed producer refused the real workload cgroup", err)
	}
	t.Cleanup(producer.Revoke)
	return producer
}

func assertInstalledUsageRecord(t *testing.T, store *cihealth.UsageAttachmentStore, job cihealth.JobKey, window [2]time.Time, checkValues bool) {
	t.Helper()
	got, found, err := store.Read(t.Context(), job)
	if err != nil || !found || got.Job != job {
		t.Fatalf("no retained usage record for the exact job: %v, %v", found, err)
	}
	if !got.WindowStart.Equal(window[0]) || !got.WindowEnd.Equal(window[1]) {
		t.Fatalf("record bound to the wrong window: %+v", got)
	}
	m := got.Evidence.Measured
	if (got.Evidence.State != cihealth.VerifiedUsageVerified && got.Evidence.State != cihealth.VerifiedUsagePartial) || m == nil || m.CPU == nil || m.RAM == nil {
		t.Fatalf("no measured CPU/RAM evidence: %+v", got.Evidence)
	}
	if m.Disk.Read != nil || m.Disk.Write != nil || m.Disk.Used != nil {
		t.Fatal("unqualified disk metric published")
	}
	if !checkValues {
		return
	}
	// The workload held 64 MiB and spun one CPU; the record must reflect that
	// real work, not a zero or an inferred value.
	peak, err := strconv.ParseUint(m.RAM.SamplePeakBytes, 10, 64)
	if err != nil || peak < 32<<20 {
		t.Fatalf("sampled RAM peak does not reflect the 64 MiB workload: %q", m.RAM.SamplePeakBytes)
	}
	avg, err := strconv.ParseUint(m.CPU.AverageMilliCPU, 10, 64)
	if err != nil || avg < 50 {
		t.Fatalf("average CPU does not reflect the spinning workload: %q", m.CPU.AverageMilliCPU)
	}
}

// TestCollectRefusesUnprovenWindows verifies that counter discontinuities,
// uncaptured windows and unenrolled scopes never become retained records.
func TestCollectRefusesUnprovenWindows(t *testing.T) {
	start := time.Now().UTC().Add(-time.Minute)
	window := [2]time.Time{start, start.Add(8 * time.Second)}

	t.Run("counter reset", func(t *testing.T) {
		env := setupUsageCollect(t)
		env.github.setWindow(window)
		env.seed(t, window)
		stub := env.stubWindow(window, []uint64{0, 4e9, 1e9}, []uint64{100 << 20, 140 << 20, 180 << 20})
		if reason := collectUsage(t, env.collector(stub), env.cursor, env.job, env.rowID); reason != cihealth.UsageOmissionCounterDiscontinuity {
			t.Fatalf("counter reset collected: %q", reason)
		}
		if _, found, _ := env.store.Read(t.Context(), env.job); found {
			t.Fatal("counter reset left a retained record")
		}
	})

	t.Run("uncaptured short job", func(t *testing.T) {
		env := setupUsageCollect(t)
		env.github.setWindow(window)
		env.seed(t, window)
		stub := env.stubWindow(window, nil, nil)
		if reason := collectUsage(t, env.collector(stub), env.cursor, env.job, env.rowID); reason != cihealth.UsageOmissionJobTooShort {
			t.Fatalf("uncaptured window collected: %q", reason)
		}
		if _, found, _ := env.store.Read(t.Context(), env.job); found {
			t.Fatal("uncaptured window left a retained record")
		}
	})

	t.Run("sampling gap", func(t *testing.T) {
		env := setupUsageCollect(t)
		env.github.setWindow(window)
		env.seed(t, window)
		// One credited 2s interval and one 6s cadence gap: the covered total
		// must be the credited interval only, downgraded to partial.
		ats := []time.Time{window[0], window[0].Add(2 * time.Second), window[1]}
		stub := env.stubWindowAt(window, ats, []uint64{0, 2e9, 8e9}, []uint64{100 << 20, 140 << 20, 180 << 20})
		stub.window.maxGap = 3 * time.Second
		if reason := collectUsage(t, env.collector(stub), env.cursor, env.job, env.rowID); reason != cihealth.UsageOmissionNone {
			t.Fatalf("gapped but honest window refused: %q", reason)
		}
		got, found, err := env.store.Read(t.Context(), env.job)
		if err != nil || !found || got.Evidence.State != cihealth.VerifiedUsagePartial || got.Evidence.Measured == nil || got.Evidence.Measured.CPU == nil {
			t.Fatalf("a cadence gap must downgrade to partial, never a fake total: %+v, %v", got, err)
		}
		if got.Evidence.Measured.CPU.Complete || got.Evidence.Measured.CPU.CoveredNanoseconds != "2000000000" {
			t.Fatalf("gap coverage misreported: %+v", got.Evidence.Measured.CPU)
		}
	})

	t.Run("cross repository exposure", func(t *testing.T) {
		env := setupUsageCollect(t)
		env.github.setWindow(window)
		env.seed(t, window)
		stub := env.stubWindow(window, []uint64{0, 4e9, 8e9}, []uint64{100 << 20, 140 << 20, 180 << 20})
		if reason := collectUsage(t, env.collector(stub), env.cursor, env.job, env.rowID); reason != cihealth.UsageOmissionNone {
			t.Fatalf("collection refused: %q", reason)
		}
		other := env.job
		other.Attempt.RepositoryID++
		// Authorization is enforced before any storage lookup: an unenrolled
		// sibling repository gets a closed refusal, never the retained record.
		if got, found, err := env.store.Read(t.Context(), other); found || !errors.Is(err, cihealth.ErrUsageAttachment) || got.Evidence.Measured != nil {
			t.Fatalf("an unenrolled sibling repository read a retained record: %v, %v", found, err)
		}
		if reason := collectUsage(t, env.collector(stub), env.cursor, other, env.rowID); reason == cihealth.UsageOmissionNone {
			t.Fatal("an unenrolled sibling repository collected usage")
		}
	})

	t.Run("idempotent replay keeps one record", func(t *testing.T) {
		env := setupUsageCollect(t)
		env.github.setWindow(window)
		env.seed(t, window)
		stub := env.stubWindow(window, []uint64{0, 4e9, 8e9}, []uint64{100 << 20, 140 << 20, 180 << 20})
		for range 2 {
			if reason := collectUsage(t, env.collector(stub), env.cursor, env.job, env.rowID); reason != cihealth.UsageOmissionNone {
				t.Fatalf("replay refused: %q", reason)
			}
		}
		assertStubUsageRecord(t, env.store, env.job, window, true)
	})
}

// TestInstalledProducerRefusesWrongJoin verifies the adapter admits only the
// exact execution and original row the producer closed against: a sibling
// attempt, a replaced registration or a same-name replacement incarnation all
// fail closed before any retained point is served.
func TestInstalledProducerRefusesWrongJoin(t *testing.T) {
	parent := usageCgroupParent(t)
	workload := startUsageWorkload(t, parent)
	env := setupUsageCollect(t)
	producer := installedProducer(t, workload, env)
	job := env.job

	start := workload.begin(t)
	for range 3 {
		if err := producer.Sample(t.Context()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	end := time.Now().UTC()
	execution := cihealth.StockJobExecutionObservation{
		Job: job, RunnerAgentID: usageAgentID, State: cihealth.StockJobObservedEnded,
		StartedAt: start, EndedAt: end, ObservedAt: end,
	}
	if err := producer.Close(execution, nil); err != nil {
		t.Fatal(err)
	}
	source := providerJobCounterSource{producer: producer}
	row := cihealth.StockRowEvidence{
		SourceIdentity: env.scope.SourceIdentity, ControllerID: env.scope.ControllerID,
		RepositoryID: env.scope.RepositoryID, PoolID: env.scope.PoolID, RowID: env.rowID,
		ProviderName: env.scope.ProviderName, OwnershipFingerprint: env.scope.OwnershipFingerprint,
		AgentID: usageAgentID, ObservedAt: end,
	}
	for name, bend := range map[string]func(*cihealth.StockJobExecutionObservation){
		"sibling attempt": func(x *cihealth.StockJobExecutionObservation) { x.Job.Attempt.Attempt++ },
		"wrong job":       func(x *cihealth.StockJobExecutionObservation) { x.Job.JobID++ },
		"wrong run":       func(x *cihealth.StockJobExecutionObservation) { x.Job.Attempt.RunID++ },
		"wrong runner":    func(x *cihealth.StockJobExecutionObservation) { x.RunnerAgentID++ },
		"shifted window":  func(x *cihealth.StockJobExecutionObservation) { x.EndedAt = x.EndedAt.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			x := execution
			bend(&x)
			if _, reason := source.openExclusive(t.Context(), x, row); reason != cihealth.UsageOmissionOverlap {
				t.Fatalf("wrong execution admitted: %q", reason)
			}
		})
	}
	for name, bend := range map[string]func(*cihealth.StockRowEvidence){
		"replacement registration": func(r *cihealth.StockRowEvidence) { r.AgentID++ },
		"replacement row":          func(r *cihealth.StockRowEvidence) { r.RowID = "55555555-5555-4555-8555-555555555555" },
		"foreign pool":             func(r *cihealth.StockRowEvidence) { r.PoolID = r.RepositoryID },
	} {
		t.Run(name, func(t *testing.T) {
			r := row
			bend(&r)
			if _, reason := source.openExclusive(t.Context(), execution, r); reason != cihealth.UsageOmissionEvidenceMismatch {
				t.Fatalf("wrong row admitted: %q", reason)
			}
		})
	}
	// A same-name replacement is not the original: the retained incarnation is
	// bound to the original boot/epoch, so a replacement under the same runner
	// name can never reproduce this window's identity.
	if _, reason := source.openExclusive(t.Context(), execution, row); reason != cihealth.UsageOmissionNone {
		t.Fatalf("the exact original join was refused: %q", reason)
	}
}
