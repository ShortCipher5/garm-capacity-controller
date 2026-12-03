//go:build linux

package offlinestack

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func observeTerminal(t *testing.T, f *nativeBridgeFixture, repository, permit string, reopen func()) {
	t.Helper()
	ctx := context.Background()
	f.owner.mu.Lock()
	started := f.owner.start.ClaimedAt.Add(time.Nanosecond)
	f.owner.mu.Unlock()
	completed := time.Now().UTC()
	f.owner.mu.Lock()
	f.owner.journalAt = completed
	f.owner.mu.Unlock()
	// Exercise the exact production-shaped observer in this offline fixture;
	// the success case still covers legacy discovery and progressive history.
	strict := f.owner.mode == "journal-ack-lost"
	const workerCheckRunID int64 = 71 // intentionally distinct from Actions job 7
	var terminal, activePage atomic.Bool
	var membershipConflict atomic.Bool
	var reads atomic.Int32
	var block atomic.Bool
	entered := make(chan struct{}, 1)
	requestCanceled := make(chan struct{}, 1)
	var api string
	gh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if block.Load() {
			entered <- struct{}{}
			<-r.Context().Done()
			requestCanceled <- struct{}{}
			return
		}
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer github-fixture" {
			t.Error("unexpected GitHub auth/mutation")
			w.WriteHeader(401)
			return
		}
		status := "in_progress"
		if terminal.Load() {
			status = "completed"
		}
		switch r.URL.Path {
		case "/repos/example/disposable/actions/runs":
			json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "workflow_runs": []any{map[string]any{"id": 9, "repository": map[string]any{"full_name": "example/disposable"}}}})
		case "/repos/example/disposable/actions/runs/9/jobs":
			json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "jobs": []any{map[string]any{"id": 7, "run_id": 9, "status": status, "labels": []string{"linux"}}}})
		case "/repos/example/disposable/actions/runs/9", "/repos/example/disposable/actions/runs/9/attempts/1":
			if !strict {
				t.Error("legacy observer attempted an exact enrollment read")
			}
			if activePage.Load() {
				json.NewEncoder(w).Encode(map[string]any{"id": 9, "workflow_id": 11, "run_attempt": 1, "repository": map[string]any{"id": 22, "full_name": "example/disposable"}, "run_started_at": started, "status": "in_progress"})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"id": 9, "workflow_id": 11, "run_attempt": 1, "repository": map[string]any{"id": 22, "full_name": "example/disposable"},
				"run_started_at": started, "status": "completed", "conclusion": "success"})
		case "/repos/example/disposable/actions/runs/9/attempts/1/jobs":
			if !strict {
				t.Error("legacy observer attempted an exact jobs read")
			}
			if activePage.Load() {
				json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "jobs": []any{map[string]any{"id": 7, "run_id": 9, "run_attempt": 1, "runner_id": 123, "runner_name": "runner-test", "status": "in_progress", "started_at": started,
					"check_run_url": api + "/repos/example/disposable/check-runs/" + strconv.FormatInt(workerCheckRunID, 10)}}})
				return
			}
			runner := 123
			if membershipConflict.Load() {
				runner++
			}
			json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "jobs": []any{map[string]any{"id": 7, "run_id": 9, "runner_id": runner, "runner_name": "runner-test",
				"status": "completed", "conclusion": "success", "started_at": started, "completed_at": completed}}})
		case "/repos/example/disposable/actions/jobs/7":
			var conclusion, ended any
			if terminal.Load() {
				conclusion = "success"
				ended = completed
			}
			job := map[string]any{"id": 7, "run_id": 9, "runner_id": 123, "runner_name": "runner-test", "url": api + "/repos/example/disposable/actions/jobs/7",
				"run_url": api + "/repos/example/disposable/actions/runs/9", "status": status, "conclusion": conclusion, "started_at": started, "completed_at": ended}
			if !strict {
				job["run_attempt"] = 1
			} else if activePage.Load() {
				job["check_run_url"] = api + "/repos/example/disposable/check-runs/" + strconv.FormatInt(workerCheckRunID, 10)
			}
			json.NewEncoder(w).Encode(job)
		default:
			t.Error("unscoped GitHub path", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer gh.Close()
	api = gh.URL
	roots := x509.NewCertPool()
	roots.AddCert(gh.Certificate())
	repo := demandrepair.Repository{GarmID: repository, Host: "github.com", Owner: "example", Name: "disposable"}
	github, e := demandrepair.NewGitHub(gh.URL, "github.com", "fixture", func(context.Context, string) (string, error) { return "github-fixture", nil }, &tls.Config{RootCAs: roots}, []demandrepair.Repository{repo})
	if e != nil {
		t.Fatal(e)
	}
	defer github.Close()
	var enrollment map[string]int64
	if strict {
		enrollment = map[string]int64{repository: 22}
	}
	observer := func() *jobobserver.Service {
		s, e := jobobserver.New(jobobserver.Configuration{Store: f.s, GitHub: github, Repositories: []demandrepair.Repository{repo}, ExactRepositoryIDs: enrollment, Owners: []jobobserver.Owner{{Connection: f.config.Owner, Policy: f.config.Policy}}, Lookback: time.Hour, Interval: time.Second})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	if f.owner.mode == "success" {
		block.Store(true)
		runctx, cancel := context.WithCancel(ctx)
		defer cancel()
		done := make(chan error, 1)
		service := observer()
		go func() { done <- service.Run(runctx) }()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("observer did not reach real HTTP request")
		}
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal("observer did not return cancellation", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("observer did not join")
		}
		select {
		case <-requestCanceled:
		case <-time.After(5 * time.Second):
			t.Fatal("HTTP request context was not canceled")
		}
		block.Store(false)
		if _, err := f.s.LookupNativeRootFence(ctx, permit); err == nil {
			t.Fatal("canceled observation created receipt")
		}
		snapshot, err := f.s.Snapshot(ctx)
		if err != nil || snapshot.Allocated.Global.Runners != 1 {
			t.Fatal("canceled observation released charge", err)
		}
	}
	first, e := observer().Cycle(ctx)
	expectedActive := 1
	if strict {
		expectedActive = 0 // an active job is not an exact completion
	}
	if e != nil || first.JobsRecorded != expectedActive || first.RootFencesRecorded != 0 || first.Unresolved != 1 {
		t.Fatalf("positive progress discovery %+v %v", first, e)
	}
	reopen()
	var source *demandrepair.CIHealthSource
	var counter admission.NativeCounterRegistration
	var active admission.NativeCounterAssignment
	if strict {
		var err error
		source, err = demandrepair.NewCIHealthSource(github, []demandrepair.CIRepository{{Repository: repo, GitHubID: 22}})
		if err != nil {
			t.Fatal(err)
		}
		b, err := f.s.LookupNativeRunnerBinding(ctx, permit)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.OpenNativeCounterRegistration(ctx, permit, "same-name-replacement", source); err == nil {
			t.Fatal("replacement acquired original registration")
		}
		if _, err := f.s.OpenNativeCounterCheckRunRegistration(ctx, permit, b.ResourceID, source, 0); err == nil {
			t.Fatal("missing Check Run pin opened strict registration")
		}
		counter, err = f.s.OpenNativeCounterCheckRunRegistration(ctx, permit, b.ResourceID, source, workerCheckRunID)
		if err != nil {
			t.Fatal(err)
		}
		activePage.Store(true)
		key := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: source.SourceID(), RepositoryID: 22, WorkflowID: 11, RunID: 9, Attempt: 1}, JobID: 7}
		r, err := source.ReadActiveRunnerAssignment(ctx, repository, key)
		if err != nil {
			t.Fatal(err)
		}
		other, err := demandrepair.NewCIHealthSource(github, []demandrepair.CIRepository{{Repository: repo, GitHubID: 22}})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := r.Facts(other, repository); ok {
			t.Fatal("different source instance accepted receipt")
		}
		legacy, err := f.s.OpenNativeCounterRegistration(ctx, permit, b.ResourceID, source)
		if err != nil {
			t.Fatal(err)
		}
		legacyAssignment, ok := legacy.BindActive(r)
		if facts, current := legacyAssignment.Facts(); !ok || !current || facts.Job != key || facts.CheckRunID != 0 {
			t.Fatal("ordinary numeric registration changed", facts)
		}
		legacy.Revoke()
		if _, ok := counter.BindActive(r); ok {
			t.Fatal("unsealed numeric job receipt downgraded the Check Run registration")
		}

		// Synthetic pre-step Check Run input, authenticated through the actual
		// scoped GitHub reader and the original durable registration. This does
		// not stand in for an installed Worker or measurements.
		pinned, err := source.ReadActiveRunnerAssignmentForCheckRun(ctx, repository, demandrepair.ActiveRunnerCheckRunQuery{
			Attempt: key.Attempt, CheckRunID: workerCheckRunID, RunnerID: 123, RunnerName: "runner-test",
		})
		if err != nil {
			t.Fatal(err)
		}
		wrong, err := f.s.OpenNativeCounterCheckRunRegistration(ctx, permit, b.ResourceID, source, workerCheckRunID+1)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := wrong.BindActive(pinned); ok {
			t.Fatal("sealed receipt matched a different Check Run pin")
		}
		wrong.Revoke()
		active, ok = counter.BindActive(pinned)
		facts, current := active.Facts()
		if !ok || !current || facts.RunnerAgentID != 123 || facts.Job != key ||
			facts.CheckRunID != workerCheckRunID || !facts.AttachedAt.After(started) {
			t.Fatal("exact Check Run assignment missing or attached retroactively", facts)
		}
		if _, ok := counter.BindActive(r); ok {
			t.Fatal("strict active registration accepted later numeric downgrade")
		}
		activePage.Store(false)
		completed = time.Now().UTC()
		f.owner.mu.Lock()
		f.owner.journalAt = completed
		f.owner.mu.Unlock()
	}
	terminal.Store(true)
	next, e := observer().Cycle(ctx)
	if e != nil || next.JobsRecorded != 1 {
		t.Fatalf("durable job retry %+v %v", next, e)
	}
	if f.owner.mode == "journal-ack-lost" {
		if next.RootFencesRecorded != 0 || next.Unresolved != 1 {
			t.Fatal("missing journal reported fence", next)
		}
		if _, e = f.s.LookupNativeRootFence(ctx, permit); e == nil {
			t.Fatal("lost receipt persisted authority")
		}
		key := cihealth.JobKey{Attempt: cihealth.AttemptKey{
			Source: source.SourceID(), RepositoryID: 22, WorkflowID: 11, RunID: 9, Attempt: 1,
		}, JobID: 7}
		receipt, err := source.ReadExactJobCompletion(ctx, repository, demandrepair.ExactJobCompletionQuery{
			Job: key, RunnerID: 123, RunnerName: "runner-test",
		})
		if err != nil {
			t.Fatal(err)
		}
		current, err := f.s.JoinCounterCompletion(ctx, counter, receipt)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := current.Facts(); !ok {
			t.Fatal("missing exact completion join")
		}
		if _, ok := active.Facts(); ok {
			t.Fatal("active interval survived terminal join")
		}
		counter.Revoke()
		if _, ok := current.Facts(); ok {
			t.Fatal("completion survived registration revocation")
		}
		if _, err := f.s.JoinCounterCompletion(ctx, counter, receipt); err == nil {
			t.Fatal("revoked original registration rejoined")
		}
		reopen()
		// Retest retained historical evidence after restart with a new source
		// instance and a freshly issued receipt, not the old active handle.
		source, err = demandrepair.NewCIHealthSource(github, []demandrepair.CIRepository{{Repository: repo, GitHubID: 22}})
		if err != nil {
			t.Fatal(err)
		}
		receipt, err = source.ReadExactJobCompletion(ctx, repository, demandrepair.ExactJobCompletionQuery{Job: key, RunnerID: 123, RunnerName: "runner-test"})
		if err != nil {
			t.Fatal(err)
		}
		binding, err := f.s.LookupNativeRunnerBinding(ctx, permit)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.OpenNativeCounterRegistration(ctx, permit, binding.ResourceID, source); err == nil {
			t.Fatal("terminal record recreated active registration")
		}
		readCount := reads.Load()
		if _, err := f.s.ObserveCompletedRunner(ctx, permit, "replacement-resource", source, receipt); err == nil {
			t.Fatal("completion attached to replacement incarnation")
		}
		if _, err := f.s.ObserveCompletedRunner(ctx, permit, binding.ResourceID, source, demandrepair.ExactJobCompletion{}); err == nil {
			t.Fatal("durable terminal row acted as a fresh exact read")
		}
		leaseCtx, cancelLease := context.WithCancel(ctx)
		joined, err := f.s.ObserveCompletedRunner(leaseCtx, permit, binding.ResourceID, source, receipt)
		cancelLease()
		if err != nil || reads.Load() != readCount {
			t.Fatal("retained registration did not join without source calls", err)
		}
		if _, ok := joined.Facts(); ok {
			t.Fatal("canceled observation was still usable")
		}
		joined, err = f.s.ObserveCompletedRunner(ctx, permit, binding.ResourceID, source, receipt)
		got, ok := joined.Facts()
		if err != nil || !ok || got.Job != key || got.RunnerID != 123 || got.StockInstanceUUID != binding.Instance.ID {
			t.Fatal("wrong original registration after reopen", got, err)
		}
		membershipConflict.Store(true)
		conflict, err := observer().Cycle(ctx)
		if err != nil || conflict.JobsRecorded != 0 || conflict.RootFencesRecorded != 0 || conflict.Unresolved != 1 {
			t.Fatalf("durable completion overrode a conflicting exact recheck: %+v %v", conflict, err)
		}
		membershipConflict.Store(false)
		before := reads.Load()
		next, e = observer().Cycle(ctx)
		if e != nil || next.JobsRecorded != 0 || next.RootFencesRecorded != 1 || reads.Load() <= before {
			t.Fatalf("terminal restart did not reverify and retry the root receipt: %+v %v", next, e)
		}
	} else if next.RootFencesRecorded != 1 {
		t.Fatal("root receipt not durably correlated", next)
	}
	fence, e := f.s.LookupNativeRootFence(ctx, permit)
	if e != nil || fence.JobID != 7 || fence.Qualification != "local_network_closed_containment_unqualified" {
		t.Fatal("wrong historical fence", fence, e)
	}
	before := reads.Load()
	f.owner.mu.Lock()
	journals := f.owner.journalCalls
	f.owner.mu.Unlock()
	reopen()
	last, e := observer().Cycle(ctx)
	if e != nil || last.JobsRecorded != 0 || last.RootFencesRecorded != 0 || reads.Load() != before {
		t.Fatal("historical fence replay caused source operation", last, e)
	}
	f.owner.mu.Lock()
	if f.owner.journalCalls != journals {
		t.Error("historical journal retried as live authority")
	}
	f.owner.mu.Unlock()
	snapshot, e := f.s.Snapshot(ctx)
	if e != nil || snapshot.Allocated.Global.Runners != 1 {
		t.Fatal("terminal/root closure released capacity", e)
	}
}
