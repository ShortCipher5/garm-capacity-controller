//go:build linux

package nativecontroller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestLifecycleObserverWithoutUsageRecordsExactOriginalAndDoesNotBypassDrain(t *testing.T) {
	ctx := t.Context()
	f, owner, source := setupGuardedCreateFixtureWithBudget(t, "", 10*time.Second)
	original, err := f.c.ExecuteGuardedOriginal(ctx, f.plan, f.host, f.auth, f.digest, source)
	if err != nil {
		t.Fatal(err)
	}
	handle := original.Handle.Handle.String()
	if _, err := f.c.RetireFenced(ctx, f.auth, handle); !errors.Is(err, admission.ErrRunnerNotDrained) {
		t.Fatalf("unobserved original should not drain: %v", err)
	}
	start := original.Physical.RecordedAt.Add(time.Nanosecond)
	end := start.Add(time.Nanosecond)
	const path = "/repos/example/disposable/actions"
	var endpoint string
	var reads atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer lifecycle-fixture" {
			t.Error("untrusted lifecycle read")
			w.WriteHeader(403)
			return
		}
		reads.Add(1)
		job := map[string]any{"id": 501, "run_id": 88, "run_attempt": 1, "runner_id": 777, "runner_name": "runner-test",
			"url": endpoint + path + "/jobs/501", "run_url": endpoint + path + "/runs/88", "labels": []string{"self-hosted"},
			"status": "completed", "conclusion": "success", "started_at": start, "completed_at": end}
		var data any
		switch r.URL.Path {
		case path + "/runs":
			data = map[string]any{"total_count": 1, "workflow_runs": []any{map[string]any{"id": 88, "repository": map[string]any{"full_name": "example/disposable"}}}}
		case path + "/jobs/501":
			data = job
		case path + "/runs/88/jobs", path + "/runs/88/attempts/1/jobs":
			data = map[string]any{"total_count": 1, "jobs": []any{job}}
		case path + "/runs/88/attempts/1":
			data = map[string]any{"id": 88, "workflow_id": 17, "run_attempt": 1, "repository": map[string]any{"id": 23, "full_name": "example/disposable"},
				"run_started_at": start, "status": "completed", "conclusion": "success"}
		default:
			t.Errorf("unexpected lifecycle request %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(data)
	}))
	defer server.Close()
	endpoint = server.URL
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	repo := demandrepair.Repository{GarmID: "22222222-2222-4222-8222-222222222222", Host: "github.com", Owner: "example", Name: "disposable"}
	client, err := demandrepair.NewGitHub(endpoint, repo.Host, "fixture", func(context.Context, string) (string, error) { return "lifecycle-fixture", nil }, &tls.Config{RootCAs: roots}, []demandrepair.Repository{repo})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	observer, err := jobobserver.New(jobobserver.Configuration{Store: f.s, GitHub: client, Repositories: []demandrepair.Repository{repo},
		ExactRepositoryIDs: map[string]int64{repo.GarmID: 23}, Owners: []jobobserver.Owner{{Policy: f.c.policy, Connection: f.c.owner}},
		Lookback: 24 * time.Hour, Interval: 15 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	// No telemetry/usage hook and no independent counter or dashboard service.
	observed, err := observer.Cycle(ctx)
	if err != nil || observed.JobsRecorded != 1 || reads.Load() == 0 {
		t.Fatalf("exact observation missing with metrics off: %+v %v", observed, err)
	}
	history, err := f.s.NativeJobHistory(ctx, original.Physical.PermitID)
	if err != nil || len(history) != 1 || history[0].Observation.ExactJob == nil || history[0].Observation.ExactJob.JobID != 501 {
		t.Fatalf("wrong exact journal: %+v %v", history, err)
	}
	if replay, err := observer.Cycle(ctx); err != nil || replay.JobsRecorded != 0 {
		t.Fatalf("exact lifecycle replay rewrote the original: %+v %v", replay, err)
	}
	after, err := f.s.NativeJobHistory(ctx, original.Physical.PermitID)
	if err != nil || len(after) != 1 {
		t.Fatalf("replay did not remain one immutable job row: %+v %v", after, err)
	}
	if _, err := f.c.RetireFenced(ctx, f.auth, handle); !errors.Is(err, admission.ErrRunnerNotDrained) {
		t.Fatalf("completion alone bypassed root drain proof: %v", err)
	}
	owner.mu.Lock()
	owner.journalRecordedAt = history[0].Observation.ObservedAt.Add(time.Nanosecond)
	owner.mu.Unlock()
	journal, err := nativeidentity.ObserveProtectedJournal(ctx, f.c.owner, original.Physical.PermitID)
	if err != nil || !journal.Valid() {
		t.Fatalf("protected drained original missing: %v", err)
	}
	retired, err := f.c.RetireFenced(ctx, f.auth, handle)
	if err != nil || retired.DeleteState != "succeeded" || retired.ReleaseAuthorized {
		t.Fatalf("eligible original did not drain through ordinary proof gates: %+v %v", retired, err)
	}
}
