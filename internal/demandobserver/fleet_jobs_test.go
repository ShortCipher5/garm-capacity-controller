package demandobserver

import (
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

func TestFleetJobSourcesFrozenAuthorizationAndSharedThrottle(t *testing.T) {
	var calls atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Error("unexpected request")
		}
		switch r.URL.Path {
		case "/repos/team/new/actions/jobs/4":
			fmt.Fprint(w, `{"id":4,"run_id":7,"status":"queued","labels":[]}`)
		case "/repos/team/new/actions/runs/7":
			fmt.Fprint(w, `{"id":7,"workflow_id":42,"repository":{"id":32}}`)
		case "/repos/team/new/actions/jobs/5", "/repos/team/old/actions/runs":
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			t.Errorf("unexpected request path %q", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer api.Close()
	dir := t.TempDir()
	ca, key := filepath.Join(dir, "ca"), filepath.Join(dir, "token")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("fixture-token"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Enabled: true, GitHubEndpoint: api.URL, GitHubAuthority: "github.example", GitHubCAFile: ca, GitHubTokenFile: key,
		Repositories: []demandrepair.Repository{{GarmID: "one", Owner: "team", Name: "old", Host: "github.example"}},
		InitialFrom:  time.Now().Add(-time.Hour), CheckpointPath: "unused", IntervalSeconds: 60, MaxBackoffSeconds: 60}
	f, err := NewFleetJobSources(cfg, CIHealthInput{Enabled: true, Repositories: []CIHealthRepositoryPin{{GarmID: "one", GitHubID: 31}}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Remove(ca); err != nil {
		t.Fatal(err)
	}
	repo := demandrepair.CIRepository{Repository: demandrepair.Repository{GarmID: "two", Owner: "team", Name: "new", Host: "github.example"}, GitHubID: 32}
	for _, change := range []func(*demandrepair.CIRepository){
		func(r *demandrepair.CIRepository) { r.Host = "other.example" },
		func(r *demandrepair.CIRepository) { r.Owner = "../other" },
		func(r *demandrepair.CIRepository) { r.GitHubID = 31 },
		func(r *demandrepair.CIRepository) { r.GarmID = "one" },
		func(r *demandrepair.CIRepository) { r.Name = "Old" },
	} {
		bad := repo
		change(&bad)
		if _, err := f.ApprovedReader(bad, true); err == nil {
			t.Fatal("accepted mismatched repository")
		}
	}
	if _, err := f.ApprovedReader(repo, false); err != nil || f.Reader("two") != nil {
		t.Fatal("review changed active readers", err)
	}
	history := f.HistoryReader()
	query := demandrepair.CIRunQuery{Status: "queued", Page: 1}
	if _, err := history.ListCIRuns(t.Context(), "one", query); err == nil || calls.Load() != 1 {
		t.Fatal("dashboard rate limit not observed")
	}
	second, err := f.ApprovedReader(repo, true)
	if err != nil {
		t.Fatal(err)
	}
	next := f.HistoryReader()
	if history.LifetimeActive() || !next.LifetimeActive() || len(next.Repositories()) != 2 {
		t.Fatal("history reader did not rotate")
	}
	if _, err := next.ListCIRuns(t.Context(), "two", query); err == nil || calls.Load() != 1 {
		t.Fatal("new enrollment reset dashboard rate limit")
	}
	calls.Store(0)
	first := f.Reader("one")
	if first.queued != second.queued || len(first.Repositories()) != 1 || first.Repositories()[0].GarmID != "one" {
		t.Fatal("original source changed or throttle diverged")
	}
	if _, err := second.QueuedWorkflowDefinitionID(t.Context(), "two", 4, 31); err == nil || calls.Load() != 0 {
		t.Fatal("unapproved numeric repository reached transport")
	}
	if wf, err := second.QueuedWorkflowDefinitionID(t.Context(), "two", 4, 32); err != nil || wf != 42 {
		t.Fatal("missing approved workflow", wf, err)
	}
	if _, err := second.QueuedWorkflowDefinitionID(t.Context(), "two", 5, 32); err == nil {
		t.Fatal("ignored rate limit")
	}
	if _, err := first.QueuedWorkflowDefinitionID(t.Context(), "one", 1, 31); err == nil || calls.Load() != 3 {
		t.Fatal("sibling escaped shared rate limit")
	}
	f.Close()
	if first.LifetimeActive() || second.LifetimeActive() || next.LifetimeActive() {
		t.Fatal("reader outlived writer")
	}
}
