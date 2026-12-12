//go:build linux

package tier1writer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

type turnoverHistoryJob struct {
	params     fixtureJobParams
	labels     []string
	begin, end time.Time
}

type turnoverHistorySource struct {
	mu        sync.Mutex
	jobs      []turnoverHistoryJob
	repos     []demandrepair.CIRepository
	demand    *demandrepair.GitHubClient
	exact     *demandrepair.CIHealthSource
	dashboard *demandobserver.CIHealthSource
	config    demandobserver.Config
}

func newTurnoverHistorySource(t *testing.T, repos []demandrepair.CIRepository) *turnoverHistorySource {
	t.Helper()
	h := &turnoverHistorySource{repos: repos}
	api := httptest.NewTLSServer(http.HandlerFunc(h.serve))
	t.Cleanup(api.Close)
	roots := x509.NewCertPool()
	roots.AddCert(api.Certificate())
	base := t.TempDir()
	ca, token := filepath.Join(base, "ca.pem"), filepath.Join(base, "read.token")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("fixture-token"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := demandobserver.Config{Enabled: true, IntervalSeconds: 60, MaxBackoffSeconds: 60, InitialFrom: time.Now().UTC().Add(-time.Hour), CheckpointPath: "unused", GitHubEndpoint: api.URL, GitHubAuthority: "github.example", GitHubCAFile: ca, GitHubTokenFile: token}
	input := demandobserver.CIHealthInput{Enabled: true}
	for _, r := range repos {
		cfg.Repositories = append(cfg.Repositories, r.Repository)
		input.Repositories = append(input.Repositories, demandobserver.CIHealthRepositoryPin{GarmID: r.GarmID, GitHubID: r.GitHubID})
	}
	credentials := func(context.Context, string) (string, error) { return "fixture-token", nil }
	trust := &tls.Config{RootCAs: roots}
	var err error
	h.demand, err = demandrepair.NewGitHub(api.URL, cfg.GitHubAuthority, "test", credentials, trust, cfg.Repositories)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.demand.Close)
	git, err := demandrepair.NewCIHealthGitHub(api.URL, cfg.GitHubAuthority, "test", credentials, trust, cfg.Repositories)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(git.Close)
	h.exact, err = demandrepair.NewCIHealthSource(git, repos)
	if err != nil {
		t.Fatal(err)
	}
	h.config = cfg
	h.dashboard, err = demandobserver.NewCIHealthSource(cfg, input)
	if err != nil || h.dashboard.SourceID() != h.exact.SourceID() {
		t.Fatalf("shared authenticated source: %v", err)
	}
	t.Cleanup(h.dashboard.Close)
	return h
}

// GARM and GitHub are independent fixture APIs. The production reader always
// fetches the scoped job and follows its parent run on the GitHub origin.
func (x *UnattendedFixture) QueuedWorkflowDefinitionID(ctx context.Context, repo string, job, numeric int64) (int64, error) {
	return x.history.demand.QueuedWorkflowDefinitionID(ctx, repo, job, numeric)
}

func (h *turnoverHistorySource) jobIndex(repo string, job int64) int {
	return slices.IndexFunc(h.jobs, func(j turnoverHistoryJob) bool { return j.params.RepositoryGarmID == repo && j.params.JobID == job })
}

func (h *turnoverHistorySource) publishQueued(p fixtureJobParams, labels []string, created time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	// A delayed GARM event must not change a completed GitHub job to queued.
	if h.jobIndex(p.RepositoryGarmID, p.JobID) < 0 {
		h.jobs = append(h.jobs, turnoverHistoryJob{params: p, labels: slices.Clone(labels), begin: created})
	}
}

func (x *UnattendedFixture) SetQueuedRunMetadata(repo int, job, reportedRepository, workflow int64) {
	x.t.Helper()
	h := x.history
	h.mu.Lock()
	defer h.mu.Unlock()
	i := h.jobIndex(x.Hosts[repo].Spec.RepositoryID, job)
	if i < 0 || !h.jobs[i].end.IsZero() {
		x.t.Fatal("missing queued GitHub job")
	}
	h.jobs[i].params.GitHubID, h.jobs[i].params.WorkflowID = reportedRepository, workflow
}

func (h *turnoverHistorySource) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-token" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, repo := range h.repos {
		base := fmt.Sprintf("/repos/%s/%s", repo.Owner, repo.Name)
		ref := map[string]any{"id": repo.GitHubID, "full_name": repo.Owner + "/" + repo.Name}
		if r.URL.Path == base {
			writeJSON(w, 200, ref)
			return
		}
		runs := []map[string]any{}
		for _, j := range h.jobs {
			p := j.params
			if p.RepositoryGarmID != repo.GarmID {
				continue
			}
			runPath := fmt.Sprintf("%s/actions/runs/%d", base, p.RunID)
			attempt := fmt.Sprintf("%s/attempts/%d", runPath, p.Attempt)
			jobPath := fmt.Sprintf("%s/actions/jobs/%d", base, p.JobID)
			run := map[string]any{"id": p.RunID, "workflow_id": p.WorkflowID, "run_attempt": p.Attempt, "repository": map[string]any{"id": p.GitHubID, "full_name": repo.Owner + "/" + repo.Name}, "status": "queued", "created_at": j.begin.Add(-time.Second)}
			job := map[string]any{"id": p.JobID, "run_id": p.RunID, "run_attempt": p.Attempt, "status": "queued", "labels": j.labels, "name": "fixture job"}
			if !j.end.IsZero() {
				run["status"], run["conclusion"], run["run_started_at"], run["updated_at"] = "completed", "success", j.begin, j.end
				job["status"], job["conclusion"], job["started_at"], job["completed_at"] = "completed", "success", j.begin, j.end
				job["runner_id"], job["runner_name"] = p.RunnerID, p.RunnerName
			}
			switch r.URL.Path {
			case attempt, runPath:
				writeJSON(w, 200, run)
				return
			case attempt + "/jobs":
				writeJSON(w, 200, map[string]any{"total_count": 1, "jobs": []any{job}})
				return
			case jobPath:
				origin := "https://" + r.Host
				job["url"], job["run_url"] = origin+jobPath, origin+runPath
				writeJSON(w, 200, job)
				return
			}
			if r.URL.Query().Has("created") && r.URL.Query().Get("status") == "" {
				runs = append(runs, run)
			}
		}
		if r.URL.Path == base+"/actions/runs" {
			writeJSON(w, 200, map[string]any{"total_count": len(runs), "workflow_runs": runs})
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

func (x *UnattendedFixture) TurnoverSource() (*demandobserver.CIHealthSource, []fixtureJobParams) {
	x.history.mu.Lock()
	defer x.history.mu.Unlock()
	var out []fixtureJobParams
	for _, job := range x.history.jobs {
		if !job.end.IsZero() {
			out = append(out, job.params)
		}
	}
	return x.history.dashboard, out
}

// InitialHistoryReaders starts with just the original repository. Keep
// the second repository outside both the startup pins and the locator file.
func (x *UnattendedFixture) InitialHistoryReaders() *demandobserver.FleetJobSources {
	x.t.Helper()
	cfg := x.history.config
	first := x.history.repos[0]
	cfg.Repositories = []demandrepair.Repository{first.Repository}
	readers, err := demandobserver.NewFleetJobSources(cfg, demandobserver.CIHealthInput{Enabled: true, Repositories: []demandobserver.CIHealthRepositoryPin{{GarmID: first.GarmID, GitHubID: first.GitHubID}}})
	if err != nil {
		x.t.Fatal(err)
	}
	x.t.Cleanup(readers.Close)
	return readers
}

// AddBusyHistory adds unrelated completed runs of a known workflow to the
// GitHub fixture only. No additional ledger assignments are created.
func (x *UnattendedFixture) AddBusyHistory() func() {
	h := x.history
	h.mu.Lock()
	defer h.mu.Unlock()
	before := len(h.jobs)
	for i := range int64(20) {
		job := h.jobs[0]
		job.params.RunID = 600000 + i
		job.params.JobID = 700000 + i
		h.jobs = append(h.jobs, job)
	}
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.jobs = h.jobs[:before]
	}
}
