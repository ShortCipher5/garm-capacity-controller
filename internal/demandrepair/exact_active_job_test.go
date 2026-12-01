package demandrepair

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestResolveExactRunnerActive(t *testing.T) {
	const repoID, workflow, runID, attempt int64 = 42, 110, 12, 3
	const jobID, runnerID int64 = 9007199254741001, 9007199254741009
	const root = "/repos/owner/repo/actions"
	attemptPath := fmt.Sprintf("%s/runs/%d/attempts/%d", root, runID, attempt)
	jobPath := fmt.Sprintf("%s/jobs/%d", root, jobID)
	for _, tc := range []struct {
		name  string
		reads int32
		ok    bool
	}{
		{"exact active", 4, true}, {"direct omitted attempt", 1, false}, {"direct terminal", 1, false},
		{"wrong numeric runner", 1, false}, {"wrong runner name", 1, false}, {"different repository", 2, false},
		{"attempt not active", 2, false}, {"collection omitted attempt", 3, false}, {"collection wrong attempt", 3, false},
		{"collection not active", 3, false}, {"collection missing exact job", 3, false}, {"collection duplicate", 3, false},
		{"collection wrong runner", 3, false}, {"collection different start", 3, false}, {"collection wrong name", 3, false},
		{"completed during scan", 4, false}, {"attempt changed at readback", 4, false}, {"start changed at readback", 4, false},
		{"runner changed at readback", 4, false}, {"no enrolled repo", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			var endpoint string
			now := time.Now().UTC().Truncate(time.Second)
			started := now.Add(-time.Minute)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := reads.Add(1)
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fixture-token" {
					t.Error("request did not use enrolled authenticated GET")
					w.WriteHeader(403)
					return
				}
				job := map[string]any{"id": jobID, "run_id": runID, "run_attempt": attempt, "runner_id": runnerID,
					"runner_name": "runner-a", "status": "in_progress", "started_at": started, "completed_at": nil, "conclusion": nil}
				switch r.URL.Path {
				case jobPath:
					job["url"], job["run_url"] = endpoint+jobPath, endpoint+fmt.Sprintf("%s/runs/%d", root, runID)
					if n == 1 {
						switch tc.name {
						case "direct omitted attempt":
							delete(job, "run_attempt")
						case "direct terminal":
							job["status"], job["completed_at"], job["conclusion"] = "completed", now.Add(-time.Second), "success"
						case "wrong numeric runner":
							job["runner_id"] = runnerID + 1
						case "wrong runner name":
							job["runner_name"] = "runner-b"
						}
					} else if n == 4 {
						switch tc.name {
						case "completed during scan":
							job["status"], job["completed_at"], job["conclusion"] = "completed", now.Add(-time.Second), "success"
						case "attempt changed at readback":
							job["run_attempt"] = attempt + 1
						case "start changed at readback":
							job["started_at"] = started.Add(time.Second)
						case "runner changed at readback":
							job["runner_id"] = runnerID + 1
						}
					} else {
						t.Error("unexpected direct read", n)
					}
					_ = json.NewEncoder(w).Encode(job)
				case attemptPath:
					id, status := repoID, "in_progress"
					if tc.name == "different repository" {
						id++
					}
					if tc.name == "attempt not active" {
						status = "queued"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"id": runID, "workflow_id": workflow, "run_attempt": attempt,
						"repository": map[string]any{"id": id, "full_name": "owner/repo"}, "status": status, "run_started_at": started})
				case attemptPath + "/jobs":
					if r.URL.Query().Get("page") != "1" {
						t.Error("unexpected jobs page")
					}
					// The strict active mint rejects even an otherwise valid job
					// when its exact membership attempt is not explicit.
					delete(job, "conclusion")
					delete(job, "completed_at")
					switch tc.name {
					case "collection omitted attempt":
						delete(job, "run_attempt")
					case "collection wrong attempt":
						job["run_attempt"] = attempt + 1
					case "collection not active":
						job["status"], job["completed_at"], job["conclusion"] = "completed", now.Add(-time.Second), "success"
					case "collection missing exact job":
						job["id"] = jobID + 1
					case "collection wrong runner":
						job["runner_id"] = runnerID + 1
					case "collection different start":
						job["started_at"] = started.Add(time.Second)
					case "collection wrong name":
						job["runner_name"] = "runner-b"
					}
					jobs := []any{job}
					if tc.name == "collection duplicate" {
						jobs = append(jobs, job)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(jobs), "jobs": jobs})
				default:
					t.Error("unexpected path", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			endpoint = server.URL
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			repo := Repository{GarmID: "garm-fixture", Host: "github.example", Owner: "owner", Name: "repo"}
			github, err := NewGitHub(endpoint, repo.Host, "fixture", func(context.Context, string) (string, error) { return "fixture-token", nil }, &tls.Config{RootCAs: roots}, []Repository{repo})
			if err != nil {
				t.Fatal(err)
			}
			defer github.Close()
			scope := []CIRepository{{Repository: repo, GitHubID: repoID}}
			source, err := NewCIHealthSource(github, scope)
			if err != nil {
				t.Fatal(err)
			}
			lookup := repo.GarmID
			if tc.name == "no enrolled repo" {
				lookup = "unknown"
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			proof, err := source.ResolveExactRunnerActive(ctx, lookup, jobID, runnerID, "runner-a")
			if reads.Load() != tc.reads {
				t.Fatalf("got %d reads, want %d (err %v)", reads.Load(), tc.reads, err)
			}
			got, ok := proof.Observation(source)
			if !tc.ok {
				if err == nil || ok || got.Valid() {
					t.Fatal("unqualified active observation returned", err)
				}
				return
			}
			want := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: source.SourceID(), RepositoryID: repoID, WorkflowID: workflow, RunID: runID, Attempt: attempt}, JobID: jobID}
			f := got.Record()
			if err != nil || !ok || !got.Valid() || f.ExactJob == nil || *f.ExactJob != want || f.Status != "in_progress" ||
				f.CompletedAt != nil || f.RunnerID != runnerID || f.RunnerName != "runner-a" || !f.StartedAt.Equal(started) {
				t.Fatal("exact positive active identity unavailable", err)
			}
			f.ExactJob.JobID++
			again, _ := proof.Observation(source)
			if again.Record().ExactJob.JobID != jobID {
				t.Fatal("mutable diagnostic changed sealed source proof")
			}
			equallyNamed, err := NewCIHealthSource(github, scope)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := proof.Observation(equallyNamed); ok {
				t.Fatal("source label reused proof")
			}
			if _, ok := proof.observationAt(source, time.Now().Add(time.Minute)); ok {
				t.Fatal("old page witness was renewed")
			}
			cancel()
			if _, ok := proof.Observation(source); ok {
				t.Fatal("canceled read remained usable")
			}
		})
	}
}
