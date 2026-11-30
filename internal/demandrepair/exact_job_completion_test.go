package demandrepair

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestReadExactJobCompletion(t *testing.T) {
	const repoID, workflowID, runID, attempt, jobID, runnerID = 42, 110, 12, 3, 9007199254741001, 9007199254741009
	const repoPath = "/repos/owner/repo/actions"
	attemptPath := fmt.Sprintf("%s/runs/%d/attempts/%d", repoPath, runID, attempt)
	jobPath := fmt.Sprintf("%s/jobs/%d", repoPath, jobID)
	for _, tc := range []struct {
		mode  string
		reads int32
	}{
		{"success", 3}, {"cancelled", 3}, {"direct-omits-attempt", 3}, {"multipage", 4}, {"wrong-source", 0}, {"wrong-enrolled-repo", 0}, {"unenrolled", 0},
		{"repo-drift", 1}, {"wrong-workflow", 1}, {"attempt-refused", 1}, {"wrong-run", 3}, {"wrong-attempt", 3},
		{"direct-null-attempt", 3}, {"direct-alias-attempt", 3}, {"wrong-job", 3}, {"same-name-wrong-runner-id", 3}, {"same-id-wrong-runner-name", 3},
		{"active", 3}, {"skipped", 3}, {"unexpected-conclusion", 3}, {"wrong-url", 3}, {"predates-run", 3},
		{"future", 3}, {"no-completion-time", 3}, {"job-unavailable", 3}, {"job-redirect", 3}, {"duplicate-status", 3},
		{"unicode-alias", 3}, {"invalid-time-offset", 3}, {"conflicting-completion-time", 3}, {"conflicting-conclusion", 3},
		{"collection-missing-target", 2}, {"collection-name-conflict", 2}, {"collection-attempt-conflict", 2}, {"collection-incomplete", 2},
		{"collection-duplicate-target", 3}, {"collection-moving-total", 3},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			var reads atomic.Int32
			var endpoint string
			now := time.Now().UTC().Truncate(time.Second)
			started, ended := now.Add(-time.Minute), now.Add(-time.Second)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := reads.Add(1)
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fixture-token" {
					t.Error("request did not reuse the bounded authenticated GET transport")
				}
				switch {
				case r.URL.Path == attemptPath && n == 1:
					if r.URL.RawQuery != "" {
						t.Error("unexpected query parameters for exact attempt")
					}
					if tc.mode == "attempt-refused" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					repositoryID := repoID
					if tc.mode == "repo-drift" {
						repositoryID++
					}
					// The specific job may finish while other jobs keep the run active.
					fmt.Fprintf(w, `{"id":%d,"workflow_id":%d,"run_attempt":%d,"repository":{"id":%d,"full_name":"owner/repo"},"status":"in_progress","run_started_at":%q}`,
						runID, workflowID, attempt, repositoryID, started.Format(time.RFC3339))
				case r.URL.Path == attemptPath+"/jobs" && (n == 2 || n == 3):
					multi := tc.mode == "multipage" || tc.mode == "collection-duplicate-target" || tc.mode == "collection-moving-total"
					page := int(n) - 1
					if r.URL.RawQuery != fmt.Sprintf("page=%d&per_page=%d", page, CIPerPage) {
						t.Error("unexpected query parameters for attempt jobs")
					}
					// The documented exact collection path proves membership even
					// when a job object does not expose an attempt attribute.
					member := map[string]any{"id": int64(jobID), "run_id": runID, "runner_id": int64(runnerID), "runner_name": "runner-a",
						"status": "completed", "conclusion": "success", "started_at": started, "completed_at": ended,
					}
					members := []map[string]any{member}
					total := 1
					switch tc.mode {
					case "cancelled":
						member["conclusion"] = "cancelled"
					case "collection-missing-target":
						member["id"] = int64(jobID + 7)
					case "collection-name-conflict":
						member["runner_name"] = "runner-a " // not the same after raw comparison
					case "collection-attempt-conflict":
						member["run_attempt"] = attempt + 1
					case "collection-incomplete":
						total++
					case "predates-run":
						member["started_at"] = started.Add(-time.Second)
					}
					if multi {
						total = CIPerPage + 1
						if page == 1 {
							members = nil
							for i := range CIPerPage {
								members = append(members, map[string]any{"id": i + 1, "run_id": runID, "status": "queued"})
							}
							if tc.mode == "collection-duplicate-target" {
								members[0] = member
							}
						} else if tc.mode == "collection-moving-total" {
							total++
							members = append(members, map[string]any{"id": CIPerPage + 1, "run_id": runID, "status": "queued"})
						}
					}
					if err := json.NewEncoder(w).Encode(map[string]any{"total_count": total, "jobs": members}); err != nil {
						t.Error(err)
					}
				case r.URL.Path == jobPath && (n == 3 || n == 4):
					if r.URL.RawQuery != "" {
						t.Error("unexpected query parameters for exact job")
					}
					values := map[string]any{
						"id": int64(jobID), "run_id": runID, "run_attempt": attempt, "runner_id": int64(runnerID), "runner_name": "runner-a",
						"url": endpoint + jobPath, "run_url": endpoint + fmt.Sprintf("%s/runs/%d", repoPath, runID), "status": "completed",
						"conclusion": "success", "started_at": started, "completed_at": ended,
					}
					switch tc.mode {
					case "cancelled":
						values["conclusion"] = "cancelled"
					case "wrong-run":
						values["run_id"], values["run_url"] = runID+1, endpoint+fmt.Sprintf("%s/runs/%d", repoPath, runID+1)
					case "wrong-attempt":
						values["run_attempt"] = attempt + 1
					case "direct-omits-attempt":
						delete(values, "run_attempt")
					case "direct-null-attempt":
						values["run_attempt"] = nil
					case "direct-alias-attempt":
						delete(values, "run_attempt")
						values["RUN_ATTEMPT"] = attempt
					case "wrong-job":
						values["id"] = int64(jobID + 1)
					case "same-name-wrong-runner-id":
						values["runner_id"] = int64(runnerID + 1)
					case "same-id-wrong-runner-name":
						values["runner_name"] = "runner-b"
					case "active":
						values["status"], values["conclusion"], values["completed_at"] = "in_progress", nil, nil
					case "skipped":
						values["conclusion"] = "skipped"
					case "unexpected-conclusion":
						values["conclusion"] = "unknown"
					case "wrong-url":
						values["url"] = endpoint + strings.Replace(jobPath, "/repo/", "/renamed/", 1)
					case "predates-run":
						values["started_at"] = started.Add(-time.Second)
					case "future":
						values["completed_at"] = now.Add(time.Hour)
					case "no-completion-time":
						values["completed_at"] = nil
					case "job-unavailable":
						w.WriteHeader(http.StatusNotFound)
						return
					case "job-redirect":
						http.Redirect(w, r, endpoint+"/must-not-follow", http.StatusFound)
						return
					case "unicode-alias":
						values["ſtatus"] = "completed"
					case "invalid-time-offset":
						values["started_at"] = "2000-01-01T00:00:00+24:00"
					case "conflicting-completion-time":
						values["completed_at"] = ended.Add(-time.Second)
					case "conflicting-conclusion":
						values["conclusion"] = "failure"
					}
					payload, err := json.Marshal(values)
					if err != nil {
						t.Error(err)
						return
					}
					if tc.mode == "duplicate-status" {
						payload = append([]byte(`{"status":"completed",`), payload[1:]...)
					}
					_, _ = w.Write(payload)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			endpoint = server.URL
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			r := Repository{GarmID: "garm-repo", Host: "github.example", Owner: "owner", Name: "repo"}
			client, err := NewGitHub(endpoint, r.Host, "fixture", func(context.Context, string) (string, error) {
				return "fixture-token", nil
			}, &tls.Config{RootCAs: roots}, []Repository{r})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			enrolled := []CIRepository{{Repository: r, GitHubID: repoID}}
			source, err := NewCIHealthSource(client, enrolled)
			if err != nil {
				t.Fatal(err)
			}
			q := ExactJobCompletionQuery{
				Job:      cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: source.SourceID(), RepositoryID: repoID, WorkflowID: workflowID, RunID: runID, Attempt: attempt}, JobID: jobID},
				RunnerID: runnerID, RunnerName: "runner-a",
			}
			garmRepo := r.GarmID
			switch tc.mode {
			case "wrong-source":
				q.Job.Attempt.Source = "different-source"
			case "wrong-enrolled-repo":
				q.Job.Attempt.RepositoryID++
			case "unenrolled":
				garmRepo = "not-enrolled"
			case "wrong-workflow":
				q.Job.Attempt.WorkflowID++
			}
			result, err := source.ReadExactJobCompletion(t.Context(), garmRepo, q)
			if reads.Load() != tc.reads {
				t.Fatalf("got %d requests, want %d", reads.Load(), tc.reads)
			}
			facts, ok := result.Facts(source)
			if tc.mode != "success" && tc.mode != "cancelled" && tc.mode != "direct-omits-attempt" && tc.mode != "multipage" {
				if !errors.Is(err, ErrObservation) || ok || facts != (ExactJobCompletionFacts{}) {
					t.Fatalf("invalid source gained completion: %+v %v", facts, err)
				}
				return
			}
			conclusion := "success"
			if tc.mode == "cancelled" {
				conclusion = tc.mode
			}
			if err != nil || !ok || facts.RunnerID != runnerID || facts.Job != q.Job || !facts.StartedAt.Equal(started) || !facts.CompletedAt.Equal(ended) ||
				facts.Conclusion != conclusion || facts.ObservedAt.IsZero() || !facts.ObservedAt.Before(facts.ExpiresAt) {
				t.Fatalf("missing exact completion: %+v %v", facts, err)
			}
			other, err := NewCIHealthSource(client, enrolled)
			if err != nil || other.SourceID() != source.SourceID() {
				t.Fatal("bad source fixture", err)
			}
			if _, ok := result.Facts(other); ok {
				t.Fatal("accepted a different concrete source with the same ID")
			}
			if _, ok := result.factsAt(source, facts.ObservedAt.Add(-time.Nanosecond)); ok {
				t.Fatal("accepted a clock before observation")
			}
			if _, ok := result.factsAt(source, facts.ExpiresAt); ok {
				t.Fatal("replaying the receipt extended freshness")
			}
		})
	}
}
