package demandrepair

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestResolveExactActiveRunnerAssignmentAndCompletionPageNumber(t *testing.T) {
	root := "/repos/owner/repo/actions"
	start := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Second)
	finish := start.Add(5 * time.Second)
	status := "in_progress"
	var endpoint string

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/owner/repo":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 23, "full_name": "owner/repo"})
		case root + "/jobs/123":
			job := map[string]any{
				"id": 123, "run_id": 90, "run_attempt": 1,
				"runner_id": 81, "runner_name": "runner-original",
				"status": status, "conclusion": nil,
				"started_at": start, "completed_at": nil,
				"url": endpoint + root + "/jobs/123", "run_url": endpoint + root + "/runs/90",
			}
			if status == "completed" {
				job["conclusion"] = "success"
				job["completed_at"] = finish
			}
			_ = json.NewEncoder(w).Encode(job)
		case root + "/runs/90/attempts/1":
			run := map[string]any{
				"id": 90, "workflow_id": 17, "run_attempt": 1,
				"repository":     map[string]any{"id": 23, "full_name": "owner/repo"},
				"run_started_at": start, "status": status,
			}
			if status == "completed" {
				run["conclusion"] = "success"
			}
			_ = json.NewEncoder(w).Encode(run)
		case root + "/runs/90/attempts/1/jobs":
			job := map[string]any{
				"id": 123, "run_id": 90, "run_attempt": 1,
				"runner_id": 81, "runner_name": "runner-original",
				"status": status, "started_at": start,
			}
			if status == "completed" {
				job["conclusion"] = "success"
				job["completed_at"] = finish
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 1, "jobs": []map[string]any{job},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	endpoint = server.URL

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	repo := Repository{GarmID: "repo-1", Host: "github.example", Owner: "owner", Name: "repo"}
	gh, err := NewGitHub(server.URL, "github.example", "fixture", func(context.Context, string) (string, error) {
		return "fixture-token", nil
	}, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, []Repository{repo})
	if err != nil {
		t.Fatal(err)
	}
	defer gh.Close()
	src, err := NewCIHealthSource(gh, []CIRepository{{Repository: repo, GitHubID: 23}})
	if err != nil {
		t.Fatal(err)
	}

	// Active in_progress resolution yields a sealed ActiveRunnerAssignment.
	active, err := src.ResolveExactActiveRunnerAssignment(t.Context(), "repo-1", 123, 81, "runner-original")
	if err != nil {
		t.Fatalf("ResolveExactActiveRunnerAssignment failed: %v", err)
	}
	f, ok := active.Facts(src, "repo-1")
	if !ok || f.JobID != 123 || f.RunnerID != 81 || f.WorkflowID != 17 || f.RunID != 90 || f.Attempt != 1 {
		t.Fatalf("unexpected active assignment facts: %+v ok=%v", f, ok)
	}
	// Wrong runner ID must be refused even with same runner name.
	if _, err := src.ResolveExactActiveRunnerAssignment(t.Context(), "repo-1", 123, 82, "runner-original"); err == nil {
		t.Fatal("wrong runner ID accepted by ResolveExactActiveRunnerAssignment")
	}

	// Transition to completed: active resolver refuses; completion resolver preserves PageNumber()==1.
	status = "completed"
	if _, err := src.ResolveExactActiveRunnerAssignment(t.Context(), "repo-1", 123, 81, "runner-original"); err == nil {
		t.Fatal("completed job accepted by ResolveExactActiveRunnerAssignment")
	}
	res, err := src.ResolveExactRunnerCompletionWithReceipt(t.Context(), "repo-1", 123, 81, "runner-original")
	if err != nil {
		t.Fatalf("ResolveExactRunnerCompletionWithReceipt failed: %v", err)
	}
	if res.PageNumber() != 1 {
		t.Fatalf("expected PageNumber()=1, got %d", res.PageNumber())
	}
	if _, ok := res.Completion(src); !ok {
		t.Fatal("completion receipt not live on source")
	}
}
