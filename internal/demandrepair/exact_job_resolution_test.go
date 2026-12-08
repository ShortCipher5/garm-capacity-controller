package demandrepair

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestResolveExactRunnerCompletionUsesOriginalAttempt(t *testing.T) {
	for _, mode := range []string{"historical", "explicit", "wrong-runner", "duplicate-attempt", "unavailable-history", "attempt-limit", "corroboration-changed"} {
		t.Run(mode, func(t *testing.T) {
			var endpoint string
			var jobReads atomic.Int32
			var memberships atomic.Int32
			root := "/repos/owner/repo/actions"
			start := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
			finish := start.Add(20 * time.Second)
			run := func(attempt int64) map[string]any {
				return map[string]any{"id": 90, "workflow_id": 17, "run_attempt": attempt, "repository": map[string]any{"id": 23, "full_name": "owner/repo"},
					"run_started_at": start, "status": "completed", "conclusion": "success"}
			}
			baseJob := func() map[string]any {
				return map[string]any{"id": 123, "run_id": 90, "runner_id": 81, "runner_name": "runner-original",
					"status": "completed", "conclusion": "success", "started_at": start, "completed_at": finish}
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-token" {
					t.Error("unexpected unauthenticated/non-GET request")
				}
				var result any
				switch r.URL.Path {
				case root + "/jobs/123":
					n := jobReads.Add(1)
					job := baseJob()
					job["url"], job["run_url"] = endpoint+root+"/jobs/123", endpoint+root+"/runs/90"
					if mode == "explicit" {
						job["run_attempt"] = 1
					}
					if mode == "wrong-runner" {
						job["runner_id"] = 82 // identical runner name is not enough
					}
					if mode == "corroboration-changed" && n == 2 {
						job["completed_at"] = finish.Add(time.Second)
					}
					result = job
				case root + "/runs/90":
					var upper int64 = 2
					if mode == "attempt-limit" {
						upper = maxExactJobResolutionAttempts + 1
					}
					result = run(upper)
				case root + "/runs/90/attempts/1", root + "/runs/90/attempts/2":
					attempt := int64(1)
					if strings.HasSuffix(r.URL.Path, "/2") {
						if mode == "unavailable-history" {
							w.WriteHeader(http.StatusNotFound)
							return
						}
						attempt = 2
					}
					result = run(attempt)
				case root + "/runs/90/attempts/1/jobs", root + "/runs/90/attempts/2/jobs":
					memberships.Add(1)
					job := baseJob()
					if strings.HasSuffix(r.URL.Path, "/2/jobs") && mode != "duplicate-attempt" {
						job["id"] = 124
					}
					result = map[string]any{"total_count": 1, "jobs": []any{job}}
				default:
					t.Errorf("unexpected path %q", r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if err := json.NewEncoder(w).Encode(result); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			endpoint = server.URL
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			repo := Repository{GarmID: "mapped", Host: "github.example", Owner: "owner", Name: "repo"}
			github, err := NewGitHub(endpoint, repo.Host, "fixture", func(context.Context, string) (string, error) {
				return "fixture-token", nil
			}, &tls.Config{RootCAs: roots}, []Repository{repo})
			if err != nil {
				t.Fatal(err)
			}
			defer github.Close()
			source, err := NewCIHealthSource(github, []CIRepository{{Repository: repo, GitHubID: 23}})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var resolved ExactRunnerCompletionResolution
			var observation JobLifecycleObservation
			if mode == "historical" {
				// Keep a direct migration regression for the legacy surface.
				observation, err = source.ResolveExactRunnerCompletion(ctx, repo.GarmID, 123, 81, "runner-original")
			} else {
				resolved, err = source.ResolveExactRunnerCompletionWithReceipt(ctx, repo.GarmID, 123, 81, "runner-original")
				observation = resolved.Lifecycle()
			}
			if mode != "historical" && mode != "explicit" {
				if err == nil || observation.Valid() {
					t.Fatal("wrong or incomplete history resolved as authoritative")
				}
				if _, ok := resolved.Completion(source); ok {
					t.Fatal("refusal yielded a fresh receipt")
				}
				return
			}
			record := observation.Record()
			if err != nil || !observation.Valid() || record.Repository != repo || record.JobID != 123 || record.RunID != 90 || record.RunAttempt != 1 ||
				record.RunnerID != 81 || record.RunnerName != "runner-original" || record.Status != "completed" || record.SourceIdentity == "" ||
				record.CompletedAt == nil || !record.CompletedAt.Equal(finish) || !record.StartedAt.Equal(start) {
				t.Fatalf("unexpected lifecycle observation: %+v (%v)", record, err)
			}
			if mode == "explicit" {
				receipt, ok := resolved.Completion(source)
				facts, live := receipt.Facts(source)
				if !ok || !live || record.ExactJob == nil || facts.Job != *record.ExactJob ||
					facts.RunnerID != record.RunnerID || !facts.ObservedAt.Equal(record.ObservedAt) ||
					!facts.CompletedAt.Equal(finish) {
					t.Fatalf("receipt and lifecycle diverged: %+v %v", facts, live)
				}
				*record.CompletedAt = time.Time{}
				record.ExactJob.JobID++
				retained := resolved.Lifecycle().Record()
				if !retained.CompletedAt.Equal(finish) || *retained.ExactJob != facts.Job {
					t.Fatal("mutating display data modified the sealed resolution")
				}
				other, err := NewCIHealthSource(github, []CIRepository{{Repository: repo, GitHubID: 23}})
				if err != nil || other == source || other.SourceID() != source.SourceID() {
					t.Fatalf("fixture needs two distinct readers for the same source: %v", err)
				}
				if _, ok := resolved.Completion(other); ok {
					t.Fatal("different concrete reader accepted the same source label")
				}
				if _, ok := receipt.Facts(other); ok {
					t.Fatal("receipt copy escaped concrete source check")
				}
				if _, ok := receipt.factsAt(source, facts.ExpiresAt); ok {
					t.Fatal("wrapper refreshed the original receipt's expiry")
				}
				cancel()
				if _, ok := resolved.Completion(source); ok {
					t.Fatal("canceled caller scope retained receipt access")
				}
				if _, ok := receipt.Facts(source); ok {
					t.Fatal("copied receipt remained usable after caller cancellation")
				}
				if !resolved.Lifecycle().Valid() {
					t.Fatal("receipt cancellation invalidated historical lifecycle observation")
				}
			}
			if n := memberships.Load(); jobReads.Load() != 2 || mode == "historical" && n != 3 || mode == "explicit" && n != 1 {
				t.Fatal("did not resolve and independently verify exact membership", n)
			}
		})
	}
}
