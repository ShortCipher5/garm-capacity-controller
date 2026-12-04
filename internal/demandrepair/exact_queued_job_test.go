package demandrepair

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestExactQueuedPageRejectsIncompleteConflictingOrAssignedEvidence(t *testing.T) {
	const job = `{"id":42,"run_id":9,"run_attempt":3,"status":"queued","runner_id":null,"runner_name":"","conclusion":null,"started_at":null,"completed_at":null,"labels":["self-hosted","cap-b"]}`
	wrap := func(body string) []byte { return []byte(`{"total_count":1,"jobs":[` + body + `]}`) }
	labels := []string{"cap-b", "self-hosted"}
	for _, tc := range []struct {
		name string
		raw  []byte
		want bool
	}{
		{"exact", wrap(job), true},
		{"attempt from exact path", wrap(strings.Replace(job, `"run_attempt":3,`, "", 1)), true},
		{"wrong attempt", wrap(strings.Replace(job, `"run_attempt":3`, `"run_attempt":2`, 1)), false},
		{"wrong job", wrap(strings.Replace(job, `"id":42`, `"id":43`, 1)), false},
		{"wrong run", wrap(strings.Replace(job, `"run_id":9`, `"run_id":8`, 1)), false},
		{"assignment", wrap(strings.Replace(job, `"runner_id":null`, `"runner_id":4`, 1)), false},
		{"contradictory runner name", wrap(strings.Replace(job, `"runner_name":""`, `"runner_name":"runner"`, 1)), false},
		{"runner ID absent", wrap(strings.Replace(job, `"runner_id":null,`, "", 1)), false},
		{"already running", wrap(strings.Replace(job, `"queued"`, `"in_progress"`, 1)), false},
		{"wrong labels", wrap(strings.Replace(job, "cap-b", "cap-a", 1)), false},
		{"duplicate labels", wrap(strings.Replace(job, "cap-b", "self-hosted", 1)), false},
		{"duplicate fields", wrap(strings.Replace(job, `"id":42`, `"id":42,"id":42`, 1)), false},
		{"duplicate rows", []byte(`{"total_count":2,"jobs":[` + job + "," + job + `]}`), false},
		{"incomplete page", []byte(`{"total_count":2,"jobs":[` + job + `]}`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := exactQueuedPage(tc.raw, 42, 9, 3, labels)
			if ok != tc.want || ok && (len(got) != 2 || got[0] != labels[0] || got[1] != labels[1]) {
				t.Fatalf("got %q, present %t", got, ok)
			}
		})
	}
}

func TestObserveExactQueuedJobRefusesUnenrolledBeforeTransport(t *testing.T) {
	s := &CIHealthSource{}
	got, err := s.ObserveExactQueuedJob(context.Background(), "unknown", 42, 9, 3, []string{"cap-b"})
	if !errors.Is(err, ErrObservation) || got.JobID != 0 {
		t.Fatalf("got %+v %v", got, err)
	}
}

func TestObserveExactQueuedJobReadsOnlyScopedAttemptAndCompletePage(t *testing.T) {
	for _, tc := range []struct {
		name      string
		wireRepo  int64
		parent    func() (context.Context, context.CancelFunc)
		wantPaths []string
	}{
		{"valid", ciRepoID, nil, []string{ciFixtureAttempt, ciFixtureAttempt + "/jobs"}},
		{"numeric repository mismatch", ciRepoID + 1, nil, []string{ciFixtureAttempt}},
		{"already canceled", ciRepoID, func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx, cancel
		}, nil},
		{"already expired deadline", ciRepoID, func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Now().Add(-time.Nanosecond))
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var paths []string
			s := ciTestSource(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths = append(paths, r.URL.Path)
				mu.Unlock()
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer synthetic-test-token" {
					t.Errorf("unexpected method or scope for %s", r.URL)
				}
				switch r.URL.Path {
				case ciFixtureAttempt:
					if r.URL.RawQuery != "" {
						t.Errorf("unexpected attempt query: %s", r.URL)
					}
					io.WriteString(w, ciRunJSON(tc.wireRepo))
				case ciFixtureAttempt + "/jobs":
					q := r.URL.Query()
					if len(q) != 2 || len(q["page"]) != 1 || q.Get("page") != "1" ||
						len(q["per_page"]) != 1 || q.Get("per_page") != fmt.Sprint(CIPerPage) {
						t.Errorf("unexpected job query: %s", r.URL)
					}
					fmt.Fprintf(w, `{"total_count":1,"jobs":[{"id":%d,"run_id":%d,"run_attempt":2,"status":"queued","runner_id":null,"runner_name":"","conclusion":null,"started_at":null,"completed_at":null,"labels":["cap-b","self-hosted"]}]}`, ciFirstJobID, ciRunID)
				default:
					t.Errorf("unexpected route %s", r.URL)
					http.NotFound(w, r)
				}
			})
			ctx := context.Background()
			if tc.parent != nil {
				var cancel context.CancelFunc
				ctx, cancel = tc.parent()
				defer cancel()
			}
			got, err := s.ObserveExactQueuedJob(ctx, repo.GarmID, ciFirstJobID, ciRunID, 2, []string{"self-hosted", "cap-b"})
			if tc.name == "valid" {
				if err != nil || got.RepositoryID != ciRepoID || got.JobID != ciFirstJobID || got.RunID != ciRunID ||
					got.Attempt != 2 || got.SourceID == "" || got.GARMRepository != repo.GarmID ||
					got.ObservedFrom.IsZero() || got.ObservedThrough.Before(got.ObservedFrom) {
					t.Fatalf("scope not retained: %+v %v", got, err)
				}
			} else if !errors.Is(err, ErrObservation) || got.JobID != 0 {
				t.Fatalf("unexpected evidence: %+v %v", got, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !reflect.DeepEqual(paths, tc.wantPaths) {
				t.Fatalf("paths %v, want %v", paths, tc.wantPaths)
			}
		})
	}
}
