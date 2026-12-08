package demandrepair

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

type assignmentDelayedDeadline struct {
	context.Context
	cutoff time.Time
}

func (c assignmentDelayedDeadline) Deadline() (time.Time, bool) { return c.cutoff, true }

func TestActiveWorkerCheckRunResolvesDistinctExactRESTJob(t *testing.T) {
	const checkID = int64(51725241954)
	const runnerID = int64(9007199254741011)
	started := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	const runnerName = "runner-original"
	jobPath := "/repos/owner/repo/actions/jobs/" + strconv.FormatInt(ciFirstJobID, 10)

	for _, tc := range []struct {
		mode     string
		requests int32
		success  bool
	}{
		{"good", 3, true}, {"direct-omits-attempt", 3, true}, {"multipage", 4, true},
		{"duplicate-check", 3, false}, {"duplicate-job", 3, false}, {"moving-total", 3, false},
		{"missing-check", 2, false}, {"list-alias", 2, false}, {"wrong-check-host", 2, false},
		{"wrong-check-repo", 2, false}, {"list-url-query", 2, false}, {"wrong-check", 2, false},
		{"unknown-sibling-check", 2, false}, {"list-omits-exact-attempt", 2, false},
		{"wrong-runner-id", 2, false}, {"wrong-runner-name", 2, false},
		{"terminal-list", 2, false}, {"wrong-numeric-repo", 1, false}, {"wrong-workflow", 1, false},
		{"direct-terminal", 3, false}, {"direct-check-drift", 3, false}, {"direct-check-alias", 3, false},
		{"direct-duplicate-check", 3, false}, {"direct-shifted-start", 3, false},
		{"direct-runner-replaced", 3, false}, {"direct-attempt-drift", 3, false},
		{"invalid-worker-precision", 0, false}, {"wrong-source", 0, false},
		{"already-expired", 0, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			var reads atomic.Int32
			var base string
			s := ciTestSource(t, func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer synthetic-test-token" {
					t.Error("did not use scoped authenticated GET")
				}
				checkURL := base + "/repos/owner/repo/check-runs/" + strconv.FormatInt(checkID, 10)
				selected := map[string]any{
					"id": int64(ciFirstJobID), "run_id": int64(ciRunID), "run_attempt": 2,
					"name": "matrix", "status": "in_progress", "runner_id": runnerID, "runner_name": runnerName,
					"started_at": started, "completed_at": nil, "conclusion": nil, "check_run_url": checkURL,
				}
				switch r.URL.Path {
				case ciFixtureAttempt:
					repositoryID := int64(ciRepoID)
					if tc.mode == "wrong-numeric-repo" {
						repositoryID++
					}
					result := ciRunJSON(repositoryID)
					if tc.mode == "wrong-workflow" {
						result = strings.Replace(result, "\"workflow_id\":10", "\"workflow_id\":11", 1)
					}
					_, _ = io.WriteString(w, result)
				case ciFixtureAttempt + "/jobs":
					if r.URL.Query().Get("per_page") != strconv.Itoa(CIPerPage) || len(r.URL.Query()) != 2 {
						t.Error("wrong bounded page query")
					}
					jobs := []map[string]any{selected}
					total := 1
					multi := tc.mode == "multipage" || tc.mode == "duplicate-check" || tc.mode == "duplicate-job" || tc.mode == "moving-total"
					if multi {
						total = CIPerPage + 1
						switch r.URL.Query().Get("page") {
						case "1":
							for i := 1; i < CIPerPage; i++ {
								jobs = append(jobs, map[string]any{
									"id": 100 + i, "run_id": int64(ciRunID), "status": "queued", "name": "matrix",
									"check_run_url": base + "/repos/owner/repo/check-runs/" + strconv.Itoa(800+i),
								})
							}
						case "2":
							jobs = []map[string]any{{"id": 900, "run_id": int64(ciRunID), "status": "queued",
								"check_run_url": base + "/repos/owner/repo/check-runs/999"}}
							if tc.mode == "duplicate-check" {
								jobs[0]["check_run_url"] = checkURL
							}
							if tc.mode == "duplicate-job" {
								jobs[0]["id"] = int64(ciFirstJobID)
							}
							if tc.mode == "moving-total" {
								total++
							}
						default:
							t.Error("unbounded scan")
						}
					}
					switch tc.mode {
					case "missing-check":
						delete(selected, "check_run_url")
					case "list-alias":
						delete(selected, "check_run_url")
						selected["CHECK_RUN_URL"] = checkURL
					case "wrong-check-host":
						selected["check_run_url"] = "https://example.invalid/repos/owner/repo/check-runs/51725241954"
					case "wrong-check-repo":
						selected["check_run_url"] = strings.Replace(checkURL, "/owner/repo/", "/owner/other/", 1)
					case "list-url-query":
						selected["check_run_url"] = checkURL + "?x=1"
					case "wrong-check":
						selected["check_run_url"] = checkURL + "1"
					case "unknown-sibling-check":
						total++
						jobs = append(jobs, map[string]any{"id": 948, "run_id": int64(ciRunID), "status": "queued"})
					case "list-omits-exact-attempt":
						delete(selected, "run_attempt")
					case "wrong-runner-id":
						selected["runner_id"] = runnerID + 1
					case "wrong-runner-name":
						selected["runner_name"] = "runner-other"
					case "terminal-list":
						selected["status"], selected["conclusion"], selected["completed_at"] = "completed", "success", started.Add(time.Second)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"total_count": total, "jobs": jobs})
				case jobPath:
					if r.URL.RawQuery != "" {
						t.Error("unexpected direct job query")
					}
					selected["url"] = base + jobPath
					selected["run_url"] = base + "/repos/owner/repo/actions/runs/" + strconv.FormatInt(ciRunID, 10)
					switch tc.mode {
					case "direct-omits-attempt":
						delete(selected, "run_attempt")
					case "direct-terminal":
						selected["status"], selected["conclusion"], selected["completed_at"] = "completed", "success", started.Add(time.Second)
					case "direct-check-drift":
						selected["check_run_url"] = checkURL + "1"
					case "direct-check-alias":
						delete(selected, "check_run_url")
						selected["CHECK_RUN_URL"] = checkURL
					case "direct-shifted-start":
						selected["started_at"] = started.Add(time.Second)
					case "direct-runner-replaced":
						selected["runner_id"] = runnerID + 1
					case "direct-attempt-drift":
						selected["run_attempt"] = 3
					}
					body, err := json.Marshal(selected)
					if err != nil {
						t.Error(err)
						return
					}
					if tc.mode == "direct-duplicate-check" {
						body = append([]byte(fmt.Sprintf("{\"CHECK_RUN_URL\":%q,", checkURL)), body[1:]...)
					}
					_, _ = w.Write(body)
				default:
					t.Error("must not fetch a Check Run URL or another route", r.URL.Path)
					http.NotFound(w, r)
				}
			})
			base = s.client.base
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var callContext context.Context = ctx
			want := ActiveRunnerCheckRunQuery{
				Attempt:    cihealth.AttemptKey{Source: s.SourceID(), RepositoryID: ciRepoID, WorkflowID: 10, RunID: ciRunID, Attempt: 2},
				CheckRunID: checkID, RunnerID: runnerID, RunnerName: runnerName,
			}
			switch tc.mode {
			case "invalid-worker-precision":
				want.CheckRunID = maxWorkerCheckRunID + 1
			case "wrong-source":
				want.Attempt.Source = "another-source"
			case "already-expired":
				callContext = assignmentDelayedDeadline{callContext, time.Now().Add(-time.Second)}
			}
			got, err := s.ReadActiveRunnerAssignmentForCheckRun(callContext, repo.GarmID, want)
			f, ok := got.FactsForCheckRun(s, repo.GarmID, checkID)
			if reads.Load() != tc.requests {
				t.Fatalf("wrong exact request count: %d, want %d (error %v)", reads.Load(), tc.requests, err)
			}
			if !tc.success {
				if err == nil || ok || f.JobID != 0 {
					t.Fatal("ambiguous proof accepted")
				}
				return
			}
			if err != nil || !ok || f.JobID != ciFirstJobID || f.JobID == checkID || f.RunnerID != runnerID || !f.StartedAt.Equal(started) {
				t.Fatalf("wrong exact join: %+v %v", f, err)
			}
			copySource := *s
			for _, check := range []bool{
				func() bool { _, ok := got.FactsForCheckRun(s, repo.GarmID, checkID+1); return ok }(),
				func() bool { _, ok := got.FactsForCheckRun(&copySource, repo.GarmID, checkID); return ok }(),
				func() bool { _, ok := got.FactsForCheckRun(s, "another-repo", checkID); return ok }(),
			} {
				if check {
					t.Fatal("receipt widened")
				}
			}
			plain := got
			plain.checkRunID = 0
			if _, ok := plain.FactsForCheckRun(s, repo.GarmID, checkID); ok {
				t.Fatal("plain job receipt substituted")
			}
			cancel()
			if _, ok := got.FactsForCheckRun(s, repo.GarmID, checkID); ok {
				t.Fatal("canceled receipt remained usable")
			}
		})
	}
}

func TestExactJobCheckRunLinkRejectsAliasesWithoutDereferencing(t *testing.T) {
	const base = "https://api.github.com"
	const root = base + "/repos/owner/repo/check-runs/"
	for _, path := range []string{
		"0001", "+1", "-1", "0", "1/", "1?x", "1#anchor", "%31", "1/../1",
		"18446744073709551615", " 1", "1 ", "1.0", "1e0",
	} {
		raw, _ := json.Marshal(root + path)
		if _, ok := exactJobCheckRunID(raw, base, repo); ok {
			t.Fatalf("noncanonical Check Run URL accepted: %q", path)
		}
	}
	for _, exact := range []string{"1", "9007199254740999"} {
		raw, _ := json.Marshal(root + exact)
		if id, ok := exactJobCheckRunID(raw, base, repo); !ok || strconv.FormatInt(id, 10) != exact {
			t.Fatal("unrelated exact Check Run URL loses numeric precision")
		}
	}
}

type shiftingAssignmentDeadline struct {
	context.Context
	until   time.Time
	elapsed *atomic.Bool
}

func (c shiftingAssignmentDeadline) Deadline() (time.Time, bool) {
	if c.elapsed.Load() {
		return time.Now().Add(-time.Second), true
	}
	return c.until, true
}

func TestActiveWorkerCheckRunMissingTimerCannotSpendAnotherGET(t *testing.T) {
	const checkID = int64(102030)
	const runnerID = int64(275)
	const runnerName = "runner-original"
	jobPath := "/repos/owner/repo/actions/jobs/" + strconv.FormatInt(ciFirstJobID, 10)
	started := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	for _, tc := range []struct {
		label          string
		elapseResolver int32
		elapsePage     string
		resolvers, get int32
	}{
		{"attempt resolver expires", 1, "", 1, 0},
		{"first page resolver expires", 2, "", 2, 1},
		{"second page resolver expires", 3, "", 3, 2},
		{"direct resolver expires", 4, "", 4, 3},
		{"first page finishes after cutoff", 0, "1", 2, 2},
		{"second page finishes after cutoff", 0, "2", 3, 3},
		{"direct reply finishes after cutoff", 0, "direct", 4, 4},
	} {
		t.Run(tc.label, func(t *testing.T) {
			var reads, resolutions atomic.Int32
			var deadlineElapsed atomic.Bool
			var origin string
			s := ciTestSource(t, func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				p := origin + "/repos/owner/repo/check-runs/"
				member := map[string]any{"id": int64(ciFirstJobID), "run_id": int64(ciRunID), "run_attempt": 2,
					"status": "in_progress", "runner_id": runnerID, "runner_name": runnerName,
					"started_at": started, "completed_at": nil, "conclusion": nil,
					"check_run_url": p + strconv.FormatInt(checkID, 10)}
				switch r.URL.Path {
				case ciFixtureAttempt:
					_, _ = io.WriteString(w, ciRunJSON(ciRepoID))
				case ciFixtureAttempt + "/jobs":
					page := r.URL.Query().Get("page")
					// The HTTP body cannot complete before this handler returns.
					// Initial parent deadline was still live when lookup was derived.
					if page == tc.elapsePage {
						defer deadlineElapsed.Store(true)
					}
					jobs := []map[string]any{member}
					switch page {
					case "1":
						for i := 1; i < CIPerPage; i++ {
							jobs = append(jobs, map[string]any{"id": i, "run_id": int64(ciRunID), "status": "queued",
								"check_run_url": p + strconv.Itoa(1000+i)})
						}
					case "2":
						jobs = []map[string]any{{"id": int64(ciFirstJobID) + 1, "run_id": int64(ciRunID),
							"status": "queued", "check_run_url": p + "2000"}}
					default:
						t.Error("unbounded pagination")
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"total_count": CIPerPage + 1, "jobs": jobs})
				case jobPath:
					if tc.elapsePage == "direct" {
						defer deadlineElapsed.Store(true)
					}
					member["url"] = origin + jobPath
					member["run_url"] = origin + "/repos/owner/repo/actions/runs/" + strconv.FormatInt(ciRunID, 10)
					_ = json.NewEncoder(w).Encode(member)
				default:
					t.Error("unexpected outbound GET")
					http.NotFound(w, r)
				}
			})
			origin = s.client.base
			resolve := s.client.resolve
			s.client.resolve = func(ctx context.Context, ref string) (string, error) {
				if resolutions.Add(1) == tc.elapseResolver {
					deadlineElapsed.Store(true)
				}
				return resolve(ctx, ref)
			}
			// Only the explicit Deadline flips. Err/Done never ascertain
			// it; a previously derived timeout still believes it is live.
			ctx := shiftingAssignmentDeadline{t.Context(), time.Now().Add(time.Minute), &deadlineElapsed}
			want := ActiveRunnerCheckRunQuery{
				Attempt:    cihealth.AttemptKey{Source: s.SourceID(), RepositoryID: ciRepoID, WorkflowID: 10, RunID: ciRunID, Attempt: 2},
				CheckRunID: checkID, RunnerID: runnerID, RunnerName: runnerName,
			}
			got, err := s.ReadActiveRunnerAssignmentForCheckRun(ctx, repo.GarmID, want)
			if _, ok := got.Facts(s, repo.GarmID); err == nil || ok || ctx.Err() != nil || !deadlineElapsed.Load() {
				t.Fatal("the hidden timeout allowed an assignment or test did not exercise it")
			}
			if reads.Load() != tc.get || resolutions.Load() != tc.resolvers {
				t.Fatalf("expired operation made credential or HTTP request: resolver=%d want=%d GET=%d want=%d",
					resolutions.Load(), tc.resolvers, reads.Load(), tc.get)
			}
		})
	}
}

func TestOlderNumericAssignmentKeepsCancellationOnlyLifetime(t *testing.T) {
	started := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	s := ciTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case ciFixtureAttempt:
			_, _ = io.WriteString(w, ciRunJSON(ciRepoID))
		case ciFixtureAttempt + "/jobs":
			job := map[string]any{"id": int64(ciFirstJobID), "run_id": int64(ciRunID), "run_attempt": 2,
				"status": "in_progress", "runner_id": 81, "runner_name": "runner-original", "started_at": started}
			_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "jobs": []map[string]any{job}})
		default:
			t.Error("unexpected legacy read")
			http.NotFound(w, r)
		}
	})
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	var deadlineElapsed atomic.Bool
	ctx := shiftingAssignmentDeadline{parent, time.Now().Add(time.Minute), &deadlineElapsed}
	want := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: s.SourceID(), RepositoryID: ciRepoID,
		WorkflowID: 10, RunID: ciRunID, Attempt: 2}, JobID: ciFirstJobID}
	got, err := s.ReadActiveRunnerAssignment(ctx, repo.GarmID, want)
	if err != nil {
		t.Fatal(err)
	}
	deadlineElapsed.Store(true)
	if f, ok := got.Facts(s, repo.GarmID); !ok || f.JobID != want.JobID {
		t.Fatal("strict Check Run rule changed older numeric receipt timing")
	}
	cancel()
	if _, ok := got.Facts(s, repo.GarmID); ok {
		t.Fatal("existing cancellation behavior lost")
	}
}
