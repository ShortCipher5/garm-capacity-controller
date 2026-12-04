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

const defSHA = "0123456789abcdef0123456789abcdef01234567"
const defRunPath = ".github/workflows/ci.yml@main"

func defRun(refs string) string {
	base := strings.TrimSuffix(ciRunJSON(ciRepoID), "}") + ` ,"path":".github/workflows/ci.yml@main","head_sha":"not-a-workflow-digest"`
	if refs != "" {
		base += `,"referenced_workflows":` + refs
	}
	return base + "}"
}
func defRef(selector, sha, ref string) string {
	w := map[string]string{"path": "lib/actions/.github/workflows/base.yml@" + selector, "sha": sha}
	if ref != "" {
		w["ref"] = ref
	}
	b, _ := json.Marshal(w)
	return string(b)
}
func defJob(id int64, checkURL string) string {
	j := map[string]any{"id": id, "run_id": int64(ciRunID), "run_attempt": 2, "name": "same matrix name", "runner_id": 47}
	if checkURL != "" {
		j["check_run_url"] = checkURL
	}
	b, _ := json.Marshal(j)
	return string(b)
}

func TestAttemptDefinitionInputsActualReader(t *testing.T) {
	refs := "[" + defRef("main", defSHA, "refs/heads/main") + "," + defRef(defSHA, defSHA, "") + "]"
	calls := 0
	src := ciTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "GET" || r.Header.Get("X-GitHub-Api-Version") != "2026-03-10" || r.Header.Get("Authorization") != "Bearer synthetic-test-token" {
			t.Error("unexpected method or auth")
		}
		switch r.URL.Path {
		case ciFixtureAttempt:
			// Reference ordering isn't a change.
			if calls == 7 {
				io.WriteString(w, defRun("["+defRef(defSHA, defSHA, "")+","+defRef("main", defSHA, "refs/heads/main")+"]"))
				return
			}
			io.WriteString(w, defRun(refs))
		case ciFixtureAttempt + "/jobs":
			q := r.URL.Query()
			if q.Get("per_page") != "50" || len(q) != 2 {
				t.Errorf("wrong query %v", q)
			}
			var rows []string
			start, n := 0, 50
			if q.Get("page") == "2" {
				start, n = 50, 1
			} else if q.Get("page") != "1" {
				t.Error("unexpected page")
				return
			}
			for i := start; i < start+n; i++ {
				u := ""
				if i%2 == 0 {
					u = "https://" + r.Host + "/repos/owner/repo/check-runs/" + strconv.FormatInt(ciFirstJobID+101+int64(i), 10)
				}
				rows = append(rows, defJob(ciFirstJobID+int64(i), u))
			}
			fmt.Fprintf(w, `{"total_count":51,"jobs":[%s]}`, strings.Join(rows, ","))
		default:
			t.Errorf("unexpected URL fetched %s", r.URL)
		}
	})
	a, err := src.ReadCIAttempt(context.Background(), repo.GarmID, ciRunID, 2)
	if err != nil {
		t.Fatal(err)
	}
	d, err := src.ReadCIAttemptDefinitionInputs(context.Background(), a)
	if err != nil || calls != 7 || d.SourceID != src.SourceID() || d.RepositoryID != ciRepoID || d.RunID != ciRunID || d.Attempt != 2 || d.WorkflowID != 10 || d.ReportedWorkflowPath != defRunPath || !d.ReferencesReported || len(d.ReferencedWorkflows) != 2 || d.ReferencedWorkflows[0].Ref != "" || d.ReferencedWorkflows[1].SHA != defSHA || len(d.Jobs) != 51 || d.Jobs[0] != (CIJobCheckLink{ciFirstJobID, ciFirstJobID + 101}) || d.Jobs[1].CheckRunID != 0 || d.Jobs[50].JobID != ciFirstJobID+50 || d.ObservedAt.IsZero() {
		t.Fatalf("bad evidence: jobs=%d calls=%d err=%v", len(d.Jobs), calls, err)
	}

	key := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: src.id, RepositoryID: ciRepoID, WorkflowID: 10, RunID: ciRunID, Attempt: 2}, JobID: ciFirstJobID}
	d.Jobs[0].CheckRunID = 1
	d.SourceID = "mutated public projection"
	if check, valid := d.workflowJobSeal.exactJob(key, ciArtifactNow()); !valid || check != ciFirstJobID+101 {
		t.Fatal("the public projection changed the exact private check-run binding")
	}
	key.JobID++
	if _, valid := d.workflowJobSeal.exactJob(key, ciArtifactNow()); valid {
		t.Fatal("an absent check-run ID minted proof")
	}
}

func TestAttemptDefinitionInputsRefusesAmbiguity(t *testing.T) {
	for _, tc := range []string{"omitted", "null", "empty", "old reader", "expired", "wrong repo after", "repo alias after", "duplicate repo ID after", "path traversal", "bare path", "zero SHA", "changed after", "ref alias", "duplicate ref", "ref cap", "bad pin", "job count cap", "job paged drift", "same-count job drift", "check link drift", "stable reordered jobs", "job duplicate", "check duplicate", "wrong run", "wrong attempt", "no explicit attempt", "link host", "link repo", "link query", "link case alias", "link escaped", "link leading zero", "link overflow"} {
		t.Run(tc, func(t *testing.T) {
			pass := tc == "omitted" || tc == "null" || tc == "empty" || tc == "bare path" || tc == "stable reordered jobs"
			reads, jobReads := 0, 0
			src := ciTestSource(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case ciFixtureAttempt:
					reads++
					refs := "[]"
					switch tc {
					case "omitted":
						refs = ""
					case "null":
						refs = "null"
					case "changed after":
						if reads >= 3 {
							refs = "[" + defRef("main", defSHA, "") + "]"
						}
					case "ref alias":
						refs = "[" + strings.Replace(defRef("main", defSHA, ""), `"sha"`, `"Sha"`, 1) + "]"
					case "duplicate ref":
						refs = "[" + defRef("main", defSHA, "") + "," + defRef("main", defSHA, "") + "]"
					case "ref cap":
						refs = "[" + strings.TrimSuffix(strings.Repeat(defRef("x", defSHA, "")+",", 65), ",") + "]"
					case "zero SHA":
						refs = "[" + defRef("main", strings.Repeat("0", 40), "") + "]"
					case "bad pin":
						refs = "[" + defRef(strings.Repeat("b", 40), defSHA, "") + "]"
					}
					run := defRun(refs)
					if tc == "repo alias after" && reads >= 3 {
						run = strings.Replace(run, `"full_name"`, `"FULL_NAME"`, 1)
					}
					if tc == "duplicate repo ID after" && reads >= 3 {
						run = strings.Replace(run, `"repository":{`, `"repository":{"id":4,`, 1)
					}
					if tc == "path traversal" {
						run = strings.Replace(run, defRunPath, ".github/workflows/ci.yml@../main", 1)
					}
					if tc == "bare path" {
						run = strings.Replace(run, defRunPath, ".github/workflows/ci.yml", 1)
					}

					if tc == "wrong repo after" && reads >= 3 {
						run = strings.Replace(run, "owner/repo", "owner/other", 1)
					}
					io.WriteString(w, run)
				case ciFixtureAttempt + "/jobs":
					jobReads++
					url := "https://" + r.Host + "/repos/owner/repo/check-runs/15"
					switch tc {
					case "link host":
						url = "https://example.invalid/repos/owner/repo/check-runs/15"
					case "link repo":
						url = strings.Replace(url, "owner/repo", "fake/repo", 1)
					case "link query":
						url += "?x=2"
					case "link escaped":
						url = strings.Replace(url, "/15", "/%31%35", 1)
					case "link leading zero":
						url = strings.Replace(url, "/15", "/015", 1)
					case "link overflow":
						url = strings.Replace(url, "/15", "/9999999999999999999999", 1)
					}
					job, n := defJob(7, url), 1
					switch tc {
					case "same-count job drift":
						if jobReads == 2 {
							job = defJob(8, url)
						}
					case "check link drift":
						if jobReads == 2 {
							job = defJob(7, "")
						}
					case "stable reordered jobs":
						n = 2
						other := defJob(8, "")
						if jobReads == 1 {
							job = other + "," + job
						} else {
							job += "," + other
						}
					case "job duplicate":
						job += "," + defJob(7, "")
						n = 2
					case "check duplicate":
						job += "," + defJob(8, url)
						n = 2
					case "wrong run":
						job = strings.Replace(job, fmt.Sprint(ciRunID), "3", 1)
					case "wrong attempt":
						job = strings.Replace(job, `"run_attempt":2`, `"run_attempt":3`, 1)
					case "no explicit attempt":
						job = strings.Replace(job, `"run_attempt":2`, `"extra":2`, 1)
					case "link case alias":
						job = strings.Replace(job, `"check_run_url"`, `"Check_Run_Url"`, 1)
					case "job count cap", "job paged drift":
						n = 257
						var items []string
						for i := range 50 {
							items = append(items, defJob(int64(i)+1, ""))
						}
						job = strings.Join(items, ",")
						if tc == "job paged drift" {
							n = 51
							if r.URL.Query().Get("page") == "2" {
								n = 52
								job = defJob(99, "") + "," + defJob(100, "")
							}
						}
					}
					fmt.Fprintf(w, `{"total_count":%d,"jobs":[%s]}`, n, job)
				default:
					t.Errorf("unexpected fetch %s", r.URL)
				}
			})
			a, err := src.ReadCIAttempt(context.Background(), repo.GarmID, ciRunID, 2)
			if err != nil {
				t.Fatal(err)
			}
			if tc == "old reader" {
				a.source = nil
			}
			if tc == "expired" {
				a.minted = a.minted.Add(-3 * time.Minute)
				a.at = a.minted.UTC()
			}
			d, err := src.ReadCIAttemptDefinitionInputs(context.Background(), a)
			if tc == "stable reordered jobs" {
				if err != nil || len(d.Jobs) != 2 || d.Jobs[0].JobID != 7 || d.Jobs[1].JobID != 8 {
					t.Fatalf("stable membership rejected: %+v %v", d, err)
				}
			} else if pass {
				if err != nil || len(d.Jobs) != 1 || d.ReferencesReported != (tc == "empty" || tc == "bare path") {
					t.Fatalf("absent vs empty: %+v %v", d, err)
				}
			} else if err == nil || d.SourceID != "" || len(d.Jobs) != 0 || len(d.ReferencedWorkflows) != 0 {
				t.Fatalf("partial/ambiguous output: %+v err=%v", d, err)
			}
		})
	}
}

// This models GitHub's documented reusable-workflow resolution policy. It is
// not a live provider qualification or proof of a reusable revision per job.
func TestAttemptDefinitionInputsKeepsSelectiveAndFullRerunsSeparate(t *testing.T) {
	ctx := context.Background()
	const newSHA = "1123456789abcdef0123456789abcdef01234567"
	attemptRoot := strings.TrimSuffix(ciFixtureAttempt, "/2") + "/"
	type fixtureAttempt struct {
		sha  string
		jobs []int64
	}
	attempts := map[string]fixtureAttempt{
		"1": {defSHA, []int64{701, 702}},
		"2": {defSHA, []int64{711}}, // Selective replay omits the unaffected sibling.
		"3": {newSHA, []int64{721, 722}},
	}
	var mixPreviousJob atomic.Bool
	src := ciTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		rest, ok := strings.CutPrefix(r.URL.Path, attemptRoot)
		attempt, suffix, _ := strings.Cut(rest, "/")
		data, found := attempts[attempt]
		if !ok || !found {
			t.Errorf("unexpected attempt URL: %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch suffix {
		case "":
			body := defRun("[" + defRef("main", data.sha, "refs/heads/main") + "]")
			io.WriteString(w, strings.Replace(body, `"run_attempt":2`, `"run_attempt":`+attempt, 1))
		case "jobs":
			rows := make([]string, 0, len(data.jobs))
			for _, id := range data.jobs {
				link := fmt.Sprintf("https://%s/repos/owner/repo/check-runs/%d", r.Host, id+1000)
				rows = append(rows, strings.Replace(defJob(id, link), `"run_attempt":2`, `"run_attempt":`+attempt, 1))
			}
			if mixPreviousJob.Load() && attempt == "2" {
				rows = append(rows, strings.Replace(defJob(702, ""), `"run_attempt":2`, `"run_attempt":1`, 1))
			}
			fmt.Fprintf(w, `{"total_count":%d,"jobs":[%s]}`, len(rows), strings.Join(rows, ","))
		default:
			t.Errorf("unexpected attempt suffix %q", suffix)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	read := func(number int64) (CIAttemptDefinitionInputs, error) {
		a, err := src.ReadCIAttempt(ctx, repo.GarmID, ciRunID, number)
		if err != nil {
			t.Fatal(err)
		}
		return src.ReadCIAttemptDefinitionInputs(ctx, a)
	}
	for number := int64(1); number <= 3; number++ {
		want := attempts[strconv.FormatInt(number, 10)]
		got, err := read(number)
		if err != nil || got.Attempt != number || got.RunID != ciRunID ||
			len(got.ReferencedWorkflows) != 1 || got.ReferencedWorkflows[0].SHA != want.sha ||
			len(got.Jobs) != len(want.jobs) {
			t.Fatalf("attempt %d: %+v, error %v", number, got, err)
		}
		for index, id := range want.jobs {
			if got.Jobs[index] != (CIJobCheckLink{id, id + 1000}) {
				t.Fatalf("attempt %d joined wrong job/check run: %+v", number, got.Jobs)
			}
		}
	}
	mixPreviousJob.Store(true)
	if got, err := read(2); err == nil || got.SourceID != "" || len(got.Jobs) != 0 {
		t.Fatalf("mixed-attempt result was accepted: %+v, error %v", got, err)
	}
}

// cloudbase/garm run 45721148350 returned an action_required first attempt
// with jobs: [], then a successful retry with three distinct job records.
func TestAttemptDefinitionInputsKeepsEmptyTerminalAttemptSeparate(t *testing.T) {
	ctx := context.Background()
	first := strings.TrimSuffix(ciFixtureAttempt, "/2") + "/1"
	terminalRun := strings.Replace(defRun("[]"), `"status":"in_progress","conclusion":null`, `"status":"completed","conclusion":"success"`, 1)
	src := ciTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case first:
			body := strings.Replace(terminalRun, `"run_attempt":2`, `"run_attempt":1`, 1)
			io.WriteString(w, strings.Replace(body, `"conclusion":"success"`, `"conclusion":"action_required"`, 1))
		case first + "/jobs":
			io.WriteString(w, `{"total_count":0,"jobs":[]}`)
		case ciFixtureAttempt:
			io.WriteString(w, terminalRun)
		case ciFixtureAttempt + "/jobs":
			rows := make([]string, 0, 3)
			for id := int64(801); id <= 803; id++ {
				rows = append(rows, strings.TrimSuffix(defJob(id, ""), "}")+`,"status":"completed","conclusion":"success"}`)
			}
			fmt.Fprintf(w, `{"total_count":3,"jobs":[%s]}`, strings.Join(rows, ","))
		default:
			t.Errorf("unexpected attempt URL: %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	})

	// Read the successful retry first, so accidental latest-attempt fallback
	// or reader-side reuse cannot turn its jobs into first-attempt evidence.
	for _, tc := range []struct {
		attempt    int64
		conclusion string
		jobCount   int
	}{{2, "success", 3}, {1, "action_required", 0}} {
		a, err := src.ReadCIAttempt(ctx, repo.GarmID, ciRunID, tc.attempt)
		if err != nil || a.Run().Status != "completed" || a.Run().Conclusion != tc.conclusion {
			t.Fatalf("attempt %d outcome: %+v, error %v", tc.attempt, a.Run(), err)
		}
		d, err := src.ReadCIAttemptDefinitionInputs(ctx, a)
		if err != nil || d.Attempt != tc.attempt || d.RunID != ciRunID || d.Jobs == nil || len(d.Jobs) != tc.jobCount {
			t.Fatalf("attempt %d membership: %+v, error %v", tc.attempt, d, err)
		}
		p, err := src.ListCIAttemptJobs(ctx, a, 1)
		if err != nil || p.NextPage != 0 || p.TotalCount != tc.jobCount || p.Jobs == nil || len(p.Jobs) != tc.jobCount {
			t.Fatalf("attempt %d timing reader: %+v, error %v", tc.attempt, p, err)
		}
	}
}
