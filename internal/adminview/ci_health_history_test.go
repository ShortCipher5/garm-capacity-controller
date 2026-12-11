package adminview

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
)

func TestCIHealthHistoryProjectionShowsExactCompletedCoverage(t *testing.T) {
	in := cihealth.RetainedTrendWindow{Initial: cihealth.RetainedTrendBucket{
		Runs:     2,
		Attempts: cihealth.RetainedTrendMetric{Observed: 2, Completed: 2, Success: 1, Failure: 1},
		Jobs: cihealth.RetainedTrendMetric{Observed: 3, Completed: 2, Success: 1, Failure: 1, Other: 1,
			Duration: &cihealth.TrendDurations{Samples: 1}},
	}}
	raw, err := json.Marshal(ciHistoryWindowView(in))
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Initial map[string]json.RawMessage `json:"initial"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"attempts": `{"observed":2,"success":1,"failure":1,"other":0,"active":0,"unknown":0,"completed":2}`,
		"jobs":     `{"observed":3,"success":1,"failure":1,"other":1,"active":0,"unknown":0,"completed":2,"duration":{"samples":1,"mean_ns":"0","p50_ns":"0","p95_ns":"0"}}`,
		"steps":    `{"observed":0,"success":0,"failure":0,"other":0,"active":0,"unknown":0,"completed":0}`,
	} {
		if got := string(wire.Initial[key]); got != want {
			t.Errorf("%s: got %s; want %s", key, got, want)
		}
	}
}

func TestRetainedUsageProjectionRejectsForeignAndDuplicateJobs(t *testing.T) {
	now := time.Now().UTC()
	scope := cihealth.TrendScope{Source: "fixture", RepositoryID: 9007199254740993, WorkflowID: 7}
	approved := map[cihealth.TrendScope]bool{scope: true}
	row := cihealthsource.RetainedJobUsage{
		Job:  cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: scope.Source, RepositoryID: scope.RepositoryID, WorkflowID: scope.WorkflowID, RunID: 8, Attempt: 1}, JobID: 9007199254740995},
		Wire: json.RawMessage(`{"state":"unavailable","as_of":null,"reason":"collection_unavailable"}`),
	}
	project := func(jobs ...cihealthsource.RetainedJobUsage) []byte {
		return projectRetainedUsage(jobs, false, approved, now, now.Add(time.Minute), now.Add(2*time.Minute))
	}
	retry := row
	retry.Job.Attempt.Attempt = 2
	var decoded ciRetainedUsageView
	if raw := project(row, retry); json.Unmarshal(raw, &decoded) != nil || len(decoded.Jobs) != 2 ||
		decoded.Jobs[0].Repository != "9007199254740993" || decoded.Jobs[0].Job != "9007199254740995" ||
		decoded.Jobs[0].Attempt == decoded.Jobs[1].Attempt {
		t.Fatalf("exact identities were lost: %s", raw)
	}
	if raw := project(row, row); raw != nil {
		t.Fatalf("duplicate exact job was published: %s", raw)
	}
	foreign := row
	foreign.Job.Attempt.RepositoryID++
	if raw := project(row, foreign); raw != nil {
		t.Fatalf("foreign scope was published: %s", raw)
	}
}
