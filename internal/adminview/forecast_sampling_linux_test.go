package adminview

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func sampleRun(run, job string, setup, execution, retirement time.Duration) ciRecordedJob {
	at := time.Unix(1700000000, 0).UTC()
	start := at.Add(setup)
	end := start.Add(execution)
	return ciRecordedJob{
		Source: "fixture", Repository: "r", Workflow: "w", Run: run, Job: job, Attempt: "1",
		Server: "a", Profile: "small", Revision: "1", Conclusion: "success",
		StartedAt: start.Format(time.RFC3339Nano), CompletedAt: end.Format(time.RFC3339Nano),
		Timeline: map[string]time.Time{"queued_at": at, "lane_reserved": at, "released": end.Add(retirement)},
	}
}

func TestIndependentRunSampling(t *testing.T) {
	route := admission.FleetScopeRow{FleetScopeIdentity: admission.FleetScopeIdentity{Host: "a"}, SizeProfile: "small", ProfileSequence: "1"}
	var history ciRecordedHistory
	for _, run := range []string{"1", "2", "3"} {
		history.Jobs = append(history.Jobs, sampleRun(run, "z", time.Minute, time.Hour, time.Minute), sampleRun(run, "a", time.Second, time.Minute, time.Second))
	}
	key := recordedID(history.Jobs[0])
	first := comparable(key, route, history)
	for i := 0; i < len(history.Jobs); i += 2 {
		history.Jobs[i], history.Jobs[i+1] = history.Jobs[i+1], history.Jobs[i]
	}
	second := comparable(key, route, history)
	if !first.enough() || !reflect.DeepEqual(first, second) || first.excluded["sibling"] != 3 {
		t.Fatalf("inconsistent sample %#v / %#v", first, second)
	}
	for _, upper := range []bool{false, true} {
		for _, d := range []durations{first, second} {
			// Second in line after one full occupancy and its own setup.
			wait := 2*percentileDuration(d.setup, upper) + percentileDuration(d.execution, upper) + percentileDuration(d.retirement, upper)
			if wait != 63*time.Second {
				t.Fatalf("upper=%v wait=%v", upper, wait)
			}
		}
	}
	history.Jobs = history.Jobs[:4]
	missing := sampleRun("4", "a", time.Second, time.Minute, time.Second)
	delete(missing.Timeline, "released")
	bad := sampleRun("5", "a", time.Second, -time.Second, time.Second)
	other := history.Jobs[0]
	other.Revision = "2"
	history.Jobs = append(history.Jobs, history.Jobs[0], missing, bad, other)
	d := comparable(key, route, history)
	if d.enough() || d.candidates != 7 || len(d.setup) != 2 || d.excluded["duplicate"] != 1 || d.excluded["missing_retirement"] != 1 || d.excluded["invalid_timeline"] != 1 || d.excluded["sibling"] != 2 {
		t.Fatalf("exclusions %#v", d)
	}
	elapsed := int64(17)
	jobs := []predictedJob{{row: forecast{Key: key, Elapsed: &elapsed}, times: d}}
	simulateQueue(t.Context(), admission.ForecastLedger{}, reportTiming{}, jobs, true)
	if jobs[0].row.High > 0 || *jobs[0].row.Elapsed != elapsed {
		t.Fatal("unsupported estimate obscured elapsed time")
	}
	retry := history.Jobs[0]
	retry.Attempt = "2"
	history.Jobs = append(slices.Clone(history.Jobs), retry)
	if !comparable(key, route, history).enough() {
		t.Fatal("retry missing")
	}
}

func TestDelayedStartAcrossReload(t *testing.T) {
	j := sampleRun("1", "a", 5*time.Second, time.Minute, time.Second)
	key := recordedID(j)
	at := j.Timeline["lane_reserved"]
	book := forecastBook{Site: "fixture"}
	v := forecastView{Rows: []forecast{{Key: key, Observed: at, High: 10}}}
	var feed reportTiming
	check := func(now time.Time, want accuracy) {
		t.Helper()
		book.update(feed, &v, now)
		if got := *v.Accuracy[key.cohort("", "")]; got != want || len(book.Pairs) != 1 || !book.Pairs[0].Prediction.Observed.Equal(at) {
			t.Fatalf("accuracy %+v want %+v", got, want)
		}
	}
	check(at, accuracy{Pending: 1})
	now := at.Add(24 * time.Hour)
	check(now, accuracy{Pending: 1})
	now = now.Add(time.Nanosecond)
	check(now, accuracy{Censored: 1})
	feed.Recorded.Jobs = []ciRecordedJob{j}
	check(now, accuracy{Completed: 1, Inside: 1, Corrected: 1})
	w := reportWorker{config: ReportingConfig{Directory: t.TempDir()}}
	raw, err := json.Marshal(book)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.config.Directory, forecastFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
	book, err = w.loadPairs("fixture")
	if err != nil {
		t.Fatal(err)
	}
	check(now, accuracy{Completed: 1, Inside: 1, Corrected: 1})
	feed.Recorded.Jobs[0].StartedAt = at.Add(time.Minute).Format(time.RFC3339Nano)
	check(now, accuracy{Censored: 1, Conflicts: 1})
	feed.Recorded.Jobs[0] = j
	check(now, accuracy{Censored: 1, Conflicts: 1})
	for _, status := range []string{"cancelled", "skipped"} {
		book.Pairs = nil
		feed = reportTiming{View: ciTimingView{Attempts: []ciAttemptView{{Source: j.Source, RepoID: j.Repository, Workflow: j.Workflow, Run: j.Run, Attempt: j.Attempt, Jobs: []ciJobView{{ID: j.Job, Status: status}}}}}}
		check(at, accuracy{Censored: 1})
		feed.Recorded.Jobs = []ciRecordedJob{j}
		if status == "cancelled" {
			check(now, accuracy{Completed: 1, Inside: 1, Corrected: 1})
		} else {
			check(now, accuracy{Censored: 1, Conflicts: 1})
		}
	}
}
