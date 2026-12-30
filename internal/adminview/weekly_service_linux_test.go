package adminview

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestWeeklyOriginalTargetSurvivesMidwaitReclassification(t *testing.T) {
	from := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	end := from.AddDate(0, 0, 7)
	j := ciRecordedJob{Source: "fixture", Repository: "10", Workflow: "20", Job: "30", Attempt: "1", Run: "40", GroupID: "group"}
	queued := targetScope{Revision: 1, Group: j.GroupID, P95: 40, Max: 60}
	assigned := targetScope{Revision: 2, Group: j.GroupID, P95: 10, Max: 20}
	o := periodObjective("a", j, targetSample{Key: recordedID(j), Queued: &queued, Assigned: &assigned})
	b := periodBook{Jobs: map[string]periodJob{
		"original": {At: from.Unix(), Repo: "a", Wait: 80, Objective: o},
		"partial":  {At: from.Unix(), Repo: "a", Wait: -1},
		"other":    {At: from.Unix(), Repo: "b", Wait: 1, Objective: &observedObjective{Job: "unrelated"}},
	}}
	p := PeriodSchedule{Period: "weekly", Zone: "UTC", Scope: "repository/a"}
	v := admission.ForecastLedger{At: end.Add(-time.Minute)}
	v.Policy.Revision = 3
	v.Policy.Targets = &admission.QueueTargets{Version: 1, Rules: []admission.QueueTarget{{Group: "group", P95: 90, Max: 100}}}
	observeClosingClasses(&b, []PeriodSchedule{p}, v)
	v.At = end
	v.Policy.Revision++
	observeClosingClasses(&b, []PeriodSchedule{p}, v)
	w := weekReview(b.Jobs, p.Scope, from, end)
	if w.Observed != 2 || w.Covered != 1 || w.Met != 0 || w.Reclassified != 1 || len(w.Rows) != 2 {
		t.Fatalf("weekly scope %+v", w)
	}
	r := w.Rows[0]
	if r.Queued.Maximum != 60 || r.Assigned.Maximum != 20 || r.Closing.Revision != 3 || r.Outcome != "breached" || r.Retrospective != "met" {
		t.Fatalf("revision rewrote history %+v", r)
	}
	raw, err := json.Marshal(w)
	if err != nil || strings.Contains(string(raw), "unrelated") {
		t.Fatal("foreign job visible")
	}
}
