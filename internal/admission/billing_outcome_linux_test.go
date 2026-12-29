package admission

import (
	"testing"
	"time"
)

func TestBillingIncludesInstantCompletions(t *testing.T) {
	at := time.Unix(10, 0)
	fact := guardedDirJobFact{StartedAt: at, CompletedAt: at}
	fact.Job.Attempt.WorkflowID = 1
	fact.Job.Attempt.Attempt = 1
	fact.Job.Attempt.RunID = 1
	for _, result := range []string{"success", "failure"} {
		fact.Conclusion = result
		if !fact.billableOutcome("1") || fact.billableOutcome("2") {
			t.Fatal(result)
		}
	}
	fact.CompletedAt = at.Add(-time.Nanosecond)
	if fact.billableOutcome("1") {
		t.Fatal("inverted timeline")
	}
}
