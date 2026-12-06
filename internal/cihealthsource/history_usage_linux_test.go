package cihealthsource

import (
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestRetainedUsageSelectionUsesLatestJobMembershipPerExactAttempt(t *testing.T) {
	at := time.Now().UTC()
	key := cihealth.AttemptKey{Source: "fixture", RepositoryID: 1, WorkflowID: 2, RunID: 3, Attempt: 2}
	attempt := func(key cihealth.AttemptKey, asOf time.Time, ids ...int64) cihealth.AttemptFacts {
		out := cihealth.AttemptFacts{Key: key, AsOf: asOf}
		for _, id := range ids {
			out.Jobs = append(out.Jobs, cihealth.JobFacts{Key: cihealth.JobKey{Attempt: key, JobID: id}, Clock: cihealth.Clock{Phase: cihealth.Completed}})
		}
		return out
	}
	initial := key
	initial.Attempt = 1
	old := key
	old.RunID++
	from := at.Add(-time.Hour)
	rows := []cihealth.AttemptFacts{
		attempt(key, at, 5), attempt(initial, at.Add(-time.Second), 5),
		attempt(key, at.Add(-time.Minute), 5, 6), attempt(old, from.Add(-time.Nanosecond), 7),
	}
	cursor := cihealth.HistoryCursor{Revision: 4}
	got, limited := selectRetainedUsageJobs(rows, cursor, from)
	if limited || len(got) != 2 || got[0].job != (cihealth.JobKey{Attempt: key, JobID: 5}) ||
		got[1].job != (cihealth.JobKey{Attempt: initial, JobID: 5}) || got[0].cursor != cursor {
		t.Fatalf("usage selection duplicated or mixed attempts: %+v", got)
	}
	many := attempt(key, at)
	for i := range MaxRetainedUsageJobs + 1 {
		many.Jobs = append(many.Jobs, attempt(key, at, int64(i+1)).Jobs[0])
	}
	if got, limited := selectRetainedUsageJobs([]cihealth.AttemptFacts{many}, cursor, from); len(got) != MaxRetainedUsageJobs || !limited {
		t.Fatalf("expected an explicit bounded usage selection: len=%d limited=%t", len(got), limited)
	}
}
