package cihealthsource

import (
	"context"
	"encoding/json"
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

func TestRetainedWorkflowUsageReadsOriginalAttemptFromQualifiedFixture(t *testing.T) {
	ctx := t.Context()
	start := time.Now().UTC().Add(-30 * time.Second)
	window := [2]time.Time{start, start.Add(8 * time.Second)}
	env := setupUsageCollect(t)
	env.github.setWindow(window)
	env.seed(t, window)
	stub := env.stubWindow(window, []uint64{0, 0, 0}, []uint64{32 << 20, 64 << 20, 48 << 20})
	if reason := collectUsage(t, env.collector(stub), env.cursor, env.job, env.rowID); reason != cihealth.UsageOmissionNone {
		t.Fatalf("fixture did not attach original usage: %s", reason)
	}
	old, found, err := env.store.Read(ctx, env.job)
	if err != nil || !found {
		t.Fatalf("missing fixture evidence: %v", err)
	}

	// The live cycle sees a different attempt with the same fixture job ID.
	// The historical path must keep the evidence on the earlier attempt.
	env.github.attempt.Store(env.job.Attempt.Attempt + 1)
	cycle, err := ReadCycle(ctx, env.github.source, []string{usageGarmRepo}, start.Add(-time.Hour), time.Now().UTC())
	facts := cycle.Facts()
	if err != nil || cycle.State() != CycleObserved || len(facts) != 1 || len(facts[0].Jobs) != 1 || facts[0].Key == env.job.Attempt {
		t.Fatalf("fixture did not observe the later attempt: %v", err)
	}
	key := env.job.Attempt
	scope := cihealth.HistoryScope{Source: key.Source, RepositoryID: key.RepositoryID, WorkflowID: key.WorkflowID}
	reviewed := []HistoryExpectation{{Scope: scope, Cursor: env.cursor}}
	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()
	owner := &OwnedCycleHistory{cell: &ownedCycleHistoryCell{
		history: env.cycleHist, startup: reviewed, lifetime: lifetime, cancel: cancel,
	}}
	background, err := owner.BindBackgroundWithTrends(env.github.source, reviewed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := background.PersistCycle(ctx, cycle); err != nil {
		t.Fatal(err)
	}
	result, err := background.SummarizeObservedTrendsWithUsage(ctx, cycle, env.store)
	if err != nil {
		t.Fatal(err)
	}
	jobs, _, limited := result.RetainedUsage()
	if limited || len(jobs) != 2 || jobs[0].Job != facts[0].Jobs[0].Key || jobs[1].Job != env.job {
		t.Fatalf("readback lost exact historical membership: %+v", jobs)
	}
	var latest, retained cihealth.Wire
	if json.Unmarshal(jobs[0].Wire, &latest) != nil || latest.State != cihealth.VerifiedUsageUnavailable || latest.Measured != nil ||
		json.Unmarshal(jobs[1].Wire, &retained) != nil || retained.State != cihealth.VerifiedUsageVerified || retained.Measured == nil ||
		retained.Measured.CPU == nil || retained.Measured.CPU.AverageMilliCPU != "0" || retained.Measured.RAM == nil ||
		retained.Measured.RAM.SamplePeakBytes != "67108864" || retained.Measured.Disk.State != cihealth.VerifiedUsageUnavailable ||
		retained.AsOf == nil || !retained.AsOf.Equal(old.EvidenceAsOf) {
		t.Fatalf("wrong historical resource evidence: %+v", jobs)
	}
	if err := env.store.SetEnrolled(ctx, cihealth.UsageAttachmentScope{Source: key.Source, RepositoryID: key.RepositoryID}, false); err != nil {
		t.Fatal(err)
	}
	if result.RetainedUsageCurrent() || !result.Current() {
		t.Fatal("revocation did not withdraw usage independently of timing history")
	}
}

func TestCompletedHistoryDetailsKeepLatestExactAttemptWithinBounds(t *testing.T) {
	at := time.Now().UTC()
	from := at.Add(-14 * 24 * time.Hour)
	k := cihealth.AttemptKey{Source: "local", RepositoryID: 1, WorkflowID: 2, RunID: 9007199254740993, Attempt: 2}
	fact := func(key cihealth.AttemptKey, phase cihealth.Phase, seen time.Time, jobs int) cihealth.AttemptFacts {
		out := cihealth.AttemptFacts{Key: key, AsOf: seen, Clock: cihealth.Clock{Phase: phase}}
		for i := range jobs {
			out.Jobs = append(out.Jobs, cihealth.JobFacts{Key: cihealth.JobKey{Attempt: key, JobID: int64(i + 1)}, CreatedAt: seen,
				Steps: []cihealth.StepFacts{{}}})
		}
		return out
	}
	initial := k
	initial.Attempt = 1
	rows := []cihealth.AttemptFacts{fact(k, cihealth.Running, at, 3), fact(initial, cihealth.Completed, from, 65), fact(k, cihealth.Completed, from, 2)}
	got, limited := selectCompletedDetails(rows, from)
	if len(got) != 1 || got[0].Key != initial || !limited || len(got[0].Jobs) != 64 || len(got[0].Jobs[0].Steps) != 0 ||
		!got[0].Jobs[0].CreatedAt.IsZero() || len(rows[1].Jobs[0].Steps) != 1 {
		t.Fatalf("unexpected retained history membership: %d attempts limited=%v", len(got), limited)
	}
	if old, _ := selectCompletedDetails(rows, from.Add(time.Nanosecond)); len(old) != 0 {
		t.Fatal("displayed out-of-window row")
	}
}
