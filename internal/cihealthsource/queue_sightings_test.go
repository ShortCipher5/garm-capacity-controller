package cihealthsource

import (
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestQueueSightingBoundsStayOnTheExactJobAndSurviveCompletion(t *testing.T) {
	now := time.Now().UTC()
	first := cihealth.AttemptKey{Source: "fixture", RepositoryID: 1, WorkflowID: 2, RunID: 3, Attempt: 1}
	cycle := func(key cihealth.AttemptKey, phase cihealth.Phase, seen, start, end time.Time) Cycle {
		return Cycle{state: CycleObserved, observedAt: seen, facts: []cihealth.AttemptFacts{
			{Key: key, AsOf: seen, Jobs: []cihealth.JobFacts{{Key: cihealth.JobKey{Attempt: key, JobID: 5}, Clock: cihealth.Clock{Phase: phase, ObservedAt: seen, StartedAt: start, CompletedAt: end}}}},
		}}
	}
	var q QueueSightings
	var zero time.Time
	check := func(c Cycle, want time.Time) {
		t.Helper()
		got := q.Observe(c)
		if !got.facts[0].Jobs[0].FirstQueuedObservedAt.Equal(want) || !c.facts[0].Jobs[0].FirstQueuedObservedAt.IsZero() {
			t.Fatal("wrong witness or mutated source facts")
		}
	}
	check(cycle(first, cihealth.Queued, now, zero, zero), zero)
	check(cycle(first, cihealth.Queued, now.Add(time.Minute), zero, zero), now)
	start := now.Add(2 * time.Minute)
	check(cycle(first, cihealth.Running, start.Add(time.Minute), start, zero), now)
	check(cycle(first, cihealth.Completed, start.Add(3*time.Minute), start, start.Add(2*time.Minute)), now)
	retry := first
	retry.Attempt++
	check(cycle(retry, cihealth.Running, start.Add(4*time.Minute), start, zero), zero)
	check(cycle(first, cihealth.Running, start.Add(5*time.Minute), start, zero), zero)
}
