package cihealthsource

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// ResourceReviewTargets names only the exact committed workflow generations
// authorized by this particular positive timing cycle. They are input to a
// separately owned, local cohort/usage reader, never evidence of coverage.
func (l WorkflowTrendsSnapshot) ResourceReviewTargets() (time.Time, []HistoryExpectation, bool) {
	if !l.Current() || len(l.workflows) != len(l.targets) {
		return time.Time{}, nil, false
	}
	return l.version.at, append([]HistoryExpectation(nil), l.targets...), true
}

// ResourceDeadline bounds previously issued browser views as well as new reads.
func (l WorkflowTrendsSnapshot) ResourceDeadline() time.Time {
	if !l.Current() {
		return time.Time{}
	}
	deadline := l.expiresAt
	if d, ok := l.caller.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	return deadline.UTC()
}

// ReviewResourceSelection joins producer-supplied data against the held timing
// owner's real persisted revisions. No raw timing store escapes to the producer.
func (l WorkflowTrendsSnapshot) ReviewResourceSelection(ctx context.Context, sel cihealth.WorkflowResourceSelection) (cihealth.JobSizingAdvisory, cihealth.WorkflowResourceHistory, func() bool, error) {
	fail := func() (cihealth.JobSizingAdvisory, cihealth.WorkflowResourceHistory, func() bool, error) {
		return cihealth.JobSizingAdvisory{}, cihealth.WorkflowResourceHistory{}, nil, ErrCycleHistory
	}
	if ctx == nil || ctx.Err() != nil || !l.Current() || !sel.Window.AsOf.Equal(l.version.at) {
		return fail()
	}
	authorized := false
	for _, t := range l.targets {
		if t.Scope == cihealth.HistoryScope(sel.Key.Scope) && t.Cursor == sel.Cursor {
			authorized = true
			break
		}
	}
	if !authorized {
		return fail()
	}
	// The cell's history pointer is stable for the lifetime of the owner.
	// ReviewRetainedWorkflowResources rechecks membership, cursor and revision.
	bounded, cancel := context.WithDeadline(ctx, l.expiresAt)
	defer cancel()
	a, h, rev, err := l.cell.history.history.ReviewRetainedWorkflowResources(bounded, sel)
	current := func() bool { return l.Current() && rev.Current() }
	if err != nil || !current() {
		return fail()
	}
	return a, h, current, nil
}
