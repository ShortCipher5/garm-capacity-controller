package cihealth

import (
	"context"
	"os"
)

// WorkflowExecutionEvidence contains the inputs timing history cannot prove.
// The source owner binds them to exact numeric jobs, never to response order,
// a display name, a runner allocation limit, or matching timestamps.
type WorkflowExecutionEvidence struct {
	Key       WorkflowResourceKey
	Shape     JobSizingShape
	Risks     JobSizingRisk
	RiskKnown bool
	Usage     *VerifiedJobUsageRecord
}

type WorkflowResourceSelection struct {
	Key          WorkflowResourceKey
	Shape        JobSizingShape
	Window       JobSizingReviewWindow
	Coverage     TrendCoverage // independently established upstream enumeration
	Reviewed     bool
	Capabilities AttributionCapabilityMatrix
	Cursor       HistoryCursor
	Executions   map[JobKey]WorkflowExecutionEvidence
}

// WorkflowHistoryRevision is an opaque, nonblocking display fence. A new
// timing commit, closed/replaced owner or in-flight writer invalidates a read.
type WorkflowHistoryRevision struct {
	owner *History
	file  *os.File
}

func (r WorkflowHistoryRevision) Current() bool {
	h := r.owner
	if h == nil || r.file == nil || !h.mu.TryLock() {
		return false
	}
	defer h.mu.Unlock()
	return !h.failed && h.currentFD == r.file
}

// ReviewRetainedWorkflowResources joins #384's bounded, current job set with
// exact verified usage. Never let the subset with available counters select
// the cohort. If an unclassified job might belong, comparisons are withheld.
func (h *History) ReviewRetainedWorkflowResources(ctx context.Context, in WorkflowResourceSelection) (JobSizingAdvisory, WorkflowResourceHistory, WorkflowHistoryRevision, error) {
	fail := func() (JobSizingAdvisory, WorkflowResourceHistory, WorkflowHistoryRevision, error) {
		return JobSizingAdvisory{}, WorkflowResourceHistory{}, WorkflowHistoryRevision{}, ErrJobSizingFacts
	}
	scope := HistoryScope(in.Key.Scope)
	if h == nil || !scope.valid() || !validSizingReviewWindow(in.Window) || !historyActive(ctx) || in.Cursor.Revision <= 0 || in.Coverage > TrendCoverageComplete || len(in.Executions) > historyMaxPageRecords {
		return fail()
	}
	h.mu.Lock()
	if !h.available(ctx) {
		h.mu.Unlock()
		return fail()
	}
	// RecentPrefix supports historic as-of reads. This live publication must
	// never resurrect an older version by selecting a clock earlier than newer
	// retained evidence on the very same checkpoint. Newest observations first.
	for _, a := range h.state.Attempts {
		if !a.AsOf.After(in.Window.AsOf) {
			break
		}
		if historyScope(a.Key) == scope || !historyActive(ctx) {
			h.mu.Unlock()
			return fail()
		}
	}
	_, cp := h.currentCheckpoint(scope)
	rev := WorkflowHistoryRevision{h, h.currentFD}
	h.mu.Unlock()
	if cp.Cursor != in.Cursor {
		return fail()
	}
	p, err := h.RecentPrefix(ctx, scope, historyMaxRecent, in.Window.AsOf)
	if err != nil {
		return fail()
	}
	out := WorkflowResourceInput{Key: in.Key, Shape: in.Shape, Window: in.Window, Reviewed: in.Reviewed, Coverage: in.Coverage, Capabilities: in.Capabilities}
	partial := func() {
		if out.Coverage == TrendCoverageComplete {
			out.Coverage = TrendCoveragePartial
		}
	}
	if p.Limited != "" || !in.Window.From.After(in.Window.AsOf.Add(-historyRetention)) {
		partial()
	}
	// RecentPrefix includes all retained versions. Only the latest may assert
	// current job membership, status, terminal endpoints and outcome.
	newest := map[AttemptKey]AttemptFacts{}
	for _, a := range p.Attempts {
		if old, ok := newest[a.Key]; !ok || a.AsOf.After(old.AsOf) {
			newest[a.Key] = a
		}
	}
	seen := map[JobKey]bool{}
	for _, a := range newest {
		if !historyActive(ctx) {
			return fail()
		}
		// A wholly older observation cannot prove any job in the window.
		if a.AsOf.Before(in.Window.From) {
			continue
		}
		if len(a.Jobs) == 0 {
			partial()
		}
		for _, j := range a.Jobs {
			c := j.Clock
			if !c.CompletedAt.IsZero() && c.CompletedAt.Before(in.Window.From) {
				continue
			}
			e, ok := in.Executions[j.Key]
			if !ok {
				partial()
				continue
			}
			seen[j.Key] = true
			if e.Key.Scope != in.Key.Scope || !e.Key.validDefinition() || !validSizingIdentity(e.Key.Runner) ||
				e.Shape.CPUMilli == 0 || e.Shape.RAMBytes == 0 || e.Usage != nil && e.Usage.Job != j.Key {
				return fail()
			}
			if e.Key != in.Key {
				continue
			}
			// Different limits under an identical reviewed profile revision are
			// contradictory, not evidence of a separate comparable cohort.
			if e.Shape != in.Shape {
				return fail()
			}
			row := WorkflowResourceRow{Key: e.Key, Shape: e.Shape, Risks: e.Risks, RiskKnown: e.RiskKnown, Usage: VerifiedJobUsageRecord{Job: j.Key, State: VerifiedUsageUnavailable, Reason: UsageOmissionCollectionUnavailable}}
			row.Outcome, _ = trendOutcome(TrendAttempt{Clock: c})
			if c.Phase == Completed && !c.StartedAt.IsZero() && !c.CompletedAt.IsZero() && !c.ObservedAt.IsZero() && !c.StartedAt.Before(in.Window.From) {
				row.Completion = JobSizingCompletion{Job: j.Key, StartedAt: c.StartedAt, EndedAt: c.CompletedAt, ObservedAt: c.ObservedAt}
				if e.Usage != nil {
					if m := e.Usage.Measured; m != nil && (!m.Scope.StartedAt.Equal(c.StartedAt) || !m.Scope.EndAt.Equal(c.CompletedAt)) {
						return fail()
					}
					row.Usage = *e.Usage
				}
			} else {
				partial()
			}
			if len(out.Rows) >= MaxTrendAttempts {
				return fail()
			}
			out.Rows = append(out.Rows, row)
		}
	}
	// Never combine a record absent from the current independently owned
	// timing revision, including a job removed by a later observation.
	if len(seen) != len(in.Executions) {
		return fail()
	}
	ad, report, err := ReviewWorkflowResourceHistory(out)
	if err != nil || !historyActive(ctx) || !rev.Current() {
		return fail()
	}
	return ad, report, rev, nil
}
