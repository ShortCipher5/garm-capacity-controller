package cihealth

import (
	"context"
	"testing"
	"time"
)

// Independent timing rows go through the real durable store; these are not
// rows already assembled by the resource-history consumer under test.
func workflowJoinFixture(t *testing.T, failed bool) (*History, WorkflowResourceSelection) {
	t.Helper()
	in := workflowResourceFixture(t)
	sel := WorkflowResourceSelection{Key: in.Key, Shape: in.Shape, Window: in.Window, Coverage: in.Coverage, Capabilities: in.Capabilities, Reviewed: true, Cursor: HistoryCursor{Revision: 1}, Executions: map[JobKey]WorkflowExecutionEvidence{}}
	_, root := snapshotRoot(t)
	h := snapshotOpen(t, root, true)
	var page []AttemptFacts
	for i, r := range in.Rows {
		c := Clock{Phase: Completed, StartedAt: r.Completion.StartedAt, CompletedAt: r.Completion.EndedAt, ObservedAt: r.Completion.ObservedAt, Conclusion: ConclusionSuccess}
		if failed && i == 1 {
			c.Conclusion = ConclusionFailure
		}
		j := r.Usage.Job
		page = append(page, AttemptFacts{Key: j.Attempt, AsOf: c.ObservedAt, Clock: c, Jobs: []JobFacts{{Key: j, Clock: c}}})
		u := r.Usage
		sel.Executions[j] = WorkflowExecutionEvidence{Key: r.Key, Shape: r.Shape, RiskKnown: r.RiskKnown, Usage: &u}
	}
	if err := h.Apply(t.Context(), HistoryScope(in.Key.Scope), HistoryCursor{}, sel.Cursor, page, in.Window.AsOf); err != nil {
		t.Fatal(err)
	}
	return h, sel
}
func TestWorkflowResourceJoinReadsRetainedSuccessAndFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		h, s := workflowJoinFixture(t, fail)
		ad, his, rev, err := h.ReviewRetainedWorkflowResources(t.Context(), s)
		if err != nil || !rev.Current() || len(his.Recent) != 12 || (his.Baseline == 20) == fail || (ad.Samples.Unsuccessful == 1) != fail {
			t.Fatal(fail, err, his, ad.Samples)
		}
		if err := h.Close(); err != nil || rev.Current() {
			t.Fatal("closed generation stayed visible", err)
		}
	}
}
func TestWorkflowResourceJoinCannotCherryPickOrUseStaleCohort(t *testing.T) {
	for _, name := range []string{"missing class", "missing usage", "foreign ID", "wrong window", "unreviewed shape", "contradictory shape", "retention cutoff", "backdated review", "unknown coverage", "wrong cursor", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			h, s := workflowJoinFixture(t, false)
			var k JobKey
			for j := range s.Executions {
				k = j
				break
			}
			e := s.Executions[k]
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			shouldReject := true
			switch name {
			case "missing class":
				delete(s.Executions, k)
				shouldReject = false
			case "missing usage":
				e.Usage = nil
				s.Executions[k] = e
				shouldReject = false
			case "foreign ID":
				k.Attempt.Source = "elsewhere"
				s.Executions[k] = e
			case "wrong window":
				e.Usage.Measured.Scope.EndAt = e.Usage.Measured.Scope.EndAt.Add(-time.Second)
			case "unreviewed shape":
				e.Shape = JobSizingShape{}
				s.Executions[k] = e
			case "contradictory shape":
				e.Shape.CPUMilli++
				s.Executions[k] = e
			case "retention cutoff":
				s.Window.From = s.Window.AsOf.Add(-historyRetention)
				shouldReject = false
			case "backdated review":
				s.Window.AsOf = e.Usage.Measured.Scope.EndAt.Add(-time.Hour)
				s.Executions = nil // even an empty request must not roll membership back
			case "unknown coverage":
				e.Usage = nil
				s.Executions[k] = e
				s.Coverage = TrendCoverageUnknown
				shouldReject = false
			case "wrong cursor":
				s.Cursor.Revision++
			case "cancelled":
				cancel()
			}
			ad, his, _, err := h.ReviewRetainedWorkflowResources(ctx, s)
			if name == "unknown coverage" && ad.Coverage != TrendCoverageUnknown {
				t.Fatal("unknown coverage promoted", ad.Coverage)
			}
			if (err != nil) != shouldReject || his.Baseline != 0 || his.CPUPeak != nil {
				t.Fatal(name, err, his)
			}
		})
	}
}
