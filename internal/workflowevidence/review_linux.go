package workflowevidence

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
)

// This is the contract of the independently pinned capture signer, NOT a
// statement about stock GARM/Incus. Neither the wire nor operator flags select
// facts. The v1 signer must independently establish origin, process epoch and
// whole-interval exclusive execution, including between samples. No disk units.
func pairMatrix() cihealth.AttributionCapabilityMatrix {
	m := cihealth.DocumentedMatrix()
	m.Sources = append(m.Sources, cihealth.AttributionCapability{Class: "pinned_exact_cpu_ram_capture_v1", Proves: []cihealth.AttributionFact{
		cihealth.FactProviderOriginJoin, cihealth.FactProcessEpoch, cihealth.FactExclusiveJobWindow, cihealth.FactCPUCounters, cihealth.FactRAMCounters,
	}})
	return m
}

func (r *Reader) review(ctx context.Context, t cihealthsource.HistoryExpectation, at time.Time, m Metadata, c Capture) (cihealth.WorkflowResourceSelection, error) {
	fail := func() (cihealth.WorkflowResourceSelection, error) {
		return cihealth.WorkflowResourceSelection{}, ErrUnavailable
	}
	span := at.Sub(m.From)
	if cihealth.HistoryScope(m.Key.Scope) != r.scope || t.Scope != r.scope || t.Cursor.Revision <= 0 || span <= 0 || span > cihealth.MaxJobSizingReviewWindow || len(m.Rows) > maxJobs || len(c.Jobs) > len(m.Rows) || m.Coverage > cihealth.TrendCoverageComplete {
		return fail()
	}
	sel := cihealth.WorkflowResourceSelection{Key: m.Key, Shape: m.Shape, Window: cihealth.JobSizingReviewWindow{From: m.From, AsOf: at, LatestCompletionMaxAge: min(span, 24*time.Hour)}, Coverage: m.Coverage, Reviewed: true, Capabilities: pairMatrix(), Cursor: t.Cursor, Executions: make(map[cihealth.JobKey]cihealth.WorkflowExecutionEvidence, len(m.Rows))}
	metadata := make(map[cihealth.JobKey]JobMetadata, len(m.Rows))
	for _, x := range m.Rows {
		if _, dup := metadata[x.Job]; dup || !(cihealth.RecordRef{Job: x.Job}).Valid() || x.Job.Attempt.Source != r.scope.Source || x.Job.Attempt.RepositoryID != r.scope.RepositoryID || x.Job.Attempt.WorkflowID != r.scope.WorkflowID || x.Key.Scope != m.Key.Scope {
			return fail()
		}
		metadata[x.Job] = x
		sel.Executions[x.Job] = cihealth.WorkflowExecutionEvidence{Key: x.Key, Shape: x.Shape, Risks: x.Risks, RiskKnown: x.RiskKnown}
	}
	for _, v := range c.Jobs {
		x, ok := metadata[v.Job]
		if !ok || ctx.Err() != nil {
			return fail()
		}
		delete(metadata, v.Job) // duplicate/foreign capture is contradictory, not "missing"
		if x.Enrollment.GitHubSource != r.scope.Source || x.Enrollment.GitHubRepositoryID != r.scope.RepositoryID || x.Enrollment.RepositoryID != r.garmRepo ||
			x.Assignment.Job != v.Job || x.Assignment.State != cihealth.StockJobObservedEnded || v.Exclusive.State != cihealth.StockJobObservedEnded || v.Exclusive.Job != v.Job ||
			v.Exclusive.RunnerAgentID != x.Assignment.RunnerAgentID || !v.Exclusive.StartedAt.Equal(x.Assignment.StartedAt) || !v.Exclusive.EndedAt.Equal(x.Assignment.EndedAt) ||
			v.AcceptedAt.Before(v.Exclusive.EndedAt) || v.AcceptedAt.After(at) || v.Exclusive.StartedAt.Before(m.From) || len(v.Points) == 0 || len(v.Points) > maxPoints {
			return fail()
		}
		origin := v.Origin
		if origin.AllocationObservedAt.After(v.Initial.ObservedAt) || origin.InstanceCreatedAt.After(v.Initial.ObservedAt) {
			return fail()
		}
		claim := cihealth.JobAttributionClaim{Job: v.Job, Enrolled: x.Enrollment, Execution: x.Assignment, Row: x.Row, Origin: origin, Incarnation: v.Initial.Runtime}
		set := cihealth.VerifiedUsageSampleSet{Scope: cihealth.JobResourceScope{Job: v.Job, RunnerIncarnation: v.Initial.RunnerIncarnation, StartedAt: v.Exclusive.StartedAt, EndAt: v.Exclusive.EndedAt, AsOf: v.AcceptedAt, MaxGap: v.MaxGap}, Initial: &v.Initial, Closing: &v.Closing, Execution: &v.Exclusive}
		for _, p := range v.Points {
			s := p.Sample
			if p.Runtime != v.Initial.Runtime || s.Job != v.Job || s.RunnerIncarnation != v.Initial.RunnerIncarnation || s.DiskReadBytes != (cihealth.ResourceValue{}) || s.DiskWriteBytes != (cihealth.ResourceValue{}) || s.DiskUsedBytes != (cihealth.ResourceValue{}) {
				return fail()
			}
			set.Samples = append(set.Samples, s)
		}
		result := cihealth.BuildVerifiedJobUsage(sel.Capabilities, claim, set, v.AcceptedAt)
		if result.Measured == nil || (result.State != cihealth.VerifiedUsagePartial && result.State != cihealth.VerifiedUsageVerified) {
			return fail()
		}
		row := sel.Executions[v.Job]
		row.Usage = &result
		sel.Executions[v.Job] = row
	}
	return sel, nil
}
