package cihealthsource

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

type historyTrendVersion struct{ at, sealedAt time.Time }

// ObservedWorkflowTrend carries aggregate timing and bounded completed attempt
// detail for the same short-lived, positively authorized workflow selection.
type ObservedWorkflowTrend struct {
	Scope         cihealth.TrendScope
	Trends        cihealth.RetainedTrends
	Limited       cihealth.HistorySelectionLimit
	Completed     []cihealth.AttemptFacts
	DetailLimited bool
}

// WorkflowTrendsSnapshot is bound to this exact source, the earliest selected
// positive attempt proof, the storage owner and the committed revisions.
// Current does no I/O and is safe to call at owner HTTP read time.
type WorkflowTrendsSnapshot struct {
	cell       *ownedCycleHistoryCell
	caller     context.Context
	version    *historyTrendVersion
	proofs     []WorkflowHistoryProof
	expiresAt  time.Time
	workflows  []ObservedWorkflowTrend
	usage      []retainedUsageLease
	usageLimit bool
}

func (l WorkflowTrendsSnapshot) Current() bool {
	if l.cell == nil || l.version == nil || l.caller == nil || l.caller.Err() != nil || l.cell.closing.Load() ||
		l.cell.trendsVersion.Load() != l.version || len(l.proofs) == 0 {
		return false
	}
	now := time.Now()
	for _, p := range l.proofs {
		if !p.current(now) {
			return false
		}
	}
	return l.caller.Err() == nil && !l.cell.closing.Load() && l.cell.trendsVersion.Load() == l.version
}

// Summary exposes only independent copies of the bounded aggregate while the
// exact lease remains current. Zero or withdrawn snapshots expose nothing.
func (l WorkflowTrendsSnapshot) Summary() (time.Time, time.Time, []ObservedWorkflowTrend, bool) {
	if !l.Current() {
		return time.Time{}, time.Time{}, nil, false
	}
	out := append([]ObservedWorkflowTrend(nil), l.workflows...)
	for i := range out {
		out[i].Completed = append([]cihealth.AttemptFacts(nil), out[i].Completed...)
		for j := range out[i].Completed {
			out[i].Completed[j] = cloneFacts(out[i].Completed[j])
		}
		tr := &out[i].Trends
		for _, b := range []*cihealth.RetainedTrendBucket{&tr.Previous.Initial, &tr.Previous.Retries, &tr.Current.Initial, &tr.Current.Retries} {
			for _, m := range []*cihealth.RetainedTrendMetric{&b.Attempts, &b.Jobs, &b.Steps} {
				if m.Duration != nil {
					d := *m.Duration
					m.Duration = &d
				}
			}
		}
	}
	if !l.Current() {
		return time.Time{}, time.Time{}, nil, false
	}
	return l.version.at, l.expiresAt, out, true
}

// SummarizeObservedTrends reads only the exact owned revision already checked
// into this background cycle. A new
// observation, failed read or closed owner cannot re-authorize old aggregates.
func (s *BackgroundCycleHistory) SummarizeObservedTrends(ctx context.Context, cycle Cycle) (WorkflowTrendsSnapshot, error) {
	return s.SummarizeObservedTrendsWithUsage(ctx, cycle, nil)
}

// SummarizeObservedTrendsWithUsage supplements the same bounded retained
// history selection with optional sidecar reads. No collector is started.
func (s *BackgroundCycleHistory) SummarizeObservedTrendsWithUsage(ctx context.Context, cycle Cycle, store *cihealth.UsageAttachmentStore) (WorkflowTrendsSnapshot, error) {
	fail := func() (WorkflowTrendsSnapshot, error) {
		return WorkflowTrendsSnapshot{}, ErrCycleHistory
	}
	if s == nil || !s.trends || s.history == nil || s.history.cell == nil ||
		ctx == nil || ctx.Err() != nil || cycle.State() != CycleObserved {
		return fail()
	}
	cell := s.history.cell
	if cell.closing.Load() || !cell.mu.TryLock() {
		return fail()
	}
	defer cell.mu.Unlock()
	v := cell.trendsVersion.Load()
	if cell.closing.Load() || cell.uncertain || cell.lifetime.Err() != nil ||
		v == nil || v.at != cycle.ObservedAt() || v.sealedAt != cycle.sealedAt || cycle.source != cell.history.owner {
		return fail()
	}
	best := make(map[cihealth.HistoryScope]cihealth.AttemptFacts)
	for _, fact := range cycle.facts {
		k := fact.Key
		scope := cihealth.HistoryScope{Source: k.Source, RepositoryID: k.RepositoryID, WorkflowID: k.WorkflowID}
		if cell.history.allows(scope) && fact.Clock.ObservedAt.After(best[scope].Clock.ObservedAt) {
			best[scope] = fact
		}
	}
	lease := WorkflowTrendsSnapshot{cell: cell, caller: ctx, version: v}
	var candidates []retainedUsageCandidate
	for _, expected := range cell.startup {
		fact, ok := best[expected.Scope]
		if !ok || expected.Cursor.Revision <= 0 {
			continue
		}
		p, ok := cycle.HistoryProof(fact.Key)
		if !ok {
			return fail()
		}
		scope := cihealth.TrendScope{Source: expected.Scope.Source, RepositoryID: expected.Scope.RepositoryID, WorkflowID: expected.Scope.WorkflowID}
		got, page, err := summarizeObservedWorkflow(ctx, cell, p, expected, scope, v.at)
		if err != nil {
			return fail()
		}
		lease.workflows = append(lease.workflows, got)
		lease.proofs = append(lease.proofs, p)
		if store != nil {
			selected, limited := selectRetainedUsageJobs(page.Attempts, expected.Cursor, got.Trends.Previous.From)
			candidates = append(candidates, selected...)
			lease.usageLimit = lease.usageLimit || limited
		}
		if lease.expiresAt.IsZero() || p.wallDeadline.Before(lease.expiresAt) {
			lease.expiresAt = p.wallDeadline
		}
	}
	if len(lease.workflows) == 0 {
		return WorkflowTrendsSnapshot{}, nil
	}
	if ctx.Err() != nil || !lease.Current() {
		return fail()
	}
	if store != nil {
		lease.observeRetainedUsage(ctx, cell.history.history, store, candidates)
	}
	return lease, nil
}

func summarizeObservedWorkflow(ctx context.Context, cell *ownedCycleHistoryCell, p WorkflowHistoryProof,
	expected HistoryExpectation, scope cihealth.TrendScope, at time.Time) (ObservedWorkflowTrend, cihealth.HistoryRecentPrefix, error) {
	fail := func() (ObservedWorkflowTrend, cihealth.HistoryRecentPrefix, error) {
		return ObservedWorkflowTrend{}, cihealth.HistoryRecentPrefix{}, ErrCycleHistory
	}
	ctx, cancel := context.WithDeadline(ctx, p.deadline)
	defer cancel()
	current := func() bool {
		return ctx.Err() == nil && !cell.closing.Load() && p.current(time.Now())
	}
	if cursor, err := cell.history.Cursor(ctx, expected.Scope); err != nil || cursor != expected.Cursor || !current() {
		return fail()
	}
	page, err := cell.history.recentPrefix(ctx, expected.Scope, cihealth.MaxRetainedTrendAttempts)
	if err != nil || !current() {
		return fail()
	}
	trends, err := cihealth.SummarizeRetainedTrends(scope, at, page.Attempts)
	if err != nil {
		return fail()
	}
	if cursor, err := cell.history.Cursor(ctx, expected.Scope); err != nil || cursor != expected.Cursor || !current() {
		return fail()
	}
	details, limited := selectCompletedDetails(page.Attempts, trends.Previous.From)
	return ObservedWorkflowTrend{Scope: scope, Trends: trends, Limited: page.Limited, Completed: details, DetailLimited: limited}, page, nil
}

// The retained prefix is newest first. A sparse newer observation replaces the
// entire earlier job set for detail. Historical numbers retain their own dates.
func selectCompletedDetails(rows []cihealth.AttemptFacts, from time.Time) ([]cihealth.AttemptFacts, bool) {
	const maxAttempts, maxJobs = 12, 64
	seen := make(map[cihealth.AttemptKey]bool)
	var out []cihealth.AttemptFacts
	jobs := 0
	limited := false
	for _, row := range rows {
		if row.AsOf.Before(from) || seen[row.Key] {
			continue
		}
		seen[row.Key] = true
		if row.Clock.Phase != cihealth.Completed {
			continue
		}
		if len(out) == maxAttempts {
			return out, true
		}
		count := min(len(row.Jobs), maxJobs-jobs)
		limited = limited || count < len(row.Jobs)
		row.Jobs = append([]cihealth.JobFacts(nil), row.Jobs[:count]...)
		for j := range row.Jobs {
			row.Jobs[j].Steps = nil
			row.Jobs[j].CreatedAt = time.Time{}
		}
		jobs += count
		out = append(out, row)
	}
	return out, limited
}

// CompletedDestination returns an in-memory resolver for one displayed exact
// history row. Its permission and retained revision are checked on every use.
// A zero job selects the logical run, whose URL is also the canonical base for
// GitHub's numbered attempt page. No URL or repository path is persisted.
func (l WorkflowTrendsSnapshot) CompletedDestination(key cihealth.AttemptKey, job int64) (func() (string, bool), bool) {
	if job < 0 || !l.Current() {
		return nil, false
	}
	for _, w := range l.workflows {
		if w.Scope.Source != key.Source || w.Scope.RepositoryID != key.RepositoryID || w.Scope.WorkflowID != key.WorkflowID {
			continue
		}
		for _, a := range w.Completed {
			if a.Key != key {
				continue
			}
			if job != 0 && !slices.ContainsFunc(a.Jobs, func(j cihealth.JobFacts) bool { return j.Key == (cihealth.JobKey{Attempt: key, JobID: job}) }) {
				return nil, false
			}
			link, err := l.proofs[0].owner.observer.EnrolledRunLink(l.caller, key.RepositoryID, key.RunID)
			if err != nil || !link.Available() {
				return nil, false
			}
			return func() (string, bool) {
				if !l.Current() {
					return "", false
				}
				base := link.URL()
				if base == "" || !l.Current() {
					return "", false
				}
				if job == 0 {
					return base, true
				}
				return base + "/job/" + strconv.FormatInt(job, 10), true
			}, true
		}
	}
	return nil, false
}
