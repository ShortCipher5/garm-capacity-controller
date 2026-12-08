package cihealthsource

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

const MaxRetainedUsageJobs = 32

type retainedUsageCandidate struct {
	job    cihealth.JobKey
	seenAt time.Time
	cursor cihealth.HistoryCursor
}

type retainedUsageLease struct {
	job  cihealth.JobKey
	view cihealth.JobUsageDisplay
}

// RetainedJobUsage exposes the measured projection and exact job coordinates
// only. The sidecar retains the original allocation evidence privately.
type RetainedJobUsage struct {
	Job  cihealth.JobKey
	Wire json.RawMessage
}

// The prefix is already in descending observation order and was validated by
// SummarizeRetainedTrends. Only the first version determines each attempt's jobs.
func selectRetainedUsageJobs(rows []cihealth.AttemptFacts, cursor cihealth.HistoryCursor, from time.Time) ([]retainedUsageCandidate, bool) {
	seen := make(map[cihealth.AttemptKey]bool)
	var out []retainedUsageCandidate
	for _, row := range rows {
		if row.AsOf.Before(from) || seen[row.Key] {
			continue
		}
		seen[row.Key] = true
		for _, job := range row.Jobs {
			if job.Clock.Phase != cihealth.Completed {
				continue
			}
			if len(out) == MaxRetainedUsageJobs {
				return out, true
			}
			out = append(out, retainedUsageCandidate{job.Key, row.AsOf, cursor})
		}
	}
	return out, false
}

func (l *WorkflowTrendsSnapshot) observeRetainedUsage(ctx context.Context, h *cihealth.History, store *cihealth.UsageAttachmentStore, candidates []retainedUsageCandidate) {
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].seenAt.After(candidates[j].seenAt) })
	if len(candidates) > MaxRetainedUsageJobs {
		l.usageLimit = true
		candidates = candidates[:MaxRetainedUsageJobs]
	}
	for _, candidate := range candidates {
		view, ok := store.ObserveRetainedUsage(ctx, h, candidate.cursor, candidate.job, l.version.at)
		if ok {
			l.usage = append(l.usage, retainedUsageLease{candidate.job, view})
		}
	}
}

// RetainedUsageCurrent checks both the positive workflow permission lease and
// the current timing and sidecar revisions without performing I/O.
func (l WorkflowTrendsSnapshot) RetainedUsageCurrent() bool {
	if len(l.usage) == 0 || !l.Current() {
		return false
	}
	for _, usage := range l.usage {
		if !usage.view.Current() {
			return false
		}
	}
	return l.Current()
}

func (l WorkflowTrendsSnapshot) RetainedUsage() ([]RetainedJobUsage, time.Time, bool) {
	if !l.RetainedUsageCurrent() {
		return nil, time.Time{}, false
	}
	out := make([]RetainedJobUsage, 0, len(l.usage))
	expires := l.expiresAt
	for _, usage := range l.usage {
		wire := usage.view.Wire()
		if len(wire) == 0 {
			return nil, time.Time{}, false
		}
		if at := usage.view.ExpiresAt(); at.Before(expires) {
			expires = at
		}
		out = append(out, RetainedJobUsage{usage.job, wire})
	}
	if !l.RetainedUsageCurrent() {
		return nil, time.Time{}, false
	}
	return out, expires, l.usageLimit
}
