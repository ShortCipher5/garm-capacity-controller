package demandrepair

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// ActiveRunnerAssignment carries a still-current assignment receipt from one
// complete, consistent bounded attempt-jobs scan. The active status reported
// by GitHub is not a pre-start grant or continuous/exclusive execution proof.
type ActiveRunnerAssignment struct {
	read       func(*CIHealthSource, string) (CIRunnerAssignmentFacts, bool)
	checkRunID int64
}

func (r ActiveRunnerAssignment) Facts(source *CIHealthSource, repository string) (CIRunnerAssignmentFacts, bool) {
	if r.read == nil {
		return CIRunnerAssignmentFacts{}, false
	}
	return r.read(source, repository)
}

// ReadActiveRunnerAssignment reads one enrolled attempt and requires unique
// membership of this exact job in the whole bounded collection. The original
// page receipt retains its own wall and monotonic freshness bounds.
func (s *CIHealthSource) ReadActiveRunnerAssignment(ctx context.Context, repository string, want cihealth.JobKey) (ActiveRunnerAssignment, error) {
	var none ActiveRunnerAssignment
	if s == nil || ctx == nil || ctx.Err() != nil || want.Attempt.Source != s.SourceID() || want.JobID <= 0 {
		return none, ErrObservation
	}
	lookup, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	a, err := s.ReadCIAttempt(lookup, repository, want.Attempt.RunID, want.Attempt.Attempt)
	if err != nil || a.RepositoryID() != want.Attempt.RepositoryID || a.run.WorkflowID != want.Attempt.WorkflowID || a.run.Status != "in_progress" {
		return none, ErrObservation
	}
	_, r, present, err := s.findExactAttemptJobMember(lookup, a, want.JobID, true)
	if err != nil || !present || lookup.Err() != nil {
		return none, ErrObservation
	}
	return s.sealActiveRunnerAssignment(ctx, repository, a, r, 0)
}

func (s *CIHealthSource) sealActiveRunnerAssignment(ctx context.Context, repository string, a CIAttempt, r CIRunnerAssignmentReceipt, checkRunID int64) (ActiveRunnerAssignment, error) {
	out := ActiveRunnerAssignment{checkRunID: checkRunID, read: func(source *CIHealthSource, expected string) (CIRunnerAssignmentFacts, bool) {
		// The protected Check Run receipt requires the actual deadline
		// even if a context timer is delayed. Older numeric-only
		// receipts preserve their existing cancellation semantics.
		if ctx.Err() != nil || (checkRunID != 0 && !activeAssignmentLive(ctx)) || source != s || expected != repository {
			return CIRunnerAssignmentFacts{}, false
		}
		f, ok := r.Evidence(a)
		if !ok || !f.EndedAt.IsZero() || f.StartedAt.IsZero() || f.StartedAt.After(f.ObservedAt) {
			return CIRunnerAssignmentFacts{}, false
		}
		return f, true
	}}
	if _, ok := out.Facts(s, repository); !ok {
		return ActiveRunnerAssignment{}, ErrObservation
	}
	return out, nil
}

func activeAssignmentLive(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	due, bounded := ctx.Deadline()
	return !bounded || time.Now().Before(due)
}
