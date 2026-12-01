package demandrepair

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// ExactActiveJob is a short-lived, source-instance-bound positive observation
// of one active GitHub assignment. It does not authorize capture readiness,
// early execution, exclusive job tenure, completion or runner retirement.
type ExactActiveJob struct {
	read func(*CIHealthSource, time.Time) (JobLifecycleObservation, bool)
}

// Observation releases one exact active lifecycle observation while the
// original attempt page witness is still fresh. A locator or legacy direct
// observation cannot construct this capability.
func (r ExactActiveJob) Observation(source *CIHealthSource) (JobLifecycleObservation, bool) {
	return r.observationAt(source, time.Now())
}

func (r ExactActiveJob) observationAt(source *CIHealthSource, now time.Time) (JobLifecycleObservation, bool) {
	if r.read == nil {
		return JobLifecycleObservation{}, false
	}
	return r.read(source, now)
}

// ResolveExactRunnerActive brackets a complete, exact attempt-jobs membership
// read with two matching positive direct-job observations. The first positive
// direct response supplies the locator and name check only. The immutable
// runner ID/name must already come from independently bound registration.
// An omitted attempt, a changed assignment, terminal status, untrusted
// pagination or a missing exact-member receipt fails closed; no legacy
// observation is upgraded or returned as a fallback.
func (s *CIHealthSource) ResolveExactRunnerActive(ctx context.Context, garmRepo string, jobID, runnerID int64, runnerName string) (ExactActiveJob, error) {
	var none ExactActiveJob
	repo, ok := s.enrolled(ctx, garmRepo)
	if !ok || jobID <= 0 || runnerID <= 0 || runnerName == "" || len(runnerName) > 128 || ciLabel(runnerName, false) != runnerName {
		return none, ErrObservation
	}
	lookup, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	seed, err := s.client.observeExactJob(lookup, repo.Repository, jobID, false)
	if err != nil || !seed.Valid() {
		return none, ErrObservation
	}
	original := seed.Record()
	isActive := func(v JobLifecycle) bool {
		return v.Status == "in_progress" && v.CompletedAt == nil && v.Conclusion == "" &&
			v.JobID == jobID && v.RunnerID == runnerID && v.RunnerName == runnerName &&
			v.RunID == original.RunID && v.RunAttempt == original.RunAttempt && v.RunAttempt > 0 &&
			v.Repository == repo.Repository && v.SourceIdentity == original.SourceIdentity &&
			v.StartedAt.Equal(original.StartedAt)
	}
	if !isActive(original) {
		return none, ErrObservation
	}
	a, err := s.ReadCIAttempt(lookup, garmRepo, original.RunID, original.RunAttempt)
	if err != nil || a.RepositoryID() != repo.GitHubID || a.run.Status != "in_progress" {
		return none, ErrObservation
	}
	member, witness, present, err := s.findExactAttemptJobReceipt(lookup, a, jobID)
	if err != nil || !present || member.Status != "in_progress" || member.RunnerName != runnerName {
		return none, ErrObservation
	}
	f, ok := witness.Evidence(a)
	if !ok || !f.EndedAt.IsZero() || f.ObservedAt.Before(original.ObservedAt) ||
		f.SourceID != s.SourceID() || f.RepositoryID != repo.GitHubID || f.WorkflowID != a.run.WorkflowID ||
		f.RunID != original.RunID || f.Attempt != original.RunAttempt || f.JobID != jobID ||
		f.RunnerID != runnerID || !f.StartedAt.Equal(original.StartedAt) {
		return none, ErrObservation
	}
	last, err := s.client.observeExactJob(lookup, repo.Repository, jobID, false)
	if err != nil || !last.Valid() || !isActive(last.Record()) || last.Record().ObservedAt.Before(f.ObservedAt) || lookup.Err() != nil {
		return none, ErrObservation
	}
	key := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: f.SourceID, RepositoryID: f.RepositoryID, WorkflowID: f.WorkflowID, RunID: f.RunID, Attempt: f.Attempt}, JobID: f.JobID}
	// Preserve the exact-member time, not the later read's wall timestamp.
	// Readback cannot renew eligibility for an earlier expired witness.
	original.ObservedAt, original.ExactJob = f.ObservedAt, &key
	minted := time.Now()
	out := ExactActiveJob{read: func(source *CIHealthSource, at time.Time) (JobLifecycleObservation, bool) {
		if source != s || ctx.Err() != nil || at.Before(minted) {
			return JobLifecycleObservation{}, false
		}
		current, ok := witness.evidence(a, at)
		if !ok || current != f {
			return JobLifecycleObservation{}, false
		}
		return JobLifecycleObservation{record: original, verified: true}, true
	}}
	if _, ok := out.Observation(s); !ok {
		return none, ErrObservation
	}
	return out, nil
}
