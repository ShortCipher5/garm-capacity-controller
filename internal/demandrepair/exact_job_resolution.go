package demandrepair

import (
	"context"
	"net/url"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// Bound the work when the direct endpoint does not report run_attempt. This
// intentionally leaves unusually deep or incomplete retry histories unresolved.
const maxExactJobResolutionAttempts = 8

// ResolveExactRunnerCompletion turns a discovered job ID into a verified
// lifecycle observation for an independently bound runner. The first direct
// read supplies locators, not completion authority. Even with an explicit
// attempt, the exact attempt collection must corroborate that job. An omitted
// attempt is recovered only from complete, unambiguous exact-attempt reads.
func (s *CIHealthSource) ResolveExactRunnerCompletion(ctx context.Context, garmRepo string, jobID, runnerID int64, runnerName string) (JobLifecycleObservation, error) {
	resolved, err := s.ResolveExactRunnerCompletionWithReceipt(ctx, garmRepo, jobID, runnerID, runnerName)
	return resolved.Lifecycle(), err
}

// ExactRunnerCompletionResolution holds the existing lifecycle observation
// and its separately fresh, same-source exact receipt. Neither is a workload
// custody, sampled interval, publication, or retirement grant.
type ExactRunnerCompletionResolution struct {
	lifecycle JobLifecycleObservation
	receipt   ExactJobCompletion
	page      int
}

// Lifecycle is the same durable-journal input as the older resolver method.
// It does not extend or substitute for the short-lived completion receipt.
func (r ExactRunnerCompletionResolution) Lifecycle() JobLifecycleObservation { return r.lifecycle }

// PageNumber returns the 1-based attempt-jobs collection page locator where
// the exact completed job was observed (0 if unavailable). It is a read-budget
// locator only, never an identity proof.
func (r ExactRunnerCompletionResolution) PageNumber() int { return r.page }

// Completion returns the exact receipt only while the enclosing resolution
// scope and original receipt remain live on the same concrete source. A copy
// of the returned receipt remains subject to those same bounds.
func (r ExactRunnerCompletionResolution) Completion(source *CIHealthSource) (ExactJobCompletion, bool) {
	if _, ok := r.receipt.Facts(source); !ok {
		return ExactJobCompletion{}, false
	}
	return r.receipt, true
}

// ResolveExactRunnerCompletionWithReceipt retains the already verified
// exact receipt from the single existing resolution; it adds no source reads.
// The caller must supply the exact original registered runner tuple and own
// the enclosing context. Completion remains revocable when that context ends.
func (s *CIHealthSource) ResolveExactRunnerCompletionWithReceipt(ctx context.Context, garmRepo string, jobID, runnerID int64, runnerName string) (ExactRunnerCompletionResolution, error) {
	var none ExactRunnerCompletionResolution
	scope := ctx
	repo, ok := s.enrolled(ctx, garmRepo)
	if !ok || jobID <= 0 || runnerID <= 0 || runnerName == "" || len(runnerName) > 128 || ciLabel(runnerName, false) != runnerName {
		return none, ErrObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	seed, err := s.client.observeExactJob(ctx, repo.Repository, jobID, true)
	if err != nil || !seed.Valid() {
		return none, ErrObservation
	}
	o := seed.Record()
	if o.Status != "completed" || o.RunnerID != runnerID || o.RunnerName != runnerName {
		return none, ErrObservation
	}

	var exact CIRun
	if o.RunAttempt > 0 {
		attempt, err := s.ReadCIAttempt(ctx, garmRepo, o.RunID, o.RunAttempt)
		if err != nil {
			return none, ErrObservation
		}
		exact = attempt.Run()
	} else {
		var latest ciRunWire
		if err := s.client.get(ctx, ciRoot(repo)+ciRunPath(o.RunID), url.Values{}, &latest); err != nil {
			return none, ErrObservation
		}
		upper, ok := latest.validate(repo, time.Now().UTC())
		if !ok || upper.RunID != o.RunID || upper.Attempt > maxExactJobResolutionAttempts {
			return none, ErrObservation
		}
		for n := int64(1); n <= upper.Attempt; n++ {
			attempt, err := s.ReadCIAttempt(ctx, garmRepo, o.RunID, n)
			if err != nil || attempt.run.WorkflowID != upper.WorkflowID {
				return none, ErrObservation
			}
			_, present, err := s.findExactAttemptJob(ctx, attempt, jobID)
			if err != nil || present && exact.Attempt != 0 {
				return none, ErrObservation
			}
			if present {
				exact = attempt.Run()
			}
		}
	}
	if exact.Attempt == 0 {
		return none, ErrObservation
	}

	key := cihealth.JobKey{
		Attempt: cihealth.AttemptKey{Source: s.SourceID(), RepositoryID: repo.GitHubID, WorkflowID: exact.WorkflowID, RunID: exact.RunID, Attempt: exact.Attempt},
		JobID:   jobID,
	}
	finished, page, err := s.readExactJobCompletionWithPage(ctx, garmRepo, ExactJobCompletionQuery{Job: key, RunnerID: runnerID, RunnerName: runnerName})
	if err != nil {
		return none, ErrObservation
	}
	f, valid := finished.Facts(s)
	if !valid || ctx.Err() != nil || f.Job != key || f.RunnerID != o.RunnerID || f.Conclusion != o.Conclusion ||
		o.CompletedAt == nil || !f.StartedAt.Equal(o.StartedAt) || !f.CompletedAt.Equal(*o.CompletedAt) {
		return none, ErrObservation
	}
	// Retain the same repository/runner/source identity used by the immutable
	// lifecycle journal. Only the verified exact join supplies the attempt if
	// omitted, and only its fresh read supplies ObservedAt.
	o.RunAttempt, o.ObservedAt = f.Job.Attempt.Attempt, f.ObservedAt
	o.ExactJob = &f.Job
	receipt := ExactJobCompletion{unseal: func(source *CIHealthSource, at time.Time) (ExactJobCompletionFacts, bool) {
		if !activeAssignmentLive(scope) {
			return ExactJobCompletionFacts{}, false
		}
		facts, ok := finished.factsAt(source, at)
		if !ok || !activeAssignmentLive(scope) {
			return ExactJobCompletionFacts{}, false
		}
		return facts, true
	}}
	return ExactRunnerCompletionResolution{
		lifecycle: JobLifecycleObservation{record: o, verified: true},
		receipt:   receipt,
		page:      page,
	}, nil
}

// ResolveExactActiveRunnerAssignment resolves one discovered in-progress job ID
// to a sealed ActiveRunnerAssignment on the exact enrolled attempt and runner.
// It uses the same authenticated GET client and ReadActiveRunnerAssignment path;
// neither a runner name nor a direct job read alone substitutes for the full
// bounded attempt-jobs membership proof.
func (s *CIHealthSource) ResolveExactActiveRunnerAssignment(ctx context.Context, garmRepo string, jobID, runnerID int64, runnerName string) (ActiveRunnerAssignment, error) {
	var none ActiveRunnerAssignment
	repo, ok := s.enrolled(ctx, garmRepo)
	if !ok || jobID <= 0 || runnerID <= 0 || runnerName == "" || len(runnerName) > 128 || ciLabel(runnerName, false) != runnerName {
		return none, ErrObservation
	}
	lookup, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	seed, err := s.client.observeExactJob(lookup, repo.Repository, jobID, true)
	if err != nil || !seed.Valid() {
		return none, ErrObservation
	}
	o := seed.Record()
	if o.Status != "in_progress" || o.RunnerID != runnerID || o.RunnerName != runnerName {
		return none, ErrObservation
	}
	var exact CIRun
	if o.RunAttempt > 0 {
		attempt, err := s.ReadCIAttempt(lookup, garmRepo, o.RunID, o.RunAttempt)
		if err != nil || attempt.run.Status != "in_progress" {
			return none, ErrObservation
		}
		exact = attempt.Run()
	} else {
		var latest ciRunWire
		if err := s.client.get(lookup, ciRoot(repo)+ciRunPath(o.RunID), url.Values{}, &latest); err != nil {
			return none, ErrObservation
		}
		upper, ok := latest.validate(repo, time.Now().UTC())
		if !ok || upper.RunID != o.RunID || upper.Attempt > maxExactJobResolutionAttempts {
			return none, ErrObservation
		}
		for n := int64(1); n <= upper.Attempt; n++ {
			attempt, err := s.ReadCIAttempt(lookup, garmRepo, o.RunID, n)
			if err != nil || attempt.run.WorkflowID != upper.WorkflowID {
				return none, ErrObservation
			}
			_, present, err := s.findExactAttemptJob(lookup, attempt, jobID)
			if err != nil || present && exact.Attempt != 0 {
				return none, ErrObservation
			}
			if present && attempt.run.Status == "in_progress" {
				exact = attempt.Run()
			}
		}
	}
	if exact.Attempt == 0 {
		return none, ErrObservation
	}
	key := cihealth.JobKey{
		Attempt: cihealth.AttemptKey{Source: s.SourceID(), RepositoryID: repo.GitHubID, WorkflowID: exact.WorkflowID, RunID: exact.RunID, Attempt: exact.Attempt},
		JobID:   jobID,
	}
	return s.ReadActiveRunnerAssignment(ctx, garmRepo, key)
}
