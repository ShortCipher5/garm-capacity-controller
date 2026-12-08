package demandrepair

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

const exactJobCompletionLifetime = 30 * time.Second

// ExactJobCompletionQuery contains an already-known job and its expected
// runner. The caller must independently obtain the expected runner from an
// immutable registration bound to the original physical guest. This read does
// not discover that relationship, and a runner name alone is never sufficient.
type ExactJobCompletionQuery struct {
	Job        cihealth.JobKey
	RunnerID   int64
	RunnerName string
}

// ExactJobCompletionFacts is one positive GitHub observation, not a proof that
// this was the last job on the runner. No post-job cleanup, future assignment,
// restart/retry, storage, or physical retirement assertion is made.
type ExactJobCompletionFacts struct {
	Job         cihealth.JobKey
	RunnerID    int64
	Conclusion  string
	StartedAt   time.Time
	CompletedAt time.Time
	ObservedAt  time.Time
	ExpiresAt   time.Time
}

// ExactJobCompletion is an opaque, short-lived read receipt. No externally
// constructed facts or configured source label can substitute for this receipt.
type ExactJobCompletion struct {
	unseal func(*CIHealthSource, time.Time) (ExactJobCompletionFacts, bool)
}

// Facts checks the exact source instance and current freshness at use time.
// The returned diagnostic facts are a copy, not a durable authorization token.
func (r ExactJobCompletion) Facts(source *CIHealthSource) (ExactJobCompletionFacts, bool) {
	return r.factsAt(source, time.Now())
}

func (r ExactJobCompletion) factsAt(source *CIHealthSource, now time.Time) (ExactJobCompletionFacts, bool) {
	if r.unseal == nil {
		return ExactJobCompletionFacts{}, false
	}
	return r.unseal(source, now)
}

// ReadExactJobCompletion verifies the exact attempt's immutable repository and
// workflow, finds an exact member of the documented attempt jobs collection,
// and cross-checks the direct job. All requests use the same enrolled,
// authenticated GET client; neither a GARM state nor a webhook can substitute.
func (s *CIHealthSource) ReadExactJobCompletion(ctx context.Context, garmRepo string, want ExactJobCompletionQuery) (ExactJobCompletion, error) {
	receipt, _, err := s.readExactJobCompletionWithPage(ctx, garmRepo, want)
	return receipt, err
}

func (s *CIHealthSource) readExactJobCompletionWithPage(ctx context.Context, garmRepo string, want ExactJobCompletionQuery) (ExactJobCompletion, int, error) {
	var none ExactJobCompletion
	repo, ok := s.enrolled(ctx, garmRepo)
	key := want.Job.Attempt
	if !ok || key.Source != s.SourceID() || key.RepositoryID != repo.GitHubID || key.WorkflowID <= 0 || key.RunID <= 0 || key.Attempt <= 0 || want.Job.JobID <= 0 ||
		want.RunnerID <= 0 || want.RunnerName == "" || len(want.RunnerName) > 128 || ciLabel(want.RunnerName, false) != want.RunnerName {
		return none, 0, ErrObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	attempt, err := s.ReadCIAttempt(ctx, garmRepo, key.RunID, key.Attempt)
	if err != nil || attempt.run.WorkflowID != key.WorkflowID || attempt.RepositoryID() != key.RepositoryID {
		return none, 0, ErrObservation
	}
	member, _, page, present, err := s.findMatchingAttemptJobMemberWithPage(ctx, attempt, false, func(w ciJobWire) (bool, bool) { return w.ID == want.Job.JobID, true }, nil)
	if err != nil || !present || page < 1 || member.Status != "completed" || member.Conclusion == "skipped" || member.RunnerID != want.RunnerID || member.RunnerName != want.RunnerName ||
		member.StartedAt == nil || member.CompletedAt == nil {
		return none, 0, ErrObservation
	}
	job, err := s.client.observeExactJob(ctx, repo.Repository, want.Job.JobID, true)
	if err != nil || !job.Valid() || ctx.Err() != nil {
		return none, 0, ErrObservation
	}
	o := job.Record()
	if o.Repository != repo.Repository || o.JobID != want.Job.JobID || o.RunID != key.RunID || o.RunAttempt != 0 && o.RunAttempt != key.Attempt ||
		o.RunnerID != member.RunnerID || o.RunnerName != member.RunnerName || o.Status != member.Status || o.Conclusion != member.Conclusion || o.CompletedAt == nil ||
		!o.StartedAt.Equal(*member.StartedAt) || !o.CompletedAt.Equal(*member.CompletedAt) ||
		!ciAssignmentTime(o.StartedAt) || !ciAssignmentTime(*o.CompletedAt) ||
		(attempt.run.StartedAt != nil && o.StartedAt.Before(*attempt.run.StartedAt)) {
		return none, 0, ErrObservation
	}
	// Expire relative to the older authenticated read so time spent on the
	// subsequent request can't make earlier enrollment evidence fresher.
	now := time.Now()
	expires := attempt.minted.Add(exactJobCompletionLifetime)
	if now.Before(attempt.minted) || !now.Before(expires) || o.ObservedAt.Before(attempt.at) || o.ObservedAt.After(now.UTC()) ||
		!now.UTC().Before(attempt.at.Add(exactJobCompletionLifetime)) {
		return none, 0, ErrObservation
	}
	facts := ExactJobCompletionFacts{
		Job: want.Job, RunnerID: o.RunnerID, Conclusion: o.Conclusion,
		StartedAt: o.StartedAt.UTC(), CompletedAt: o.CompletedAt.UTC(), ObservedAt: o.ObservedAt, ExpiresAt: attempt.at.Add(exactJobCompletionLifetime),
	}
	return ExactJobCompletion{unseal: func(source *CIHealthSource, at time.Time) (ExactJobCompletionFacts, bool) {
		if source != s || at.Before(now) || !at.Before(expires) || at.UTC().Before(facts.ObservedAt) || !at.UTC().Before(facts.ExpiresAt) {
			return ExactJobCompletionFacts{}, false
		}
		return facts, true
	}}, page, nil
}

// findExactAttemptJob scans the full bounded attempt collection before returning
// the single matching row. Changing totals, page gaps and duplicate identities
// fail closed. This is a collection membership check, not an atomic snapshot
// of all runner assignments or an assertion about work outside the attempt.
func (s *CIHealthSource) findExactAttemptJob(ctx context.Context, attempt CIAttempt, jobID int64) (ciJobWire, bool, error) {
	member, _, present, err := s.findExactAttemptJobMember(ctx, attempt, jobID, false)
	return member, present, err
}

// The registration receipt, if any, is minted at the page that actually
// contained the job, not when later pages finish. A scan cannot renew it.
func (s *CIHealthSource) findExactAttemptJobMember(ctx context.Context, attempt CIAttempt, jobID int64, needActiveReceipt bool) (ciJobWire, CIRunnerAssignmentReceipt, bool, error) {
	return s.findMatchingAttemptJobMember(ctx, attempt, needActiveReceipt, func(w ciJobWire) (bool, bool) { return w.ID == jobID, true }, nil)
}

// Match data fields from the existing bounded attempt-jobs collection.
// Never select a page or return early on the first match: competing
// matches and invalid identities later in the same attempt must refuse.
func (s *CIHealthSource) findMatchingAttemptJobMember(ctx context.Context, attempt CIAttempt, needActiveReceipt bool, match func(ciJobWire) (bool, bool), beforeSource func() bool) (ciJobWire, CIRunnerAssignmentReceipt, bool, error) {
	found, receipt, _, present, err := s.findMatchingAttemptJobMemberWithPage(ctx, attempt, needActiveReceipt, match, beforeSource)
	return found, receipt, present, err
}

func (s *CIHealthSource) findMatchingAttemptJobMemberWithPage(ctx context.Context, attempt CIAttempt, needActiveReceipt bool, match func(ciJobWire) (bool, bool), beforeSource func() bool) (ciJobWire, CIRunnerAssignmentReceipt, int, bool, error) {
	var found ciJobWire
	var receipt CIRunnerAssignmentReceipt
	foundPage := 0
	total := -1
	seen := make(map[int64]bool)
	for page := 1; page > 0 && page <= CIMaxPages; {
		bad := false
		var memberID int64
		batch, err := s.listCIAttemptJobsBeforeSource(ctx, attempt, page, func(w ciJobWire) {
			selected, valid := match(w)
			if !valid || seen[w.ID] || selected && found.ID != 0 {
				bad = true
				return
			}
			seen[w.ID] = true
			if selected {
				found, memberID, foundPage = w, w.ID, page
			}
		}, beforeSource)
		if err != nil || bad || ctx.Err() != nil || total >= 0 && batch.TotalCount != total {
			return ciJobWire{}, CIRunnerAssignmentReceipt{}, 0, false, ErrObservation
		}
		// The existing completion path does not select a receipt from
		// the page. Do not add that per-page scan to its processing.
		if needActiveReceipt && memberID != 0 {
			if r, ok := batch.RunnerAssignment(attempt, memberID); ok {
				receipt = r
			}
		}
		total = batch.TotalCount
		if batch.NextPage == 0 {
			if len(seen) != total {
				return ciJobWire{}, CIRunnerAssignmentReceipt{}, 0, false, ErrObservation
			}
			return found, receipt, foundPage, found.ID > 0, nil
		}
		page = batch.NextPage
	}
	return ciJobWire{}, CIRunnerAssignmentReceipt{}, 0, false, ErrObservation
}
