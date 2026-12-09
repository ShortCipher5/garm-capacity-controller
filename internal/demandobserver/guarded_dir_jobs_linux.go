//go:build linux

package demandobserver

import (
	"context"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

// ObserveGuardedDirJobs uses discovery only for locators. A direct GET and
// exact attempt-membership receipt must bind the original numeric runner
// before either event is recorded. An empty scan has no durable effect.
func (s *CIHealthSource) ObserveGuardedDirJobs(caller context.Context, store *admission.SQLiteStore,
	generation uint64, pin admission.GuardedDirRoute, after int64, lookback time.Duration) (int64, error) {
	ctx, cancel, err := s.BindLocalLifetime(caller)
	if err != nil || lookback < time.Minute || lookback > 31*24*time.Hour {
		if cancel != nil {
			cancel()
		}
		return after, ErrObserver
	}
	defer cancel()
	target, err := store.ReadGuardedDirJobTarget(ctx, pin, generation)
	if err != nil {
		return after, err
	}
	repos := s.Repositories()
	index := slices.IndexFunc(repos, func(r demandrepair.CIRepository) bool {
		return r.GarmID == target.Repository && "https://"+r.Host+"/"+r.Owner+"/"+r.Name == target.GitHubURL
	})
	if index == -1 {
		return after, ErrObserver
	}
	repo := repos[index].Repository
	complete := func(id int64) error {
		resolved, err := s.source.ResolveExactRunnerCompletionWithReceipt(ctx, repo.GarmID, id, target.RunnerID, target.RunnerName)
		if err != nil {
			return err
		}
		proof, ok := resolved.Completion(s.source)
		if !ok {
			return ErrObserver
		}
		return store.RecordGuardedDirCompletion(ctx, pin, generation, target, s.source, proof)
	}
	if target.KnownJobID > 0 {
		// A long-running job can outlive the discovery window. Its previous
		// assignment only supplies a locator for a new authenticated read.
		_ = complete(target.KnownJobID)
	}
	now := time.Now().UTC()
	jobs, err := s.client.Read(ctx, repo, now.Add(-lookback), now)
	if err != nil {
		return after, err
	}
	slices.SortFunc(jobs, func(a, b demandrepair.Job) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	examined := 0
	for _, job := range jobs {
		if job.ID <= after || job.ID == target.KnownJobID || (job.Status != "in_progress" && job.Status != "completed") {
			continue
		}
		if ctx.Err() != nil {
			return after, ctx.Err()
		}
		after = job.ID
		if job.Status == "completed" {
			_ = complete(job.ID)
		} else if assigned, err := s.source.ResolveExactActiveRunnerAssignment(ctx, repo.GarmID, job.ID, target.RunnerID, target.RunnerName); err == nil {
			_ = store.RecordGuardedDirAssignment(ctx, pin, generation, target, s.source, assigned)
		}
		examined++
		if examined == 16 {
			return after, ctx.Err()
		}
	}
	return 0, ctx.Err()
}

// VerifyExactGuardedDirCompletion performs a direct authenticated GitHub read
// for target's exact (RepositoryID, WorkflowID, RunID, Attempt, JobID) and
// numeric RunnerID, confirming completion and matching CompletedAt. It never
// relies on webhooks, runner status reads, or name-only matches.
func (s *CIHealthSource) VerifyExactGuardedDirCompletion(caller context.Context, target admission.GuardedDirDrainTarget) error {
	if s == nil || s.source == nil || !target.Original.Valid() || target.RunnerID <= 0 || target.CompletedAt.IsZero() {
		return ErrObserver
	}
	ctx, cancel, err := s.BindLocalLifetime(caller)
	if err != nil {
		if cancel != nil {
			cancel()
		}
		return ErrObserver
	}
	defer cancel()
	repoID := target.Original.PreStart.Allocation.RepositoryID
	exact, err := s.source.ReadExactJobCompletion(ctx, repoID, demandrepair.ExactJobCompletionQuery{
		Job:        target.Job,
		RunnerID:   target.RunnerID,
		RunnerName: target.Original.PreStart.NativeName,
	})
	if err != nil {
		return ErrObserver
	}
	facts, ok := exact.Facts(s.source)
	if !ok || facts.Job != target.Job || facts.RunnerID != target.RunnerID ||
		facts.CompletedAt.IsZero() || !facts.CompletedAt.Equal(target.CompletedAt) {
		return ErrObserver
	}
	return nil
}

// VerifyGuardedDirRunnerEligibility performs a strictly read-only preflight
// check against GitHub verifying both registration eligibility (GitHub serves
// the exact pinned Linux runner release and archive SHA-256) and runtime
// eligibility (all pinned controlled-test workflows are active and no
// conflicting runner registration exists).
func (s *CIHealthSource) VerifyGuardedDirRunnerEligibility(caller context.Context, garmRepoID string, query demandrepair.RunnerEligibilityQuery) (demandrepair.RunnerEligibilityReport, error) {
	if s == nil || s.source == nil || garmRepoID == "" {
		return demandrepair.RunnerEligibilityReport{HoldReasons: []string{"github_eligibility_source_unavailable"}}, ErrObserver
	}
	ctx, cancel, err := s.BindLocalLifetime(caller)
	if err != nil {
		if cancel != nil {
			cancel()
		}
		return demandrepair.RunnerEligibilityReport{HoldReasons: []string{"github_eligibility_source_unavailable"}}, ErrObserver
	}
	defer cancel()
	return s.source.ObserveRunnerEligibility(ctx, garmRepoID, query)
}
