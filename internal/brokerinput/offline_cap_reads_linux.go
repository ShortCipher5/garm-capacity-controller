package brokerinput

import (
	"context"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

const offlineCapReadBudget = 10 * time.Second

// offlineCapReadScope is trusted local configuration plus an untrusted run
// hint. It carries no observation, runtime credential, or decision authority.
type offlineCapReadScope struct {
	GARMSource, GitHubSource, GARMRepository, HeldRequestKey string
	RepositoryID, JobID, RunID, Attempt                      int64
}

// offlineCapReads is a bounded association of three ordered observations.
// It proves neither cross-system atomicity nor an installed scheduler refusal.
type offlineCapReads struct {
	DemandDigest              string
	DemandFrom, DemandThrough time.Time
	GitHub                    demandrepair.ExactQueuedJob
	Ledger                    admission.OfflineRunnerCapObservation
}

func observeOfflineCapReads(ctx context.Context, store *admission.SQLiteStore, garm *garmapi.DemandClient,
	github *demandrepair.CIHealthSource, scope offlineCapReadScope, opt capacitybroker.Options,
) (offlineCapReads, error) {
	fail := func() (offlineCapReads, error) { return offlineCapReads{}, capacitybroker.ErrSnapshot }
	if ctx == nil || ctx.Err() != nil || store == nil || garm == nil || github == nil ||
		scope.GARMSource == "" || scope.GitHubSource == "" || scope.GARMRepository == "" ||
		scope.HeldRequestKey == "" || scope.RepositoryID <= 0 || scope.JobID <= 0 ||
		scope.RunID <= 0 || scope.Attempt <= 0 || opt.MaxAge <= 0 {
		return fail()
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, offlineCapReadBudget)
	defer cancel()
	if github.SourceID() != scope.GitHubSource || store.CheckOfflineBroker(ctx) != nil {
		return fail()
	}
	observation, err := garm.Observe(ctx)
	if err != nil || observation.SourceIdentity() != scope.GARMSource ||
		garm.SourceIdentity() != scope.GARMSource || observation.Digest == "" ||
		observation.StartedAt.IsZero() || observation.StartedAt.Before(start.UTC()) ||
		observation.FinishedAt.Before(observation.StartedAt) {
		return fail()
	}
	state, charges, err := store.ReadBrokerPlanningState(ctx)
	if err != nil || state.Policy.Revision <= 0 {
		return fail()
	}
	opt.Now = time.Now().UTC()
	plan, batch, err := enrolledCycle(state, charges, observation, scope.GARMSource, opt, time.Minute)
	if err != nil || len(batch.Grants) != 0 {
		return fail()
	}
	proposal, ok := plan.ProposedRunnerCap()
	if !ok || proposal.Repository != scope.GARMRepository ||
		proposal.CandidateJobID != scope.GARMRepository+":"+strconv.FormatInt(scope.JobID, 10) {
		return fail()
	}
	labels, ok := exactOfflineCapLabels(observation, scope, proposal.Pool)
	if !ok {
		return fail()
	}
	profile, ok := state.PoolProfiles[proposal.Pool]
	if !ok || profile.Repository != scope.GARMRepository ||
		profile.SourceIdentity != scope.GARMSource || profile.Resources.Runners != 1 || resources(profile.Resources) != proposal.Size {
		return fail()
	}
	binding, ok := state.PoolBinding(proposal.Pool, proposal.Host)
	if !ok || binding.Sequence <= 0 {
		return fail()
	}
	job, err := github.ObserveExactQueuedJob(ctx, scope.GARMRepository, scope.JobID, scope.RunID, scope.Attempt, labels)
	if err != nil || job.SourceID != scope.GitHubSource || job.RepositoryID != scope.RepositoryID ||
		job.GARMRepository != scope.GARMRepository || job.JobID != scope.JobID || job.RunID != scope.RunID ||
		job.Attempt != scope.Attempt || job.ObservedFrom.Before(observation.FinishedAt) ||
		job.ObservedThrough.Before(job.ObservedFrom) {
		return fail()
	}
	// This spec represents only the argument to the read-only counterfactual.
	// No issuance, maintenance, runner mutation, or audit write occurs here.
	expires := minOfflineCapTime(observation.StartedAt.Add(opt.MaxAge), start.UTC().Add(offlineCapReadBudget))
	if !expires.After(job.ObservedThrough) {
		return fail()
	}
	ledger, err := store.ObserveOfflineRunnerCap(ctx, admission.OfflineRunnerCapCandidate{
		Spec: admission.BrokerGrantSpec{
			Authority: profile.Authority, Host: proposal.Host, HostBindingSequence: binding.Sequence,
			Resources: profile.Resources, Execution: profile.Execution, ExpiresAt: expires,
		},
		ExpectedAuditSequence: state.Sequence, ExpectedPolicyRevision: state.Policy.Revision,
		EvidenceNotBefore: job.ObservedThrough, HeldRequestKey: scope.HeldRequestKey,
	})
	done := time.Now()
	if err != nil || ctx.Err() != nil || done.Sub(start) >= offlineCapReadBudget || !done.UTC().Before(expires) ||
		ledger.CandidateDigest == "" || ledger.Limit != 1 || ledger.GroupID != proposal.Group || ledger.HeldRequestKey != scope.HeldRequestKey ||
		ledger.AuditSequence != state.Sequence || ledger.PolicyRevision != state.Policy.Revision ||
		ledger.ObservedAt.Before(job.ObservedThrough) || ledger.ObservedAt.After(done.UTC()) {
		return fail()
	}
	return offlineCapReads{observation.Digest, observation.StartedAt, observation.FinishedAt, job, ledger}, nil
}

func exactOfflineCapLabels(observation garmapi.DemandObservation, scope offlineCapReadScope, pool string) ([]string, bool) {
	var labels []string
	for _, job := range observation.Jobs {
		if job.RepositoryID != scope.GARMRepository || job.WorkflowJobID != scope.JobID {
			continue
		}
		if labels != nil || job.Locked || len(job.CandidatePoolIDs) != 1 || job.CandidatePoolIDs[0] != pool ||
			len(job.IdleOnlyPoolIDs) != 0 || len(job.Labels) == 0 {
			return nil, false
		}
		labels = append([]string(nil), job.Labels...)
	}
	return labels, labels != nil
}

func minOfflineCapTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
