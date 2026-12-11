//go:build linux

package brokerinput

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

// SharedCapDenialEvidence records a strictly read-only, non-mutating post-cycle
// observation of why an unassigned queued job in an isolated fixed-label stock
// GARM pool is blocked exclusively by the named shared ServerGroup's runner
// limit while CPU/RAM/disk/global/host/pool/repo budgets fit.
//
// Because GrantCycle's planner withholds grants in-memory without submitting a
// mutating write batch, ObservationKind is explicitly labeled as
// admission.SharedGroupCapReadOnlyObservationKind ("read_only_later_observation")
// rather than proof of an atomic write-transaction refusal. MatchesDecisionSequence
// reports whether the read-only observation saw the exact same ledger audit
// sequence as the planning decision. OccupyingRunner binds strictly to A's
// charged reservation request_key, never a runner name or dispatch permit ID.
type SharedCapDenialEvidence struct {
	ObservationKind         string                                   `json:"observation_kind"`
	ReadOnly                bool                                     `json:"read_only"`
	MatchesDecisionSequence bool                                     `json:"matches_decision_sequence"`
	QueuedJobID             string                                   `json:"queued_job_id"`
	PoolID                  string                                   `json:"pool_id"`
	RepositoryID            string                                   `json:"repository_id"`
	Host                    string                                   `json:"host"`
	GroupID                 string                                   `json:"group_id"`
	PolicyRevision          int64                                    `json:"policy_revision"`
	AuditSequence           int64                                    `json:"audit_sequence"`
	GroupRunnerLimit        int64                                    `json:"group_runner_limit"`
	ChargedGroupRunners     int64                                    `json:"charged_group_runners"`
	OccupyingRunner         admission.BrokerGrantDenialChargedRunner `json:"occupying_runner,omitempty"`
	OccupyingRunnerBound    bool                                     `json:"occupying_runner_bound"`
	ObservedAt              time.Time                                `json:"observed_at"`
}

type SharedCapCycleResult struct {
	Cycle            GrantCycleResult          `json:"cycle"`
	SharedCapDenials []SharedCapDenialEvidence `json:"shared_cap_denials,omitempty"`
}

// GrantCycleWithSharedCapEvidence runs normal GrantCycle over preconfigured
// fixed-label stock GARM pools (never mutating GARM pool settings or labels).
// Whenever queued jobs remain unassigned without grants, it collects strictly
// read-only (PRAGMA query_only) shared-cap observations via
// ObserveSharedGroupCapDenialReadOnly — never invoking a grant-issuing write
// API during evidence collection, so a slot becoming free between decision and
// observation can never silently issue a grant.
//
// expectedOccupyingRequestKey must be the charged reservation request_key of
// the occupying runner (never a runner name or dispatch permit ID).
func GrantCycleWithSharedCapEvidence(ctx context.Context, store *admission.SQLiteStore, source *garmapi.DemandClient, opt capacitybroker.Options, ttl time.Duration, expectedOccupyingRequestKey string) (SharedCapCycleResult, error) {
	return grantCycleWithSharedCapEvidence(ctx, store, source, opt, ttl, expectedOccupyingRequestKey, nil)
}

func grantCycleWithSharedCapEvidence(ctx context.Context, store *admission.SQLiteStore, source *garmapi.DemandClient, opt capacitybroker.Options, ttl time.Duration, expectedOccupyingRequestKey string, beforeObserve func()) (SharedCapCycleResult, error) {
	cycle, decisionSeq, err := grantCycleCore(ctx, store, source, opt, ttl)
	if err != nil {
		return SharedCapCycleResult{}, err
	}
	out := SharedCapCycleResult{Cycle: cycle}
	if len(cycle.Grants) > 0 || len(cycle.Plan.RemainingJobs) == 0 {
		return out, nil
	}
	if beforeObserve != nil {
		beforeObserve()
	}

	for _, job := range cycle.Plan.RemainingJobs {
		if len(job.Candidates) != 1 {
			continue
		}
		poolID := job.Candidates[0]
		state, err := store.ReadBrokerGrantState(ctx)
		if err != nil {
			return SharedCapCycleResult{}, err
		}
		profile, ok := state.PoolProfiles[poolID]
		poolCfg, poolOK := state.Config.Pools[poolID]
		if !ok || !poolOK || len(poolCfg.Hosts) == 0 {
			continue
		}
		host := poolCfg.Hosts[0]
		hostBinding, hOK := state.PoolBinding(poolID, host)
		if !hOK {
			continue
		}
		candidate := admission.BrokerGrantSpec{
			Authority:           profile.Authority,
			Host:                host,
			HostBindingSequence: hostBinding.Sequence,
			Resources:           profile.Resources,
			Execution:           profile.Execution,
		}
		obs, denied, err := store.ObserveSharedGroupCapDenialReadOnly(ctx, candidate, state.Policy.Revision, decisionSeq, expectedOccupyingRequestKey)
		if err != nil {
			return SharedCapCycleResult{}, err
		}
		if !denied {
			continue
		}
		out.SharedCapDenials = append(out.SharedCapDenials, SharedCapDenialEvidence{
			ObservationKind:         obs.ObservationKind,
			ReadOnly:                obs.ReadOnly,
			MatchesDecisionSequence: obs.MatchesDecisionSequence,
			QueuedJobID:             job.ID,
			PoolID:                  poolID,
			RepositoryID:            profile.Repository,
			Host:                    host,
			GroupID:                 obs.GroupID,
			PolicyRevision:          obs.PolicyRevision,
			AuditSequence:           obs.AuditSequence,
			GroupRunnerLimit:        obs.GroupRunnerLimit,
			ChargedGroupRunners:     obs.ChargedGroupRunners,
			OccupyingRunner:         obs.OccupyingRunner,
			OccupyingRunnerBound:    obs.OccupyingRunnerBound,
			ObservedAt:              obs.ObservedAt,
		})
	}
	return out, nil
}
