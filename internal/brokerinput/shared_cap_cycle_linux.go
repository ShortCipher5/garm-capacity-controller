//go:build linux

package brokerinput

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

// SharedCapDenialEvidence binds an unassigned queued job in an isolated
// fixed-label stock GARM pool to the exact ledger transaction that refused its
// grant specifically on the named shared ServerGroup runner limit while
// proving CPU/RAM/disk/pool/repo headroom fit and zero B grants were created.
type SharedCapDenialEvidence struct {
	QueuedJobID          string                                   `json:"queued_job_id"`
	PoolID               string                                   `json:"pool_id"`
	RepositoryID         string                                   `json:"repository_id"`
	Host                 string                                   `json:"host"`
	GroupID              string                                   `json:"group_id"`
	PolicyRevision       int64                                    `json:"policy_revision"`
	AuditSequence        int64                                    `json:"audit_sequence"`
	CandidateBatchDigest string                                   `json:"candidate_batch_digest"`
	GroupRunnerLimit     int64                                    `json:"group_runner_limit"`
	ChargedGroupRunners  int64                                    `json:"charged_group_runners"`
	OccupyingRunner      admission.BrokerGrantDenialChargedRunner `json:"occupying_runner,omitempty"`
	OccupyingRunnerBound bool                                     `json:"occupying_runner_bound"`
	ObservedAt           time.Time                                `json:"observed_at"`
}

type SharedCapCycleResult struct {
	Cycle            GrantCycleResult          `json:"cycle"`
	SharedCapDenials []SharedCapDenialEvidence `json:"shared_cap_denials,omitempty"`
}

// GrantCycleWithSharedCapEvidence runs GrantCycle over preconfigured fixed-label
// stock GARM pools (never mutating GARM pool settings or labels) and, whenever
// queued jobs remain unassigned without grants, captures transactional
// group-runner-cap denial evidence via IssueBrokerGrantsWithBoundDenialObservation.
func GrantCycleWithSharedCapEvidence(ctx context.Context, store *admission.SQLiteStore, source *garmapi.DemandClient, opt capacitybroker.Options, ttl time.Duration, expectedOccupyingRequestKey string) (SharedCapCycleResult, error) {
	cycle, err := GrantCycle(ctx, store, source, opt, ttl)
	if err != nil {
		return SharedCapCycleResult{}, err
	}
	out := SharedCapCycleResult{Cycle: cycle}
	if len(cycle.Grants) > 0 || len(cycle.Plan.RemainingJobs) == 0 {
		return out, nil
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
		hostBinding, hOK := state.HostBindings[host]
		if !hOK {
			continue
		}
		now := time.Now().UTC()
		expires := now.Add(ttl)
		idRaw, _ := json.Marshal(struct {
			Version  string
			JobID    string
			PoolID   string
			Sequence int64
			Revision int64
		}{"shared-cap-denial-probe/v1", job.ID, poolID, state.Sequence, state.Policy.Revision})
		idSum := sha256.Sum256(idRaw)
		probeBatch := admission.BrokerGrantBatch{
			ID:                hex.EncodeToString(idSum[:]),
			ExpectedSequence:  state.Sequence,
			PolicyRevision:    state.Policy.Revision,
			EvidenceNotBefore: &now,
			Grants: []admission.BrokerGrantSpec{{
				Authority:           profile.Authority,
				Host:                host,
				HostBindingSequence: hostBinding.Sequence,
				Resources:           profile.Resources,
				Execution:           profile.Execution,
				ExpiresAt:           expires,
			}},
		}
		grants, obs, issueErr := store.IssueBrokerGrantsWithBoundDenialObservation(ctx, probeBatch, expectedOccupyingRequestKey)
		if !errors.Is(issueErr, admission.ErrBrokerGrant) || len(grants) != 0 {
			continue
		}
		snap, hasSnap := obs.Snapshot()
		if !hasSnap {
			continue
		}
		charged, hasCharged := obs.ChargedRunner()
		out.SharedCapDenials = append(out.SharedCapDenials, SharedCapDenialEvidence{
			QueuedJobID:          job.ID,
			PoolID:               poolID,
			RepositoryID:         profile.Repository,
			Host:                 host,
			GroupID:              snap.GroupID,
			PolicyRevision:       snap.PolicyRevision,
			AuditSequence:        snap.AuditSequence,
			CandidateBatchDigest: snap.CandidateBatchDigest,
			GroupRunnerLimit:     snap.GroupRunnerLimit,
			ChargedGroupRunners:  snap.ChargedGroupRunners,
			OccupyingRunner:      charged,
			OccupyingRunnerBound: hasCharged,
			ObservedAt:           snap.ObservedAt,
		})
	}
	return out, nil
}
