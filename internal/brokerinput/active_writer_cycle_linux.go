//go:build linux

package brokerinput

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// ActiveGrantCycle routes fixed-pool GARM demand observation -> scoped plan ->
// atomic active-ledger grant retirement & issuance strictly through the
// separately operated Tier 1 writer RPC (allocator role). It never opens the
// canonical active SQLite ledger directly and never mutates GARM pool settings.
func ActiveGrantCycle(
	ctx context.Context,
	writer *tier1writer.Client,
	source *garmapi.DemandClient,
	opt capacitybroker.Options,
	ttl time.Duration,
	expectedOwnerEpochs ...map[string]string,
) (GrantCycleResult, error) {
	result, _, err := activeGrantCycleCore(ctx, writer, source, opt, ttl, expectedOwnerEpochs...)
	return result, err
}

func activeGrantCycleCore(
	ctx context.Context,
	writer *tier1writer.Client,
	source *garmapi.DemandClient,
	opt capacitybroker.Options,
	ttl time.Duration,
	expectedOwnerEpochs ...map[string]string,
) (GrantCycleResult, int64, error) {
	if ctx == nil || ctx.Err() != nil || writer == nil || source == nil || ttl < time.Minute || ttl > time.Hour || len(expectedOwnerEpochs) > 1 {
		return GrantCycleResult{}, 0, capacitybroker.ErrSnapshot
	}
	observation, err := source.Observe(ctx)
	if err != nil {
		return GrantCycleResult{}, 0, err
	}
	sourceIdentity := source.SourceIdentity()
	if sourceIdentity == "" || observation.SourceIdentity() != sourceIdentity {
		return GrantCycleResult{}, 0, capacitybroker.ErrSnapshot
	}
	opt.Now = time.Now().UTC()
	planState, err := writer.ReadPlanningState(ctx)
	if err != nil {
		return GrantCycleResult{}, 0, err
	}
	if _, _, err = enrolledCycle(planState.State, planState.Charges, observation, sourceIdentity, opt, ttl); err != nil {
		return GrantCycleResult{}, 0, err
	}

	// Retire only expired or superseded unused grants through the writer RPC;
	// never touch consumed reservations or infer release from counts/timeouts.
	for _, g := range cycleRetirementCandidates(planState.State.Grants, opt.Now) {
		if err := ctx.Err(); err != nil {
			return GrantCycleResult{}, 0, err
		}
		expired := !g.Spec.ExpiresAt.After(opt.Now)
		opKind := "retire-superseded"
		if expired {
			opKind = "retire-expired"
		}
		opID := tier1writer.DeterministicOperationID(opKind, g.ID)
		if _, err := writer.RetireGrant(ctx, opID, planState.Generation, g.ID, expired, !expired); err != nil {
			return GrantCycleResult{}, 0, err
		}
	}

	// Re-read canonical post-maintenance planning state & generation so the
	// revision CAS matches the exact post-retirement audit sequence.
	planState, err = writer.ReadPlanningState(ctx)
	if err != nil {
		return GrantCycleResult{}, 0, err
	}
	opt.Now = time.Now().UTC()
	plan, batch, err := enrolledCycle(planState.State, planState.Charges, observation, sourceIdentity, opt, ttl)
	if err != nil {
		return GrantCycleResult{}, 0, err
	}
	if len(batch.Grants) == 0 {
		return GrantCycleResult{Plan: plan}, planState.State.Sequence, nil
	}
	opID := tier1writer.DeterministicOperationID("active-grant-cycle", batch.ID)
	issued, err := writer.IssueGrants(ctx, opID, planState.Generation, batch, expectedOwnerEpochs...)
	if err != nil {
		return GrantCycleResult{}, 0, err
	}
	return GrantCycleResult{BatchID: batch.ID, Plan: plan, Grants: issued.Grants}, planState.State.Sequence, nil
}

// ActiveGrantCycleWithSharedCapEvidence executes one fixed-pool grant cycle
// through the Tier 1 writer RPC and, when queued jobs remain unassigned without
// grants, collects strictly read-only shared-cap denial observations via
// writer.ObserveSharedCapDenial (zero second write, bound strictly to the
// occupying runner's charged reservation request_key).
func ActiveGrantCycleWithSharedCapEvidence(
	ctx context.Context,
	writer *tier1writer.Client,
	source *garmapi.DemandClient,
	opt capacitybroker.Options,
	ttl time.Duration,
	expectedOccupyingRequestKey string,
	expectedOwnerEpochs ...map[string]string,
) (SharedCapCycleResult, error) {
	return activeGrantCycleWithSharedCapEvidence(ctx, writer, source, opt, ttl, expectedOccupyingRequestKey, nil, expectedOwnerEpochs...)
}

func activeGrantCycleWithSharedCapEvidence(
	ctx context.Context,
	writer *tier1writer.Client,
	source *garmapi.DemandClient,
	opt capacitybroker.Options,
	ttl time.Duration,
	expectedOccupyingRequestKey string,
	beforeObserve func(),
	expectedOwnerEpochs ...map[string]string,
) (SharedCapCycleResult, error) {
	cycle, decisionSeq, err := activeGrantCycleCore(ctx, writer, source, opt, ttl, expectedOwnerEpochs...)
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

	planState, err := writer.ReadPlanningState(ctx)
	if err != nil {
		return SharedCapCycleResult{}, err
	}
	for _, job := range cycle.Plan.RemainingJobs {
		if len(job.Candidates) != 1 {
			continue
		}
		poolID := job.Candidates[0]
		profile, ok := planState.State.PoolProfiles[poolID]
		poolCfg, poolOK := planState.State.Config.Pools[poolID]
		if !ok || !poolOK || len(poolCfg.Hosts) == 0 {
			continue
		}
		host := poolCfg.Hosts[0]
		hostBinding, hOK := planState.State.HostBindings[host]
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
		resp, err := writer.ObserveSharedCapDenial(ctx, tier1writer.ObserveCapDenialRequest{
			CandidateSpec:          candidate,
			DecisionAuditSequence:  decisionSeq,
			ExpectedPolicyRevision: planState.State.Policy.Revision,
			ExpectedChargedRunner:  expectedOccupyingRequestKey,
		})
		if err != nil {
			return SharedCapCycleResult{}, err
		}
		if !resp.Denied {
			continue
		}
		obs := resp.Observation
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

// ActiveService runs one sequential fixed-pool allocator loop against the
// separately operated Tier 1 writer RPC (no local writable ledger handle).
type ActiveService struct {
	writer   *tier1writer.Client
	source   *garmapi.DemandClient
	opt      capacitybroker.Options
	ttl      time.Duration
	interval time.Duration

	mu      sync.Mutex
	status  LoopStatus
	running bool
}

// NewActiveService constructs the active-writer allocator loop service.
func NewActiveService(writer *tier1writer.Client, source *garmapi.DemandClient, opt capacitybroker.Options, ttl, interval time.Duration) (*ActiveService, error) {
	if writer == nil || source == nil || ttl < time.Minute || ttl > time.Hour || interval < time.Minute || interval > time.Hour {
		return nil, capacitybroker.ErrSnapshot
	}
	return &ActiveService{
		writer:   writer,
		source:   source,
		opt:      opt,
		ttl:      ttl,
		interval: interval,
		status:   LoopStatus{State: "not_started"},
	}, nil
}

// Snapshot returns the current process-local allocator loop status.
func (s *ActiveService) Snapshot() LoopStatus {
	if s == nil {
		return LoopStatus{State: "unconfigured", ObservedAt: time.Now().UTC()}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.status
	out.ObservedAt = time.Now().UTC()
	return out
}

// Run executes sequential ActiveGrantCycle iterations until ctx is canceled.
// Operator pause (ErrGrantsPaused) is surfaced as state="paused" without
// stopping existing jobs; authority fence surfaces state="blocked".
func (s *ActiveService) Run(ctx context.Context) error {
	if s == nil || ctx == nil {
		return capacitybroker.ErrSnapshot
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return ErrServiceRunning
	}
	if ctx.Err() != nil {
		s.mu.Unlock()
		return ctx.Err()
	}
	s.running = true
	s.status.StartedAt = time.Now().UTC()
	s.status.StoppedAt = time.Time{}
	s.status.State = "starting"
	s.status.ReasonCode = ""
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.running = false
		s.status.State = "stopped"
		s.status.InFlight = false
		s.status.StoppedAt = time.Now().UTC()
		s.mu.Unlock()
	}()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.mu.Lock()
		s.status.State = "running"
		s.status.InFlight = true
		s.status.LastAttemptAt = time.Now().UTC()
		s.status.AttemptCount++
		s.status.LastBatchID = ""
		s.status.LastGrantCount = 0
		s.status.ReasonCode = ""
		s.mu.Unlock()

		child, cancel := context.WithTimeout(ctx, 90*time.Second)
		// The writer derives fresh owner evidence from its attached custody.
		// The allocator sends intent and demand, not expected owner authority.
		result, err := ActiveGrantCycle(child, s.writer, s.source, s.opt, s.ttl)
		cancel()

		s.mu.Lock()
		now := time.Now().UTC()
		s.status.InFlight = false
		s.status.LastCompletedAt = now
		switch {
		case ctx.Err() != nil:
			s.status.State = "failed"
			s.status.ReasonCode = "cancelled"
		case errors.Is(err, tier1writer.ErrGrantsPaused):
			s.status.State = "paused"
			s.status.ReasonCode = "grants_paused"
		case errors.Is(err, tier1writer.ErrFenced), errors.Is(err, tier1writer.ErrConflict):
			s.status.State = "blocked"
			s.status.ReasonCode = "authority_fenced"
		case err != nil:
			s.status.State = "failed"
			s.status.ReasonCode = "cycle_failed"
		default:
			s.status.State = "waiting"
			s.status.SuccessCount++
			s.status.LastSuccessAt = now
			s.status.LastBatchID = result.BatchID
			s.status.LastGrantCount = len(result.Grants)
		}
		s.mu.Unlock()

		if err := ctx.Err(); err != nil {
			return err
		}
		timer := time.NewTimer(s.interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
