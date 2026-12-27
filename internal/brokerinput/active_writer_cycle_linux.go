//go:build linux

package brokerinput

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

var (
	ErrPlacementPressureHeld        = errors.New("new placements held for sustained host pressure")
	ErrPlacementPressureUnavailable = errors.New("current host pressure placement authority unavailable")
)

// ActivePlacementVeto may withhold a new grant batch or supply the deadline
// of current authenticated pressure evidence. It has no authority to grant.
type ActivePlacementVeto func(context.Context, tier1writer.PlanningStateResponse, []admission.BrokerGrantSpec) (time.Time, error)

// ActiveGrantIssuer attaches a backend-specific writer RPC to the already
// reconciled, capacity-bounded plan. It cannot increase the proposed batch.
type ActiveGrantIssuer func(context.Context, uint64, admission.BrokerGrantBatch) (GrantCycleResult, error)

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
	result, _, err := activeGrantCycleCore(ctx, writer, source, opt, ttl, nil, expectedOwnerEpochs...)
	return result, err
}

func activeGrantCycleCore(
	ctx context.Context,
	writer *tier1writer.Client,
	source *garmapi.DemandClient,
	opt capacitybroker.Options,
	ttl time.Duration,
	veto ActivePlacementVeto,
	expectedOwnerEpochs ...map[string]string,
) (GrantCycleResult, int64, error) {
	return activeGrantCycleWithIssuer(ctx, writer, source, opt, ttl, veto, nil, nil, expectedOwnerEpochs...)
}

func activeGrantCycleWithIssuer(ctx context.Context, writer *tier1writer.Client, source *garmapi.DemandClient, opt capacitybroker.Options,
	ttl time.Duration, veto ActivePlacementVeto, issuer ActiveGrantIssuer, guard PreparationGuard, expectedOwnerEpochs ...map[string]string) (GrantCycleResult, int64, error) {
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
	if !planState.State.Ready {
		if err := withdrawStoppedPreparation(ctx, writer, planState, observation, opt, guard); err != nil {
			return GrantCycleResult{}, 0, err
		}
		return GrantCycleResult{}, 0, capacitybroker.ErrSnapshot
	}
	if _, _, err = enrolledCycle(activeIdleTargets(planState, observation), planState.Charges, activeGrantDemand(planState, observation), sourceIdentity, opt, ttl); err != nil {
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
	plan, batch, err := enrolledCycle(activeIdleTargets(planState, observation), planState.Charges, activeGrantDemand(planState, observation), sourceIdentity, opt, ttl)
	if err != nil {
		return GrantCycleResult{}, 0, err
	}
	changed, err := planDirPreparation(ctx, writer, planState, observation, opt, veto, guard, len(batch.Grants) > 0)
	if err != nil {
		return GrantCycleResult{}, 0, err
	}
	if changed || len(batch.Grants) == 0 {
		// A withdrawal changes the audit revision. Replan the real grant on
		// the next cycle, after the host confirms withdrawal.
		return GrantCycleResult{Plan: plan}, planState.State.Sequence, nil
	}
	if veto != nil {
		deadline, err := veto(ctx, planState, batch.Grants)
		if err != nil {
			return GrantCycleResult{}, 0, err
		}
		if !time.Now().Before(deadline) {
			return GrantCycleResult{}, 0, ErrPlacementPressureUnavailable
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	if issuer != nil {
		result, err := issuer(ctx, planState.Generation, batch)
		if err != nil {
			return GrantCycleResult{}, 0, err
		}
		result.Plan = plan
		return result, planState.State.Sequence, nil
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
	cycle, decisionSeq, err := activeGrantCycleCore(ctx, writer, source, opt, ttl, nil, expectedOwnerEpochs...)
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
		hostBinding, hOK := planState.State.PoolBinding(poolID, host)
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
	fleet    func() (*garmapi.DemandClient, ActiveGrantIssuer, PreparationGuard, error)
	writer   *tier1writer.Client
	source   *garmapi.DemandClient
	opt      capacitybroker.Options
	ttl      time.Duration
	interval time.Duration
	veto     ActivePlacementVeto
	issuer   ActiveGrantIssuer

	mu      sync.Mutex
	status  LoopStatus
	running bool
}

// NewActiveService constructs the active-writer allocator loop service.
func NewActiveService(writer *tier1writer.Client, source *garmapi.DemandClient, opt capacitybroker.Options, ttl, interval time.Duration) (*ActiveService, error) {
	return NewActiveServiceWithPlacementVeto(writer, source, opt, ttl, interval, nil)
}

func NewActiveServiceWithPlacementVeto(writer *tier1writer.Client, source *garmapi.DemandClient, opt capacitybroker.Options, ttl, interval time.Duration, veto ActivePlacementVeto) (*ActiveService, error) {
	if writer == nil || source == nil || ttl < time.Minute || ttl > time.Hour || interval < time.Minute || interval > time.Hour {
		return nil, capacitybroker.ErrSnapshot
	}
	return &ActiveService{
		writer:   writer,
		source:   source,
		opt:      opt,
		ttl:      ttl,
		interval: interval,
		veto:     veto,
		status:   LoopStatus{State: "not_started"},
	}, nil
}

// AttachGrantIssuer installs the opt-in backend dispatcher before the loop.
func (s *ActiveService) AttachGrantIssuer(issuer ActiveGrantIssuer) error {
	if s == nil || issuer == nil {
		return capacitybroker.ErrSnapshot
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running || s.issuer != nil || s.fleet != nil {
		return ErrServiceRunning
	}
	s.issuer = issuer
	return nil
}

// AttachFleetResolver pins the demand reader and the matching dispatcher
// together for a complete cycle. Invalid configuration never falls back to
// ordinary issuance for a guarded pool.
func (s *ActiveService) AttachFleetResolver(resolve func() (*garmapi.DemandClient, ActiveGrantIssuer, PreparationGuard, error)) error {
	if s == nil || resolve == nil {
		return capacitybroker.ErrSnapshot
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running || s.issuer != nil || s.fleet != nil {
		return ErrServiceRunning
	}
	s.fleet = resolve
	return nil
}

func (s *ActiveService) runCycle(ctx context.Context) (GrantCycleResult, int64, error) {
	source, issuer := s.source, s.issuer
	var guard PreparationGuard
	if s.fleet != nil {
		var err error
		source, issuer, guard, err = s.fleet()
		if err != nil || source == nil || issuer == nil || guard == nil {
			return GrantCycleResult{}, 0, ErrRuntimeAuthority
		}
	}
	return activeGrantCycleWithIssuer(ctx, s.writer, source, s.opt, s.ttl, s.veto, issuer, guard)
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
		result, _, err := s.runCycle(child)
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
		case errors.Is(err, ErrPlacementPressureHeld):
			s.status.State = "blocked"
			s.status.ReasonCode = "host_pressure_held"
		case errors.Is(err, ErrPlacementPressureUnavailable):
			s.status.State = "blocked"
			s.status.ReasonCode = "host_pressure_unavailable"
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

// Stock minimum idle is production demand only on commissioned routes that
// can create an ordinary spare runner. A workflow-bound route cannot attach
// guarded storage to that spare before it has a real approved queued job.
func activeIdleTargets(view tier1writer.PlanningStateResponse, observed garmapi.DemandObservation) admission.BrokerGrantState {
	state := view.State
	minimum := map[string]uint64{}
	for _, p := range observed.Pools {
		minimum[p.ID] = p.MinIdleRunners
	}
	state.Policy.Repositories = slices.Clone(state.Policy.Repositories)
	for i, r := range state.Policy.Repositories {
		r.Pools = slices.Clone(r.Pools)
		for j, p := range r.Pools {
			bound, known := view.WorkflowBoundPools[p.ID]
			if !known {
				continue
			}
			if bound {
				p.WarmIdle = 0
			} else {
				p.WarmIdle = max(p.WarmIdle, int64(min(uint64(p.MaxRunners), minimum[p.ID])))
			}
			r.Pools[j] = p
		}
		state.Policy.Repositories[i] = r
	}
	return state
}

// The stock queue can list several eligible pools for one job. Concurrent
// grant planning must follow the pool that actually holds that job, even
// when another eligible pool would rank first. Do not mutate the observation
// used by the next revision or by the independent reservation planner.
func activeGrantDemand(view tier1writer.PlanningStateResponse, obs garmapi.DemandObservation) garmapi.DemandObservation {
	if !view.ConcurrentDirPools && len(view.ReadyDirJobs) == 0 {
		return obs
	}
	obs.Jobs = slices.Clone(obs.Jobs)
	for i, job := range obs.Jobs {
		obs.Jobs[i].CandidatePoolIDs = slices.DeleteFunc(slices.Clone(job.CandidatePoolIDs), func(pool string) bool {
			held, bound := view.ReadyDirJobs[pool]
			// Mixed legacy deployments can also serve ordinary stock pools.
			if !view.ConcurrentDirPools && !bound {
				return false
			}
			return job.Locked || held <= 0 || held != job.WorkflowJobID
		})
	}
	return obs
}
