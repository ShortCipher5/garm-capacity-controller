package brokerinput

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

// GrantCycleResult describes only durable capacity bookkeeping. Neither its
// grants nor its advisory job correlations authorize a native create or GARM
// settings mutation. An error returns no apparently successful result; after an
// uncertain commit the next cycle rereads the canonical charged grant history.
type GrantCycleResult struct {
	BatchID string
	Plan    capacitybroker.JobPlan
	Grants  []admission.BrokerGrant
}

// GrantCycle observes the real scoped stock API, reads one coherent ledger
// revision, plans using enrolled profiles and commits a single revision-CAS
// batch. No external callback, caller-built observation or profile map can mint
// source identity. It does not mutate pool settings, retire physical reservations, or activate
// native execution. The existing grant batch is the durable cycle intent.
func GrantCycle(ctx context.Context, store *admission.SQLiteStore, source *garmapi.DemandClient, opt capacitybroker.Options, ttl time.Duration) (GrantCycleResult, error) {
	result, _, err := grantCycleCore(ctx, store, source, opt, ttl)
	return result, err
}

func grantCycleCore(ctx context.Context, store *admission.SQLiteStore, source *garmapi.DemandClient, opt capacitybroker.Options, ttl time.Duration) (GrantCycleResult, int64, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || ttl < time.Minute || ttl > time.Hour {
		return GrantCycleResult{}, 0, capacitybroker.ErrSnapshot
	}
	if err := store.CheckOfflineBroker(ctx); err != nil {
		return GrantCycleResult{}, 0, ErrRuntimeAuthority
	}
	if source == nil {
		return GrantCycleResult{}, 0, capacitybroker.ErrSnapshot
	}
	observation, err := source.Observe(ctx)
	if err != nil {
		return GrantCycleResult{}, 0, err
	}
	// Managed-source identity is minted by the first verified response, not
	// configuration. Capture it only after observation and before ANY ledger
	// maintenance or issuance; a serialized/caller-built observation cannot
	// provide the private matching source identity.
	sourceIdentity := source.SourceIdentity()
	if sourceIdentity == "" || observation.SourceIdentity() != sourceIdentity {
		return GrantCycleResult{}, 0, capacitybroker.ErrSnapshot
	}
	// The clock is sampled after transport completion, not before its latency.
	opt.Now = time.Now().UTC()
	state, charges, err := store.ReadBrokerPlanningState(ctx)
	if err != nil {
		return GrantCycleResult{}, 0, err
	}
	// Validate source/profile/freshness before any maintenance write.
	if _, _, err = enrolledCycle(state, charges, observation, sourceIdentity, opt, ttl); err != nil {
		return GrantCycleResult{}, 0, err
	}
	// Only an audited expiry or revocation of a superseded unused grant releases its charge.
	// A raced consumption aborts this cycle; no reservation is ever retired.
	if err = retireCycleGrants(ctx, store, state.Grants, opt.Now); err != nil {
		return GrantCycleResult{}, 0, err
	}
	// Maintenance may append audit entries and change capacity. Never issue using
	// the pre-maintenance revision, even if another worker performed the retirement.
	state, charges, err = store.ReadBrokerPlanningState(ctx)
	if err != nil {
		return GrantCycleResult{}, 0, err
	}
	opt.Now = time.Now().UTC()
	plan, batch, err := enrolledCycle(state, charges, observation, sourceIdentity, opt, ttl)
	if err != nil {
		return GrantCycleResult{}, 0, err
	}
	if len(batch.Grants) == 0 {
		return GrantCycleResult{Plan: plan}, state.Sequence, nil
	}
	grants, err := store.IssueBrokerGrants(ctx, batch)
	if err != nil {
		return GrantCycleResult{}, 0, err
	}
	return GrantCycleResult{BatchID: batch.ID, Plan: plan, Grants: grants}, state.Sequence, nil
}

// enrolledPlanningSnapshot validates the exact stock/profile/ledger join without
// creating a grant batch or changing any capacity accounting.
func enrolledPlanningSnapshot(state admission.BrokerGrantState, charges []admission.BrokerPlanningCharge, observation garmapi.DemandObservation, source string, opt capacitybroker.Options) (capacitybroker.Snapshot, map[string]map[string]admission.BrokerProfileDomain, error) {
	snapshot, domains, err := enrolledPlanningSnapshotWithReadiness(state, charges, observation, source, opt)
	if err != nil {
		return capacitybroker.Snapshot{}, nil, capacitybroker.ErrSnapshot
	}
	return snapshot, domains, nil
}

// Only the authenticated read-only preview consumes the more specific failure.
// Other callers retain the same generic planning refusal.
func enrolledPlanningSnapshotWithReadiness(state admission.BrokerGrantState, charges []admission.BrokerPlanningCharge, observation garmapi.DemandObservation, source string, opt capacitybroker.Options) (capacitybroker.Snapshot, map[string]map[string]admission.BrokerProfileDomain, error) {
	fail := func() (capacitybroker.Snapshot, map[string]map[string]admission.BrokerProfileDomain, error) {
		return capacitybroker.Snapshot{}, nil, capacitybroker.ErrSnapshot
	}
	activeProfiles := 0
	for id := range state.PoolProfiles {
		if _, ok := state.Config.Pools[id]; ok {
			activeProfiles++
		}
	}
	if source == "" || observation.SourceIdentity() != source || activeProfiles+len(state.PendingBirthPools) != len(state.Config.Pools) {
		return fail()
	}
	observed := map[string]garmapi.DiscoveredPool{}
	for _, p := range observation.Pools {
		if _, exists := observed[p.ID]; exists {
			return fail()
		}
		observed[p.ID] = p
	}
	profiles := map[string]LedgerProfile{}
	domains := map[string]map[string]admission.BrokerProfileDomain{}
	for id, pool := range state.Config.Pools {
		p, ok := state.PoolProfiles[id]
		remote, seen := observed[id]
		if birth, pending := state.PendingBirthPools[id]; pending {
			if ok || !seen || birth.SourceIdentity != source || birth.PoolFingerprint != remote.OwnershipFingerprint || birth.Repository != remote.RepositoryID || !slices.Contains(pool.Hosts, birth.Host) {
				return fail()
			}
			// This entry accounts for an independent pre-birth recipe. It
			// supplies neither a grant domain nor a physical execution profile.
			profiles[id] = LedgerProfile{Repository: birth.Repository, Size: birth.Resources}
			continue
		}
		if !ok || !seen || p.Sequence <= 0 || p.SourceIdentity != source || remote.OwnershipFingerprint != p.PoolFingerprint || p.Pool != id || p.Authority.PoolID != id || p.Repository != remote.RepositoryID || p.Execution.Name != "" {
			return fail()
		}
		domains[id] = map[string]admission.BrokerProfileDomain{}
		for _, d := range p.Domains {
			if _, exists := domains[id][d.Host]; exists {
				return fail()
			}
			domains[id][d.Host] = d
		}
		for _, host := range pool.Hosts {
			d, ok := domains[id][host]
			binding, exists := state.PoolBinding(id, host)
			if !ok || !exists || d.HostBindingSequence != binding.Sequence {
				return fail()
			}
		}
		profiles[id] = LedgerProfile{Repository: p.Repository, Size: p.Resources, Authority: p.Authority, Execution: p.Execution}
	}
	snapshot, err := ledgerSnapshot(state, charges, profiles, opt)
	if err != nil {
		return fail()
	}
	for id := range state.PendingBirthPools {
		p := snapshot.Pools[id]
		p.Hosts = nil // A stock grant cannot target an unborn native route.
		snapshot.Pools[id] = p
	}
	if err = matchStockInflight(&snapshot, state, observation); err != nil {
		return capacitybroker.Snapshot{}, nil, err
	}
	return snapshot, domains, nil
}

func enrolledCycle(state admission.BrokerGrantState, charges []admission.BrokerPlanningCharge, observation garmapi.DemandObservation, source string, opt capacitybroker.Options, ttl time.Duration) (capacitybroker.JobPlan, admission.BrokerGrantBatch, error) {
	fail := func() (capacitybroker.JobPlan, admission.BrokerGrantBatch, error) {
		return capacitybroker.JobPlan{}, admission.BrokerGrantBatch{}, capacitybroker.ErrSnapshot
	}
	if ttl < time.Minute || ttl > time.Hour {
		return fail()
	}
	snapshot, domains, err := enrolledPlanningSnapshot(state, charges, observation, source, opt)
	if err != nil {
		return fail()
	}
	plan, err := Stock(snapshot, fixedStockGrantPolicy(state.Policy, observation), observation, opt)
	if err != nil {
		return fail()
	}
	// Demand starts aging at request start. The planner's timestamp is the
	// oldest participating demand or capacity observation. The ledger can
	// independently require a shorter freshness window for host observations.
	expires := opt.Now.Add(ttl)
	for _, cutoff := range []time.Time{plan.ObservedAt.Add(opt.MaxAge), snapshot.ObservedAt.Add(state.Config.MaxObservationAge)} {
		if cutoff.Before(expires) {
			expires = cutoff
		}
	}
	if len(plan.Assignments) > 0 && !expires.After(opt.Now) {
		return fail()
	}
	observed := opt.Now.UTC()
	batch := admission.BrokerGrantBatch{ExpectedSequence: state.Sequence, PolicyRevision: state.Policy.Revision, EvidenceNotBefore: &observed}
	// A single durable identity for this source/ledger revision makes competing
	// workers conflict rather than creating a second logical cycle. The complete
	// canonical batch payload is separately checked by IssueBrokerGrants replay.
	key, _ := json.Marshal(struct {
		Version, Source  string
		Sequence, Policy int64
	}{"broker-cycle-v1", source, state.Sequence, state.Policy.Revision})
	hash := sha256.Sum256(key)
	batch.ID = hex.EncodeToString(hash[:])
	for _, a := range plan.Assignments {
		p, ok := state.PoolProfiles[a.Pool]
		d, exists := domains[a.Pool][a.Host]
		if !ok || !exists || resources(p.Resources) != a.Resources {
			return fail()
		}
		batch.Grants = append(batch.Grants, admission.BrokerGrantSpec{Authority: p.Authority, Host: a.Host, HostBindingSequence: d.HostBindingSequence, Resources: p.Resources, Execution: p.Execution, ExpiresAt: expires})
	}
	return plan, batch, nil
}

// fixedStockGrantPolicy narrows only new offline grants. The saved policy is
// still the durable ceiling; stock GARM also enforces the currently observed
// maximum before CREATE. Zero or an omitted maximum supplies no positive limit.
// Keep all ledger charges and previously observed supply in the snapshot.
func fixedStockGrantPolicy(policy admission.BrokerPolicy, observation garmapi.DemandObservation) admission.BrokerPolicy {
	maximum := make(map[string]uint64, len(observation.Pools))
	for _, p := range observation.Pools {
		maximum[p.ID] = p.MaxRunners
	}
	policy.Repositories = slices.Clone(policy.Repositories)
	for i := range policy.Repositories {
		repo := &policy.Repositories[i]
		repo.Pools = slices.Clone(repo.Pools)
		for j := range repo.Pools {
			pool := &repo.Pools[j]
			if observed := maximum[pool.ID]; pool.MaxRunners > 0 && observed < uint64(pool.MaxRunners) {
				pool.MaxRunners = int64(observed)
				pool.WarmIdle = min(pool.WarmIdle, pool.MaxRunners)
				pool.MinPrepared = min(pool.MinPrepared, pool.MaxRunners)
			}
		}
	}
	return policy
}

// RunGrantCycles serializes complete observe/read/issue cycles. It never retries
// an uncertain batch blindly: every next attempt obtains fresh observations and
// canonical ledger charges. Failed cycles report only their error, never stale
// plans or counts. The caller owns the concrete client/store lifecycle; there is
// intentionally no production startup wiring until native authority is ready.
func RunGrantCycles(ctx context.Context, store *admission.SQLiteStore, source *garmapi.DemandClient, opt capacitybroker.Options, ttl, interval time.Duration, report func(GrantCycleResult, error)) error {
	if ctx == nil || store == nil || report == nil || interval < time.Minute || interval > time.Hour || ttl < time.Minute || ttl > time.Hour {
		return capacitybroker.ErrSnapshot
	}
	if err := store.CheckOfflineBroker(ctx); err != nil {
		return ErrRuntimeAuthority
	}
	if source == nil {
		return capacitybroker.ErrSnapshot
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		cycleCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		result, err := GrantCycle(cycleCtx, store, source, opt, ttl)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		report(result, err)
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// Fixed work budget per cycle. Larger backlogs remain charged and are processed
// across later cycles; no scan/incomplete pass makes an unretired grant free.
const cycleRetirementLimit = 64

func cycleRetirementCandidates(grants []admission.BrokerGrant, now time.Time) []admission.BrokerGrant {
	candidates := make([]admission.BrokerGrant, 0, cycleRetirementLimit)
	for _, g := range grants {
		if g.State == "unused" && !g.StagedDirStorage && !g.PendingDirCreate && !g.Spec.ExpiresAt.IsZero() && (g.Superseded() || !g.Spec.ExpiresAt.After(now)) {
			candidates = append(candidates, g)
			if len(candidates) == cycleRetirementLimit {
				break
			}
		}
	}
	return candidates
}
func retireCycleGrants(ctx context.Context, store *admission.SQLiteStore, grants []admission.BrokerGrant, now time.Time) error {
	for _, g := range cycleRetirementCandidates(grants, now) {
		if err := ctx.Err(); err != nil {
			return err
		}
		var err error
		if !g.Spec.ExpiresAt.After(now) {
			err = store.RetireUnusedBrokerGrant(ctx, g.ID, true)
		} else {
			err = store.RetireSupersededBrokerGrant(ctx, g.ID)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
