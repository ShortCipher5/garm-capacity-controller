//go:build linux

package brokerinput

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// PreparationGuard rechecks the gateway's independently approved lane set.
type PreparationGuard func(pool string) error

type preparationPlanner interface {
	ReadDirPreparationEligibility(context.Context, uint64, string, int64) (bool, error)
	PlanDirPreparation(context.Context, uint64, int64, string, string, time.Time) error
}

func preparationIndex(v tier1writer.PlanningStateResponse, s capacitybroker.Snapshot) (map[string]admission.DirPreparation, error) {
	byPool := map[string]admission.DirPreparation{}
	if len(v.State.DirPreparations) == 0 {
		return byPool, nil
	}
	charges := map[string]capacitybroker.Charge{}
	for _, c := range s.Charges {
		charges[c.ID] = c
	}
	for _, p := range v.State.DirPreparations {
		c := charges["preparation:"+p.ID]
		profile, ok := s.Pools[p.Pool]
		if !v.ConcurrentDirPools || !ok || !v.WorkflowBoundPools[p.Pool] || p.ID == "" || p.Generation != v.Generation || byPool[p.Pool].ID != "" ||
			v.PreparationPools[p.Pool] != p.Host || p.Host == "" || p.Repository != profile.Repository || p.Profile != profile.SizeProfile || resources(p.Size) != profile.Size ||
			c.Host != p.Host || c.Pool != p.Pool || c.Resources != profile.Size || p.State != "preparing" && p.State != "prepared" && p.State != "withdrawing" {
			return nil, capacitybroker.ErrSnapshot
		}
		byPool[p.Pool] = p
	}
	return byPool, nil
}

func queuedKey(j garmapi.QueuedJob) string {
	return j.RepositoryID + ":" + strconv.FormatInt(j.WorkflowJobID, 10)
}

// Match already charged originals after filtering workflows. They can only
// transfer within their own exact pool. No inventory count, capacity charge
// or stock grant is altered to make them fit.
func matchPrepared(v tier1writer.PlanningStateResponse, s capacitybroker.Snapshot, policy admission.BrokerPolicy, obs *garmapi.DemandObservation) ([]capacitybroker.Assignment, error) {
	originals, err := preparationIndex(v, s)
	if err != nil || len(originals) == 0 {
		return nil, err
	}
	blocked, _, err := preparationBudget(v.State, s)
	if err != nil {
		return nil, err
	}
	enabled := map[string]bool{}
	for _, remote := range obs.Pools {
		enabled[remote.ID] = remote.Enabled && remote.MinIdleRunners == 0
	}
	slots := map[string]int{}
	for _, repo := range policy.Repositories {
		for _, target := range repo.Pools {
			original, ok := originals[target.ID]
			if !ok {
				continue
			}
			pool := s.Pools[target.ID]
			route := v.LaneRoutes[target.ID]
			if !blocked[target.ID] && original.State == "prepared" && original.BackingDigest != "" && enabled[target.ID] && target.MaxRunners > 0 &&
				route.Host == original.Host && route.Group == original.GroupID && s.Hosts[original.Host].AcceptNew && slices.Contains(pool.Hosts, original.Host) {
				slots[target.ID] = 1
			}
			// Every preparation state occupies this pool until transfer or release.
			pool.Hosts = nil
			s.Pools[target.ID] = pool
		}
	}
	if len(slots) == 0 {
		return nil, nil
	}
	var jobs []capacitybroker.DemandJob
	// Matched jobs leave the subsequent Stock input. Preserve the same
	// identity, uniqueness and timestamp checks for them here.
	seen := map[string]bool{}
	for _, j := range obs.Jobs {
		if j.WorkflowJobID <= 0 || seen[queuedKey(j)] || j.CreatedAt.IsZero() || j.CreatedAt.After(obs.FinishedAt) {
			return nil, capacitybroker.ErrSnapshot
		}
		seen[queuedKey(j)] = true
		candidates := slices.DeleteFunc(slices.Clone(j.CandidatePoolIDs), func(id string) bool { return slots[id] == 0 || originals[id].Repository != j.RepositoryID })
		if len(candidates) > 0 {
			jobs = append(jobs, capacitybroker.DemandJob{ID: queuedKey(j), Candidates: candidates})
		}
	}
	matched, err := capacitybroker.MatchDemand(jobs, slots)
	if err != nil {
		return nil, err
	}
	var assignments []capacitybroker.Assignment
	remaining := make([]garmapi.QueuedJob, 0, len(obs.Jobs))
	for _, job := range obs.Jobs {
		id := queuedKey(job)
		if pool, ok := matched.Covered[id]; ok {
			assignments = append(assignments, capacitybroker.Assignment{Pool: pool, Host: originals[pool].Host, JobID: id, Resources: s.Pools[pool].Size})
		} else {
			remaining = append(remaining, job)
		}
	}
	obs.Jobs = remaining
	return assignments, nil
}

// planDirPreparation returns whether it requested a mutation. A policy
// reduction may require withdrawing an unused backing before granting an
// attached lane. Otherwise real grants always take precedence.
// The second Stock plan uses the warm slot calculation solely as a fitting
// proposal. Its result never enters the stock grant or CREATE path.
func planDirPreparation(ctx context.Context, w preparationPlanner, v tier1writer.PlanningStateResponse, obs garmapi.DemandObservation, opt capacitybroker.Options, veto ActivePlacementVeto, guard PreparationGuard, grantsPending bool) (bool, error) {
	if !v.ConcurrentDirPools || len(v.PreparationPools) == 0 || grantsPending && len(v.State.DirPreparations) == 0 {
		return false, nil
	}
	state, charges, err := v.State.WithReadyDirCharges(v.ReadyDirJobs, v.Charges)
	if err != nil {
		return false, capacitybroker.ErrSnapshot
	}
	snap, domains, err := enrolledPlanningSnapshot(state, charges, obs, obs.SourceIdentity(), opt)
	if err != nil {
		return false, err
	}
	originals, err := preparationIndex(v, snap)
	if err != nil {
		return false, err
	}
	policy := fixedStockGrantPolicy(state.Policy, obs)
	// A locked job cannot authorize a new lane. It also cannot justify
	// withdrawing an unrelated charged image.
	hadDemand := len(obs.Jobs) > 0
	obs.Jobs = slices.DeleteFunc(slices.Clone(obs.Jobs), func(j garmapi.QueuedJob) bool { return j.Locked })
	enabled := map[string]bool{}
	for _, r := range obs.Pools {
		enabled[r.ID] = r.Enabled && r.MinIdleRunners == 0
	}
	wanted := map[string]bool{}
	candidates := map[string]bool{}
	for _, r := range policy.Repositories {
		for i := range r.Pools {
			target := &r.Pools[i]
			id := target.ID
			host := v.PreparationPools[id]
			p := snap.Pools[id]
			if pending, ok := state.PendingBirthPools[id]; ok {
				p.Hosts = []string{pending.Host}
			}
			wanted[id] = dirQuotaReady(v, host, id) && !v.SuspendedDirPools[id] && target.MinPrepared == 1 && enabled[id] && v.WorkflowBoundPools[id] && host != "" && slices.Contains(p.Hosts, host) && snap.Hosts[host].AcceptNew
			target.MinPrepared, target.WarmIdle = 0, 0
			if !dirQuotaReady(v, host, id) || v.SuspendedDirPools[id] || state.Allocated.Pools[id].Runners != 0 || v.ReadyDirJobs[id] != 0 || originals[id].ID != "" {
				p.Hosts = nil
			} else {
				candidates[id] = target.MaxRunners > 0 && enabled[id] && slices.ContainsFunc(p.Hosts, func(host string) bool { return snap.Hosts[host].AcceptNew })
				if wanted[id] && !snap.Restricted[host] {
					target.WarmIdle = 1
					p.Hosts = []string{host}
				}
			}
			snap.Pools[id] = p
		}
	}
	plan, err := Stock(snap, policy, obs, opt)
	if err != nil {
		return false, err
	}
	until := plan.ObservedAt.Add(min(opt.MaxAge, state.Config.MaxObservationAge, time.Minute))
	dispatch := func(pool, id string) (bool, error) {
		if guard != nil {
			if err := guard(pool); err != nil {
				return false, err
			}
		}
		if !time.Now().Before(until) {
			return false, capacitybroker.ErrSnapshot
		}
		return true, w.PlanDirPreparation(ctx, v.Generation, state.Sequence, pool, id, until)
	}
	// On target reduction or a stopped route ask the host to withdraw the
	// exact unused image. Preparing and withdrawing originals remain charged.
	for _, p := range state.DirPreparations {
		if (p.State == "preparing" || p.State == "prepared") && !wanted[p.Pool] {
			return dispatch(p.Pool, p.ID)
		}
	}
	_, excess, err := preparationBudget(state, snap)
	if err != nil {
		return false, err
	}
	if excess.ID != "" {
		return dispatch(excess.Pool, excess.ID)
	}
	if grantsPending {
		return false, nil
	}
	for _, a := range plan.Assignments {
		if !a.Warm {
			return false, nil
		}
	}
	// A competing queued job must never wait forever behind unrelated warm
	// storage. Keep matching images available for the workflow-aware host
	// planner. Request at most one withdrawal per fresh revision.
	matching := map[string]bool{}
	waiting := false
	canCompete := false
	for _, j := range plan.RemainingJobs {
		if slices.ContainsFunc(j.Candidates, func(pool string) bool { return candidates[pool] }) {
			canCompete = true
			break
		}
	}
	if len(originals) > 0 && canCompete {
		for _, p := range state.DirPreparations {
			if p.State == "withdrawing" {
				return false, nil
			}
		}
		if deadline := time.Now().Add(15 * time.Second); deadline.Before(until) {
			until = deadline
		}
		jobs := make(map[string]int64, len(obs.Jobs))
		for _, j := range obs.Jobs {
			jobs[queuedKey(j)] = j.WorkflowJobID
		}
		// Label matches can span pools with disjoint workflow allowlists.
		// Unknown evidence holds the original. A verified exclusion on a
		// prepared pool must not starve an admitted job on a different one.
		sample, cancel := context.WithDeadline(ctx, until)
		defer cancel()
		for _, j := range plan.RemainingJobs {
			canUseOriginal, hasEmptyRoute := false, false
			for _, pool := range j.Candidates {
				existing := originals[pool].ID != "" && wanted[pool]
				if !existing && (!candidates[pool] || waiting || canUseOriginal || hasEmptyRoute) {
					continue
				}
				eligible, err := w.ReadDirPreparationEligibility(sample, v.Generation, pool, jobs[j.ID])
				if err != nil {
					return false, err
				}
				if !eligible {
					continue
				}
				if existing {
					matching[pool] = true
					canUseOriginal = true
				} else {
					hasEmptyRoute = true
				}
			}
			if hasEmptyRoute && !canUseOriginal {
				waiting = true
			}
		}
	}
	if waiting {
		for _, p := range state.DirPreparations {
			if (p.State == "preparing" || p.State == "prepared") && !matching[p.Pool] {
				return dispatch(p.Pool, p.ID)
			}
		}
	}
	if hadDemand || len(plan.Assignments) == 0 {
		return false, nil
	}
	a := plan.Assignments[0]
	if !a.Warm || a.JobID != "" || !wanted[a.Pool] || a.Host != v.PreparationPools[a.Pool] {
		return false, capacitybroker.ErrSnapshot
	}
	if veto != nil {
		profile, ok := state.PoolProfiles[a.Pool]
		domain, found := domains[a.Pool][a.Host]
		if !ok || !found {
			return false, ErrPlacementPressureUnavailable
		}
		deadline, err := veto(ctx, v, []admission.BrokerGrantSpec{{Host: a.Host, Authority: profile.Authority, HostBindingSequence: domain.HostBindingSequence, Resources: profile.Resources, Execution: profile.Execution, ExpiresAt: until}})
		if err != nil {
			return false, err
		}
		if !time.Now().Before(deadline) {
			return false, ErrPlacementPressureUnavailable
		}
		if deadline.Before(until) {
			until = deadline
		}
	}
	return dispatch(a.Pool, "")
}

// An inventory hold can itself be caused by insufficient free space. The
// operator can still stop an exact existing preparation. Only an explicit
// policy reduction or host stop can trigger this request, never missing
// evidence. The caller continues to report the hold after dispatch.
func withdrawStoppedPreparation(ctx context.Context, w preparationPlanner, v tier1writer.PlanningStateResponse, obs garmapi.DemandObservation, opt capacitybroker.Options, guard PreparationGuard) error {
	s := v.State
	if s.Ready || !v.ConcurrentDirPools || len(s.DirPreparations) == 0 {
		return nil
	}
	until := obs.StartedAt.Add(min(opt.MaxAge, s.Config.MaxObservationAge, time.Minute))
	if s.Sequence <= 0 || v.Generation == 0 || admission.ValidateBrokerPolicy(s.Policy) != nil || obs.SourceIdentity() == "" || obs.Digest == "" || obs.FinishedAt.Before(obs.StartedAt) || obs.FinishedAt.After(opt.Now) || !opt.Now.Before(until) {
		return capacitybroker.ErrSnapshot
	}
	var candidate admission.DirPreparation
	for _, p := range s.DirPreparations {
		host, ok := s.Config.Hosts[p.Host]
		if !ok || p.ID == "" || p.Host == "" || p.Generation != v.Generation || !v.WorkflowBoundPools[p.Pool] || v.PreparationPools[p.Pool] != p.Host {
			return capacitybroker.ErrSnapshot
		}
		if p.State != "preparing" && p.State != "prepared" {
			continue
		}
		for _, r := range s.Policy.Repositories {
			if r.ID == p.Repository && slices.ContainsFunc(r.Pools, func(t admission.BrokerPoolPolicy) bool {
				return t.ID == p.Pool && (t.MinPrepared == 0 || host.Mode == "disabled" || host.Mode == "draining")
			}) && preferWithdrawal(p, candidate) {
				candidate = p
			}
		}
	}
	p := candidate
	if p.ID == "" {
		return nil
	}
	profile, active := s.PoolProfiles[p.Pool]
	b, pending := s.PendingBirthPools[p.Pool]
	if active == pending {
		return capacitybroker.ErrSnapshot
	}
	if pending {
		if b.Host != p.Host {
			return capacitybroker.ErrSnapshot
		}
	} else {
		b = admission.PendingBirthPool{Repository: profile.Repository, SizeProfile: profile.SizeProfile, Resources: profile.Resources, PoolFingerprint: profile.PoolFingerprint, SourceIdentity: profile.SourceIdentity}
	}
	if p.Size != b.Resources || p.Size.Runners != 1 || p.Profile != b.SizeProfile || p.Repository != b.Repository || b.SourceIdentity != obs.SourceIdentity() || b.PoolFingerprint == "" || s.Allocated.Pools[p.Pool] != p.Size ||
		!slices.ContainsFunc(v.Charges, func(c admission.BrokerPlanningCharge) bool {
			return c.ID == "preparation:"+p.ID && c.Pool == p.Pool && c.Host == p.Host && c.Resources == p.Size
		}) ||
		!slices.ContainsFunc(obs.Pools, func(r garmapi.DiscoveredPool) bool {
			return r.ID == p.Pool && r.RepositoryID == p.Repository && r.OwnershipFingerprint == b.PoolFingerprint
		}) {
		return capacitybroker.ErrSnapshot
	}
	if guard != nil {
		if err := guard(p.Pool); err != nil {
			return err
		}
	}
	if !time.Now().Before(until) {
		return capacitybroker.ErrSnapshot
	}
	return w.PlanDirPreparation(ctx, v.Generation, s.Sequence, p.Pool, p.ID, until)
}
