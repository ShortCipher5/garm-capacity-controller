package brokerinput

import (
	"slices"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Lane selection reuses the stock allocator with the owner-side accounting
// view. The allocator remains advisory until the owning writer accepts the
// same revision, charge, and commissioned route. Only real queued work may
// request guarded storage; an idle-target proposal has no workflow identity.
func SelectStockLane(view tier1writer.PlanningStateResponse, obs garmapi.DemandObservation, definitions map[string]int64, now time.Time) (capacitybroker.JobPlan, time.Time, error) {
	return SelectReviewedLane(view, obs, definitions, now, nil)
}

func SelectReviewedLane(view tier1writer.PlanningStateResponse, obs garmapi.DemandObservation, definitions map[string]int64, now time.Time, review *LaneReview) (capacitybroker.JobPlan, time.Time, error) {
	state := view.State
	opt := capacitybroker.Options{Now: now, MaxAge: min(time.Minute, state.Config.MaxObservationAge), MaxAssignments: max(1, len(view.LaneRoutes))}
	snap, _, err := enrolledPlanningSnapshot(state, view.Charges, obs, obs.SourceIdentity(), opt)
	if err != nil {
		return capacitybroker.JobPlan{}, time.Time{}, err
	}
	if review != nil {
		*review = LaneReview{Snapshot: snap}
		opt.Review = &review.Pools
	}
	occupiedHosts := map[string]bool{}
	occupiedPools := map[string]bool{}
	claimed := map[string]bool{}
	for _, hold := range view.LaneWork {
		occupiedHosts[hold.Host] = true
		occupiedPools[hold.Pool] = true
		claimed[snap.Pools[hold.Pool].Repository+":"+strconv.FormatInt(hold.WorkflowJobID, 10)] = true
	}
	// Legacy pool templates on a physical host share one live lane. Apply the
	// limit only to this new-lane plan; ordinary grant and group budgets
	// still count every retained runner on each host.
	if !view.ConcurrentDirPools {
		for name, host := range snap.Hosts {
			if occupiedHosts[name] {
				host.AcceptNew = false
			} else if charged := state.Allocated.Hosts[name].Runners; charged < host.Budget[3] {
				host.Budget[3] = charged + 1
			}
			snap.Hosts[name] = host
		}
	}
	for pool, p := range snap.Pools {
		route, ok := view.LaneRoutes[pool]
		// The claimed job was removed above. Its exclusive startup cannot
		// satisfy a second job. Keep its entire ledger charge in the plan.
		if view.ConcurrentDirPools && occupiedPools[pool] {
			p.PendingWarm -= p.Inflight + p.OutstandingGrants
			p.Inflight, p.OutstandingGrants = 0, 0
		}
		if birth, pending := state.PendingBirthPools[pool]; pending && birth.Host == route.Host {
			p.Hosts = []string{birth.Host}
		}
		if ok && dirQuotaReady(view, route.Host, pool) && !route.SuccessorHeld && slices.Contains(p.Hosts, route.Host) {
			p.Hosts = []string{route.Host}
		} else {
			p.Hosts = nil
		}
		snap.Pools[pool] = p
	}
	jobs := make([]garmapi.QueuedJob, 0, len(obs.Jobs))
	for _, job := range obs.Jobs {
		id := job.RepositoryID + ":" + strconv.FormatInt(job.WorkflowJobID, 10)
		def := definitions[id]
		if def <= 0 || job.Locked || claimed[id] {
			continue
		}
		job.CandidatePoolIDs = slices.DeleteFunc(slices.Clone(job.CandidatePoolIDs), func(pool string) bool {
			r := view.LaneRoutes[pool]
			return r.Group == "" || !slices.Contains(r.Workflows, def)
		})
		if len(job.CandidatePoolIDs) > 0 {
			jobs = append(jobs, job)
		}
	}
	obs.Jobs = jobs
	policy := fixedStockGrantPolicy(state.Policy, obs)
	for _, repo := range policy.Repositories {
		for i := range repo.Pools {
			pool := &repo.Pools[i]
			pool.WarmIdle, pool.MinPrepared = 0, 0
			// Each commissioned pool+host template can start one physical
			// lane at a time, even if the stock pool has a higher cap.
			ceiling := state.Allocated.Pools[pool.ID].Runners
			if !occupiedPools[pool.ID] {
				ceiling++
			}
			pool.MaxRunners = min(pool.MaxRunners, ceiling)
		}
	}
	if len(state.WorkflowChoices) > 0 {
		byWorkflow := map[[2]string]string{}
		for _, m := range state.WorkflowChoices {
			if m.Until == 0 || m.Until > now.Unix() {
				byWorkflow[[2]string{m.Repository, m.Workflow}] = m.Pool
			}
		}
		opt.Preferred = map[string]string{}
		for _, j := range obs.Jobs {
			id := queuedKey(j)
			if pool := byWorkflow[[2]string{j.RepositoryID, strconv.FormatInt(definitions[id], 10)}]; pool != "" && slices.Contains(j.CandidatePoolIDs, pool) {
				opt.Preferred[id] = pool
			}
		}
	}
	if t := state.Sizing; t != nil && t.Until > now.Unix() {
		opt.Trials = map[string][2]string{}
		for _, job := range obs.Jobs {
			id := queuedKey(job)
			if job.RepositoryID == t.Repository && strconv.FormatInt(definitions[id], 10) == t.Workflow && opt.Preferred[id] == "" && slices.Contains(job.CandidatePoolIDs, t.From) && slices.Contains(job.CandidatePoolIDs, t.To) {
				opt.Trials[id] = [2]string{t.From, t.To}
			}
		}
	}
	if targets := policy.Targets; targets != nil && targets.Promote {
		opt.Service = map[[2]string]capacitybroker.ServiceRank{}
		edges := 0
		for _, j := range obs.Jobs {
			id := queuedKey(j)
			wf := strconv.FormatInt(definitions[id], 10)
			edges += len(j.CandidatePoolIDs)
			if edges > 100000 {
				return capacitybroker.JobPlan{}, time.Time{}, capacitybroker.ErrSnapshot
			}
			for _, pool := range j.CandidatePoolIDs {
				if t, ok := targets.Resolve(view.LaneRoutes[pool].Group, j.RepositoryID, wf); ok {
					priority, reserved := t.Score(now.Sub(j.CreatedAt), pool)
					if priority > 0 || reserved {
						opt.Service[[2]string{id, pool}] = capacitybroker.ServiceRank{Priority: priority, Reserved: reserved}
					}
				}
			}
		}
	}
	if c := policy.Sharing; c != nil {
		opt.Shares = map[string]capacitybroker.SharePreference{}
		waiting := map[string]bool{}
		for _, j := range obs.Jobs {
			waiting[j.RepositoryID] = true
		}
		spare := int64(0)
		for id, x := range c.Shares {
			n := int64(0)
			for pool, p := range state.PoolProfiles {
				if p.Repository == id {
					n += state.Allocated.Pools[pool].Runners
				}
			}
			if x.Lend && !waiting[id] {
				spare += max(0, x.Normal-max(x.Protected, n)-state.Lent[id])
			}
			pref := capacitybroker.SharePreference{Normal: x.Normal, Protected: x.Protected}
			if i := slices.Index(state.Repayment, id); i >= 0 {
				pref.Repayment = len(state.Repayment) - i
			}
			opt.Shares[id] = pref
		}
		opt.Lendable = spare
		for i := range policy.Repositories {
			r := &policy.Repositories[i]
			x, ok := c.Shares[r.ID]
			if !ok {
				continue
			}
			r.MaxRunners = min(r.MaxRunners, x.Normal+min(spare, x.Burst, state.BurstRemaining[r.ID]))
			for k := range r.Pools {
				r.Pools[k].MaxRunners = min(r.Pools[k].MaxRunners, r.MaxRunners)
			}
		}
	}
	transfers, err := matchPrepared(view, snap, policy, &obs)
	if err != nil {
		return capacitybroker.JobPlan{}, time.Time{}, err
	}
	plan, err := stockPlanWithClaims(snap, policy, obs, opt, false, false, occupiedPools)
	if err != nil {
		return capacitybroker.JobPlan{}, time.Time{}, err
	}
	if review != nil {
		review.Transfers = transfers
		// Shadow runs use exactly the filtered demand, charged capacity and
		// prepared matches above. Only the original plan leaves this function.
		opt.Review = nil
		for _, strategy := range admission.PlacementStrategies() {
			shadow := policy
			shadow.Placement = strategy
			trial, err := stockPlanWithClaims(snap, shadow, obs, opt, false, false, occupiedPools)
			result := shadowRound{strategy: strategy, fallback: trial.PlacementFallback, assignments: map[string]capacitybroker.Assignment{}, failed: err != nil}
			if err == nil {
				for _, a := range transfers {
					result.assignments[a.JobID] = a
				}
				for _, a := range trial.Assignments {
					result.assignments[a.JobID] = a
				}
			}
			review.rounds = append(review.rounds, result)
		}
	}
	plan.Assignments = append(transfers, plan.Assignments...)
	expires := plan.ObservedAt.Add(opt.MaxAge)
	if !now.Before(expires) {
		return capacitybroker.JobPlan{}, time.Time{}, capacitybroker.ErrSnapshot
	}
	return plan, expires, nil
}

func dirQuotaReady(view tier1writer.PlanningStateResponse, host, pool string) bool {
	p := view.State.Config.Hosts[host].FairUse
	return p == nil || p.Mode != "enforce" || view.State.FairUse[host].Runtime.CoversDIR(pool, "")
}
