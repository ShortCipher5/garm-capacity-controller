package brokerinput

import (
	"slices"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Lane selection reuses the stock allocator with the owner-side accounting
// view. The allocator remains advisory until the owning writer accepts the
// same revision, charge, and commissioned route. Only real queued work may
// request guarded storage; an idle-target proposal has no workflow identity.
func SelectStockLane(view tier1writer.PlanningStateResponse, obs garmapi.DemandObservation, definitions map[string]int64, now time.Time) (capacitybroker.JobPlan, time.Time, error) {
	state := view.State
	opt := capacitybroker.Options{Now: now, MaxAge: min(time.Minute, state.Config.MaxObservationAge), MaxAssignments: max(1, len(view.LaneRoutes))}
	snap, _, err := enrolledPlanningSnapshot(state, view.Charges, obs, obs.SourceIdentity(), opt)
	if err != nil {
		return capacitybroker.JobPlan{}, time.Time{}, err
	}
	occupiedHosts := map[string]bool{}
	claimed := map[string]bool{}
	for _, hold := range view.LaneWork {
		occupiedHosts[hold.Host] = true
		claimed[snap.Pools[hold.Pool].Repository+":"+strconv.FormatInt(hold.WorkflowJobID, 10)] = true
	}
	// All pool templates on a physical host share one live lane. Apply the
	// limit only to this new-lane plan; ordinary grant and group budgets
	// still count every retained runner on each host.
	for name, host := range snap.Hosts {
		if occupiedHosts[name] {
			host.AcceptNew = false
		} else if charged := state.Allocated.Hosts[name].Runners; charged < host.Budget[3] {
			host.Budget[3] = charged + 1
		}
		snap.Hosts[name] = host
	}
	for pool, p := range snap.Pools {
		route, ok := view.LaneRoutes[pool]
		if birth, pending := state.PendingBirthPools[pool]; pending && birth.Host == route.Host {
			p.Hosts = []string{birth.Host}
		}
		if ok && slices.Contains(p.Hosts, route.Host) {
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
			pool.WarmIdle = 0
			// Each commissioned pool+host template can start one physical
			// lane at a time, even if the stock pool has a higher cap.
			pool.MaxRunners = min(pool.MaxRunners, state.Allocated.Pools[pool.ID].Runners+1)
		}
	}
	plan, err := Stock(snap, policy, obs, opt)
	if err != nil {
		return capacitybroker.JobPlan{}, time.Time{}, err
	}
	expires := plan.ObservedAt.Add(opt.MaxAge)
	if !now.Before(expires) {
		return capacitybroker.JobPlan{}, time.Time{}, capacitybroker.ErrSnapshot
	}
	return plan, expires, nil
}
