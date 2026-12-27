// Package brokerinput joins saved policy and stock-GARM observations for capacity
// planning. Advisory plans are not provider permits. GrantCycle additionally
// commits capacity grants through the canonical ledger CAS; it does not activate
// native execution or mutate remote pool settings.
package brokerinput

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

// Stock plans from caller-supplied complete, deduplicated ledger charges and
// profile/host mappings. Pool IDs must be stock UUIDs. It never replaces historical
// charge sizes with current profile sizes or drops unmanaged pool charges.
// Stock idle observations may cover queue demand, not authorize physical release.
func Stock(capacity capacitybroker.Snapshot, policy admission.BrokerPolicy, observation garmapi.DemandObservation, opt capacitybroker.Options) (capacitybroker.JobPlan, error) {
	return stock(capacity, policy, observation, opt, false)
}

func stock(capacity capacitybroker.Snapshot, policy admission.BrokerPolicy, observation garmapi.DemandObservation, opt capacitybroker.Options, includeDisabledIdle bool) (capacitybroker.JobPlan, error) {
	return stockPlan(capacity, policy, observation, opt, includeDisabledIdle, false)
}

func stockPlan(capacity capacitybroker.Snapshot, policy admission.BrokerPolicy, observation garmapi.DemandObservation, opt capacitybroker.Options, includeDisabledIdle, chronological bool) (capacitybroker.JobPlan, error) {
	return stockPlanWithClaims(capacity, policy, observation, opt, includeDisabledIdle, chronological, nil)
}

func stockPlanWithClaims(capacity capacitybroker.Snapshot, policy admission.BrokerPolicy, observation garmapi.DemandObservation, opt capacitybroker.Options, includeDisabledIdle, chronological bool, claimed map[string]bool) (capacitybroker.JobPlan, error) {
	fail := func() (capacitybroker.JobPlan, error) { return capacitybroker.JobPlan{}, capacitybroker.ErrSnapshot }
	if capacity.ObservedAt.IsZero() || capacity.ObservedAt.After(opt.Now) || capacity.Revision == "" || len(capacity.Charges) > 100000 || admission.ValidateBrokerPolicy(policy) != nil || observation.Digest == "" || observation.StartedAt.IsZero() || observation.FinishedAt.Before(observation.StartedAt) || observation.FinishedAt.After(opt.Now) || len(observation.Pools) > 1000 || len(observation.Jobs) > 1000 || len(observation.Supply) > 1000 {
		return fail()
	}
	pools := map[string]garmapi.DiscoveredPool{}
	for _, p := range observation.Pools {
		if p.ID == "" {
			return fail()
		}
		if _, ok := pools[p.ID]; ok {
			return fail()
		}
		pools[p.ID] = p
	}
	supply := map[string]garmapi.RunnerSupply{}
	for _, p := range observation.Supply {
		if _, ok := pools[p.PoolID]; !ok {
			return fail()
		}
		if _, ok := supply[p.PoolID]; ok {
			return fail()
		}
		if p.Idle < 0 || p.Creating < 0 || p.Busy < 0 || p.Other < 0 || p.Idle > 1000 || p.Creating > 100000 || p.Busy > 100000 || p.Other > 100000 {
			return fail()
		}
		supply[p.PoolID] = p
	}
	chargedSlots, ok := stockEnrolledRunnerSlots(policy, capacity.Charges)
	if !ok {
		return fail()
	}
	// Freeze copied policy inputs. Never mutate a shared ledger snapshot.
	cp := map[string]capacitybroker.Pool{}
	cr := map[string]capacitybroker.Repository{}
	for id, p := range capacity.Pools {
		if p.Budget != nil {
			budget := *p.Budget
			p.Budget = &budget
		}
		p.Waiting = 0
		p.OldestWaiting = capacitybroker.Pool{}.OldestWaiting
		p.MaxRunners = 0
		p.WarmIdle = 0
		p.AvailableIdle = 0
		cp[id] = p
	}
	for id, r := range capacity.Repositories {
		r.MaxRunners = 0
		cr[id] = r
	}
	enrolled := map[string]string{}
	stopped := map[string]string{}
	for _, r := range policy.Repositories {
		if _, ok := cr[r.ID]; !ok {
			return fail()
		}
		cr[r.ID] = capacitybroker.Repository{Weight: r.Weight, Priority: r.Priority, MaxRunners: r.MaxRunners}
		for _, desired := range r.Pools {
			p, ok := cp[desired.ID]
			if !ok || p.Repository != r.ID {
				return fail()
			}
			observed, ok := pools[desired.ID]
			if !ok || observed.OwnerKind != "repository" || observed.OwnerID != r.ID || observed.RepositoryID != r.ID {
				return fail()
			}
			current, ok := supply[desired.ID]
			if !ok {
				return fail()
			}
			if current.Idle+current.Creating+current.Busy+current.Other > chargedSlots[desired.ID] {
				return fail()
			}
			if observed.Enabled {
				p.StockPriority = observed.Priority
				p.MaxRunners = desired.MaxRunners
				p.WarmIdle = desired.WarmIdle
				enrolled[desired.ID] = r.ID
			} else {
				stopped[desired.ID] = r.ID
			}
			// A workflow-bound runner may register as idle before its original
			// job starts. Keep the charge and exclude it from spare supply for
			// the new-lane planner. The original observation stays intact.
			if !claimed[desired.ID] {
				p.AvailableIdle = current.Idle
			}
			cp[desired.ID] = p
		}
	}
	jobs := make([]capacitybroker.QueuedDemand, 0, len(observation.Jobs))
	idleOnly := map[string][]string{}
	for _, j := range observation.Jobs {
		if j.WorkflowJobID <= 0 {
			return fail()
		}
		candidates := []string{}
		seen := map[string]bool{}
		for _, id := range j.CandidatePoolIDs {
			if seen[id] {
				return fail()
			}
			seen[id] = true
			p, ok := pools[id]
			if !ok || p.RepositoryID != j.RepositoryID {
				return fail()
			}
			if repo, ok := enrolled[id]; ok {
				if repo != j.RepositoryID {
					return fail()
				}
				candidates = append(candidates, id)
			}
		}
		id := j.RepositoryID + ":" + strconv.FormatInt(j.WorkflowJobID, 10)
		if includeDisabledIdle {
			if len(j.IdleOnlyPoolIDs) > 1000 {
				return fail()
			}
			for _, pool := range j.IdleOnlyPoolIDs {
				if seen[pool] {
					return fail()
				}
				seen[pool] = true
				observed, exists := pools[pool]
				if !exists || observed.Enabled || observed.RepositoryID != j.RepositoryID {
					return fail()
				}
				if repository, ok := stopped[pool]; ok {
					if repository != j.RepositoryID {
						return fail()
					}
					idleOnly[id] = append(idleOnly[id], pool)
				}
			}
		}
		jobs = append(jobs, capacitybroker.QueuedDemand{ID: id, Candidates: candidates, CreatedAt: j.CreatedAt})
	}
	capacity.Pools = cp
	capacity.Repositories = cr
	if observation.StartedAt.Before(capacity.ObservedAt) {
		capacity.ObservedAt = observation.StartedAt
	}
	raw, e := json.Marshal(struct {
		Capacity string
		Policy   int64
		Demand   string
	}{capacity.Revision, policy.Revision, observation.Digest})
	if e != nil {
		return fail()
	}
	hash := sha256.Sum256(raw)
	capacity.Revision = hex.EncodeToString(hash[:])
	if policy.Placement != "" {
		opt.PreserveSoleFits = policy.Placement == admission.PlacementPreserveSoleFits
	}
	// A reviewed redirect policy opts in to the same equivalent-route
	// comparison when pressure is present, even with default fleet ordering.
	if len(capacity.Restricted) > 0 {
		opt.PreserveSoleFits = true
	}
	fallback := ""
	switch policy.Placement {
	case "first_compatible", "best_fit", "balanced":
		opt.Strategy = policy.Placement
	case "shortest_completion", "lowest_cost":
		opt.Strategy = policy.Placement
		opt.Scores = map[[2]string]int64{}
		for k, v := range currentEstimates(policy, capacity, opt.Now.Unix()) {
			score := v.CompletionSeconds
			if opt.Strategy == "lowest_cost" {
				score = *v.CostMicros
			}
			opt.Scores[k] = score
		}
		checked := map[string]bool{}
		for _, j := range jobs {
			for _, id := range j.Candidates {
				if checked[id] {
					continue
				}
				checked[id] = true
				for _, h := range cp[id].Hosts {
					if _, ok := opt.Scores[[2]string{id, h}]; !ok {
						opt.Strategy = ""
						fallback = "Default ordering. A queued route lacks a current pool, host and profile estimate"
					}
				}
			}
		}
	}
	var plan capacitybroker.JobPlan
	if chronological {
		plan, e = capacitybroker.BuildForStockScaling(capacity, opt, jobs, idleOnly)
	} else if includeDisabledIdle {
		plan, e = capacitybroker.BuildForJobsWithIdleOnly(capacity, opt, jobs, idleOnly)
	} else {
		plan, e = capacitybroker.BuildForJobs(capacity, opt, jobs)
	}
	plan.PlacementFallback = fallback
	return plan, e
}

func currentEstimates(p admission.BrokerPolicy, s capacitybroker.Snapshot, now int64) map[[2]string]admission.PlacementEstimate {
	out := map[[2]string]admission.PlacementEstimate{}
	if p.Model != nil {
		for _, r := range p.Model.Routes {
			if r.ValidUntil > now && s.Pools[r.Pool].SizeProfile == r.Profile {
				out[[2]string{r.Pool, r.Host}] = r
			}
		}
	}
	return out
}

// stockEnrolledRunnerSlots subtotals each enrolled pool once for the stock
// supply join. Charges outside policy stay in the canonical planner inputs;
// they are not subject to this additional per-enrolled-pool observation bound.
func stockEnrolledRunnerSlots(policy admission.BrokerPolicy, charges []capacitybroker.Charge) (map[string]int64, bool) {
	slots := make(map[string]int64)
	for _, repo := range policy.Repositories {
		for _, pool := range repo.Pools {
			slots[pool.ID] = 0
		}
	}
	if len(slots) == 0 {
		return slots, true
	}
	const maxStockSlots = 100000
	for _, c := range charges {
		total, tracked := slots[c.Pool]
		if !tracked {
			continue
		}
		n := c.Resources[3]
		if n < 0 || n > maxStockSlots || total > maxStockSlots-n {
			return nil, false
		}
		slots[c.Pool] = total + n
	}
	return slots, true
}
