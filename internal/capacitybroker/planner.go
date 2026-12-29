// Package capacitybroker plans shared capacity for stock GARM. Plans are advisory:
// they are NOT reservations, provider permits, remote writes or release evidence.
package capacitybroker

import (
	"errors"
	"math"
	"math/big"
	"slices"
	"sort"
	"time"
)

var ErrSnapshot = errors.New("capacity broker snapshot invalid or unavailable")

// Resources is CPU millicores, RAM MiB, disk MiB, runners. Every dimension has
// an explicit finite budget; zero means no capacity, not unlimited capacity.
type Resources [4]int64

type Host struct {
	HeavyCPU  int64 `json:",omitempty"`
	HeavyMax  int64 `json:",omitempty"`
	Budget    Resources
	AcceptNew bool
}

// HeavyCharge classifies a charge before host usage is aggregated.
func (h Host) HeavyCharge(size Resources) int64 {
	if h.HeavyCPU > 0 && size[0] >= h.HeavyCPU {
		return size[3]
	}
	return 0
}

// AllowsHeavy checks an increment against all groups on this host.
func (h Host) AllowsHeavy(used int64, size Resources) bool {
	n := h.HeavyCharge(size)
	return n == 0 || used <= h.HeavyMax-n
}
func (h Host) fits(used Resources, heavy int64, size Resources) bool {
	return h.AllowsHeavy(heavy, size) && fits(used, size, h.Budget)
}

type Repository struct {
	// Weight zero defaults to equal weight (one). MaxRunners zero stops new work.
	Priority   uint32 `json:",omitempty"`
	Weight     uint32
	MaxRunners int64
}
type Pool struct {
	// Budget is an optional additional pool resource ceiling. Ledger adapters
	// always set it; nil preserves purely advisory callers without pool limits.
	StockPriority uint64 `json:",omitempty"`
	SizeProfile   string `json:",omitempty"`
	Budget        *Resources
	Repository    string
	Size          Resources
	Hosts         []string
	MaxRunners    int64
	// Waiting is unmet queued demand AFTER matching existing idle/creating runners.
	// The adapter must deduplicate jobs across matching pools before planning.
	Waiting int64
	// WarmIdle is the desired spare idle count, not a guaranteed minimum.
	WarmIdle int64
	// AvailableIdle counts verified idle runners already included in Charges.
	AvailableIdle int64
	// PendingWarm counts outstanding/creating warm grants included in Charges.
	// Keep unresolved warm grants here until authoritatively retired or resolved.
	// OutstandingGrants are unused durable grants, not idle runners. They may
	// cover demand for planning only and must also be included in PendingWarm
	// and Charges. Matching one never redeems it or binds it to a GitHub job.
	OutstandingGrants int64
	// Inflight supply defers demand while creation/unknown outcome resolves.
	// It is already charged and must be disjoint from idle and unused grants.
	Inflight      int64
	PendingWarm   int64
	OldestWaiting time.Time
}

// Charge includes existing, unknown, deleting, orphan and outstanding granted
// capacity. An adapter must deduplicate linked resources and reservations. A
// reduced remote pool maximum never removes a charge. Empty Pool represents
// non-pool host usage and is still charged globally and on its host.
type Charge struct {
	ID, Host, Pool string
	Resources      Resources
}

// GroupRanking carries the full pre-plan physical subtotal. The empty
// key accounts for all usage outside named outer groups.
type GroupRanking struct {
	Priority uint32
	Weight   uint32
	Charged  Resources
}

// GroupHeadroom is the coherent ledger limit minus charged physical usage,
// including retained non-pool overhead. Snapshot.Charges is not subtracted from
// it again. Only additions selected by this plan consume remaining headroom.
type GroupHeadroom struct {
	Ranking map[string]GroupRanking `json:",omitempty"`
	// ByHost retains the single-group wire format. SharedHosts contains
	// only hosts with multiple eligible group IDs.
	Subdivisions     map[string]string   `json:",omitempty"`
	SubdivisionHosts map[string][]string `json:",omitempty"`
	SharedHosts      map[string][]string `json:",omitempty"`
	ByHost           map[string]string
	ByPool           map[string]string
	Remaining        map[string]Resources
	ProfileRemaining map[string]map[string]int64 `json:",omitempty"`
}

func (g *GroupHeadroom) Allows(group, host string) bool {
	if ids := g.SharedHosts[host]; len(ids) > 0 {
		return slices.Contains(ids, group)
	}
	return g.ByHost[host] == group
}

// PoolGroups describes the outer limit and optional nested scaling limit.
func (g *GroupHeadroom) PoolGroups(pool string) [2]string {
	return [2]string{g.ByPool[pool], g.Subdivisions[pool]}
}
func (g *GroupHeadroom) AllowsPool(pool, host string) bool {
	sub := g.Subdivisions[pool]
	return g.Allows(g.ByPool[pool], host) && (sub == "" || slices.Contains(g.SubdivisionHosts[sub], host))
}

type Snapshot struct {
	// Restricted is a soft tie-break for already eligible routes. Only
	// opt-in queued placement considers it, after preserving sole fits.
	Restricted map[string]bool `json:",omitempty"`
	Groups     *GroupHeadroom  `json:",omitempty"`

	Revision     string
	ObservedAt   time.Time
	Global       Resources
	Hosts        map[string]Host
	Repositories map[string]Repository
	Pools        map[string]Pool
	Charges      []Charge
	// Complete is an adapter assertion, not proof of external writer fencing.
	Complete bool
}

// CandidateReview describes the first queued round before any new placement.
// Rank is a pool rank. An augmenting path can change the final job correlation.
type CandidateReview struct {
	// Hosts explains the first queued winner and its equivalent single-host templates when PreserveSoleFits is enabled.
	Hosts   map[string]HostReview `json:",omitempty"`
	Rank    int64
	Reasons []string
	Idle    int64
}

// HostReview records placement constraints before any new assignment.
// LostSoleFits counts other demand-bearing pools losing their only physical
// fit, only for feasible destinations. Several pools can represent one job.
type HostReview struct {
	Reasons      []string
	LostSoleFits int
	Selected     bool
}

type Review map[string]*CandidateReview

type ServiceRank struct {
	Priority uint32
	Reserved bool
}

type SharePreference struct {
	Normal, Protected int64
	Repayment         int
}
type Options struct {
	// Lendable is the total observed idle share for this planning pass.
	Lendable  int64                      `json:"-"`
	Shares    map[string]SharePreference `json:"-"`
	Trials    map[string][2]string       `json:"-"`
	Preferred map[string]string          `json:"-"`
	Service   map[[2]string]ServiceRank  `json:"-"`
	// Strategy is set only for an explicit alternative with complete inputs.
	Strategy string              `json:"-"`
	Scores   map[[2]string]int64 `json:"-"`
	// PreserveSoleFits prefers destinations that strand fewer sole-host
	// candidates. Applies to queued hosts and equivalent single-host templates.
	PreserveSoleFits bool    `json:"-"`
	Review           *Review `json:"-"`
	Now              time.Time
	MaxAge           time.Duration
	MaxAssignments   int
}
type Assignment struct {
	Pool, Host string
	// JobID is populated only by BuildForJobs and is advisory correlation, not a runner binding.
	JobID     string
	Warm      bool
	Resources Resources
}

// RunnerCapProposal is planner-only; it identifies no durable refusal, grant,
// GitHub assignment, or charge. CandidateJobID is the input-scoped job key.
type RunnerCapProposal struct {
	CandidateJobID, Repository, Pool, Host, Group string
	Size                                          Resources
}

type Plan struct {
	PlacementFallback string `json:"placement_fallback,omitempty"`
	runnerCapProposal *RunnerCapProposal
	Revision          string
	ObservedAt        time.Time
	Assignments       []Assignment
	// RemainingQueued excludes warm demand. No plan changes existing allocations.
	RemainingQueued map[string]int64
}

// ProposedRunnerCap returns a copied suggestion for a separate ledger check.
func (p Plan) ProposedRunnerCap() (RunnerCapProposal, bool) {
	if p.runnerCapProposal == nil {
		return RunnerCapProposal{}, false
	}
	return *p.runnerCapProposal, true
}

func valid(v Resources) bool {
	for _, n := range v {
		if n < 0 {
			return false
		}
	}
	return true
}
func add(a, b Resources) (Resources, bool) {
	for i := range a {
		if b[i] > math.MaxInt64-a[i] {
			return Resources{}, false
		}
		a[i] += b[i]
	}
	return a, true
}
func fits(used, request, budget Resources) bool {
	for i := range used {
		if used[i] > budget[i] || request[i] > budget[i]-used[i] {
			return false
		}
	}
	return true
}

// A fitting job waiting this long takes precedence over new high-priority
// demand. Aging orders jobs by queue time and never evicts active runners.
const priorityAgingWindow = 30 * time.Minute

type placementRank struct {
	preference    int
	service       ServiceRank
	groupPriority uint32
	groupShare    *big.Rat
	repo          string
	priority      uint32
	stockPriority uint64
	share         *big.Rat
	oldest        time.Time
	aged          bool
}

func (a placementRank) precedes(b placementRank) bool {
	switch {
	case a.aged != b.aged:
		return a.aged
	case a.aged && !a.oldest.Equal(b.oldest):
		return a.oldest.Before(b.oldest)
	case a.preference != b.preference:
		return a.preference > b.preference
	case a.service.Reserved != b.service.Reserved:
		return a.service.Reserved
	case a.groupPriority != b.groupPriority:
		return a.groupPriority > b.groupPriority
	}
	if a.groupShare != nil {
		if cmp := a.groupShare.Cmp(b.groupShare); cmp != 0 {
			return cmp < 0
		}
	}
	if a.service.Priority != b.service.Priority {
		return a.service.Priority > b.service.Priority
	}
	if a.priority != b.priority {
		return a.priority > b.priority
	}
	if cmp := a.share.Cmp(b.share); cmp != 0 {
		return cmp < 0
	}
	if !a.oldest.Equal(b.oldest) {
		return a.oldest.Before(b.oldest)
	}
	// Native pool priority breaks ties between eligible pools of the same
	// repository; it cannot give one repository another repository's share.
	return a.repo == b.repo && a.stockPriority > b.stockPriority
}

func weight(r Repository) int64 {
	if r.Weight == 0 {
		return 1
	}
	return int64(r.Weight)
}
func share(used, total Resources, w int64) *big.Rat {
	result := new(big.Rat)
	for i, n := range used {
		if n == 0 {
			continue
		}
		// Zero global budget with a charge stops all new allocation before selection.
		if total[i] == 0 {
			continue
		}
		value := new(big.Rat).SetFrac(big.NewInt(n), new(big.Int).Mul(big.NewInt(total[i]), big.NewInt(w)))
		if value.Cmp(result) > 0 {
			result = value
		}
	}
	return result
}

// Build computes bounded deterministic weighted dominant-resource allocation.
// It prefers queued work over optional warm capacity, never evicts existing work,
// and is deliberately stateless. Durable grants, remote-write reconciliation,
// starvation protection for large jobs and provider admission are separate layers.
func Build(s Snapshot, opt Options) (Plan, error) {
	return build(s, opt, nil)
}

func build(s Snapshot, opt Options, jobs *jobQueue) (Plan, error) {
	if !s.Complete || s.Revision == "" || opt.Now.IsZero() || s.ObservedAt.IsZero() || s.ObservedAt.After(opt.Now) || opt.MaxAge <= 0 || opt.Now.Sub(s.ObservedAt) > opt.MaxAge || opt.MaxAssignments < 1 || opt.MaxAssignments > 10000 || !valid(s.Global) || len(s.Pools) > 1000 || len(s.Hosts) > 1000 || len(s.Charges) > 100000 {
		return Plan{}, ErrSnapshot
	}
	hasPriorities := len(opt.Service) > 0 || len(opt.Shares) > 0
	for _, r := range s.Repositories {
		if r.Priority > 0 {
			hasPriorities = true
			break
		}
	}
	plannedByGroup := map[string]Resources{}
	weightedGroups := false
	groupShares := map[string]*big.Rat{}
	groupUsage := map[string]Resources{}
	type groupProfile struct{ group, profile string }
	plannedByProfile := map[groupProfile]int64{}
	profileFits := func(pool string) bool {
		if s.Groups == nil {
			return true
		}
		for _, group := range s.Groups.PoolGroups(pool) {
			k := groupProfile{group, s.Pools[pool].SizeProfile}
			if remaining, limited := s.Groups.ProfileRemaining[group][k.profile]; limited && plannedByProfile[k] >= remaining {
				return false
			}
		}
		return true
	}
	if groups := s.Groups; groups != nil {
		if len(groups.Remaining) > 128 || len(groups.ByPool) > len(s.Pools) || len(groups.ByHost)+len(groups.SharedHosts) > len(s.Hosts) {
			return Plan{}, ErrSnapshot
		}
		if len(groups.Ranking) > 0 {
			if len(groups.Ranking) > len(groups.Remaining)+1 {
				return Plan{}, ErrSnapshot
			}
			for id, r := range groups.Ranking {
				_, known := groups.Remaining[id]
				if !valid(r.Charged) || r.Priority > 1_000_000 || r.Weight > 1_000_000 || len(groups.SubdivisionHosts[id]) > 0 ||
					(id != "" && !known) || (id == "" && (r.Priority != 0 || r.Weight != 0)) {
					return Plan{}, ErrSnapshot
				}
				groupUsage[id] = r.Charged
				hasPriorities = hasPriorities || r.Priority != 0
				weightedGroups = weightedGroups || r.Weight != 0
			}
			if _, ok := groups.Ranking[""]; !ok {
				return Plan{}, ErrSnapshot
			}
			for id := range groups.Remaining {
				if _, ok := groups.Ranking[id]; !ok && len(groups.SubdivisionHosts[id]) == 0 {
					return Plan{}, ErrSnapshot
				}
			}
		}
		for pool, group := range groups.Subdivisions {
			if groups.ByPool[pool] == "" || groups.ByPool[pool] == group || len(groups.SubdivisionHosts[group]) == 0 {
				return Plan{}, ErrSnapshot
			}
			if _, ok := groups.Remaining[group]; !ok {
				return Plan{}, ErrSnapshot
			}
		}
		for group, hosts := range groups.SubdivisionHosts {
			if _, ok := groups.Remaining[group]; !ok || len(hosts) == 0 || len(hosts) > len(s.Hosts) {
				return Plan{}, ErrSnapshot
			}
			for _, host := range hosts {
				if _, ok := s.Hosts[host]; !ok {
					return Plan{}, ErrSnapshot
				}
			}
		}
		for g, limits := range groups.ProfileRemaining {
			if _, ok := groups.Remaining[g]; !ok || len(limits) > 128 {
				return Plan{}, ErrSnapshot
			}
			for profile, remaining := range limits {
				if profile == "" || remaining < 0 {
					return Plan{}, ErrSnapshot
				}
			}
		}
		for id, budget := range groups.Remaining {
			if id == "" || !valid(budget) {
				return Plan{}, ErrSnapshot
			}
		}
		for h, ids := range groups.SharedHosts {
			if _, known := s.Hosts[h]; !known || groups.ByHost[h] != "" || len(ids) < 2 || len(ids) > len(groups.Remaining) {
				return Plan{}, ErrSnapshot
			}
			seen := map[string]bool{}
			for _, id := range ids {
				if _, ok := groups.Remaining[id]; !ok || seen[id] {
					return Plan{}, ErrSnapshot
				}
				seen[id] = true
			}
		}
		for host, id := range groups.ByHost {
			if _, ok := s.Hosts[host]; !ok {
				return Plan{}, ErrSnapshot
			}
			if _, ok := groups.Remaining[id]; !ok {
				return Plan{}, ErrSnapshot
			}
		}
		for pool, id := range groups.ByPool {
			if _, ok := s.Pools[pool]; !ok {
				return Plan{}, ErrSnapshot
			}
			if _, ok := groups.Remaining[id]; !ok {
				return Plan{}, ErrSnapshot
			}
		}
	}
	groupFits := func(pool, host string, size Resources) bool {
		groups := s.Groups
		if groups == nil {
			return true
		}
		if !groups.AllowsPool(pool, host) {
			return false
		}
		for _, id := range groups.PoolGroups(pool) {
			if id != "" && !fits(plannedByGroup[id], size, groups.Remaining[id]) {
				return false
			}
		}
		return true
	}
	global := Resources{}
	hosts := map[string]Resources{}
	heavy := map[string]int64{}
	repos := map[string]Resources{}
	pools := map[string]int64{}
	poolResources := map[string]Resources{}
	ids := map[string]bool{}
	keys := []string{}
	for id, h := range s.Hosts {
		if id == "" || !valid(h.Budget) || h.HeavyCPU < 0 || h.HeavyMax < 0 || (h.HeavyCPU == 0) != (h.HeavyMax == 0) {
			return Plan{}, ErrSnapshot
		}
	}
	for id, r := range s.Repositories {
		if id == "" || r.MaxRunners < 0 {
			return Plan{}, ErrSnapshot
		}
	}
	for id, p := range s.Pools {
		if (p.Budget != nil && !valid(*p.Budget)) || id == "" || !valid(p.Size) || p.Size[0] == 0 || p.Size[1] == 0 || p.Size[2] == 0 || p.Size[3] != 1 || p.MaxRunners < 0 || p.Waiting < 0 || p.WarmIdle < 0 || p.AvailableIdle < 0 || p.PendingWarm < 0 || p.OutstandingGrants < 0 || p.OutstandingGrants > p.PendingWarm || p.Inflight < 0 || p.Inflight > p.PendingWarm-p.OutstandingGrants || p.OldestWaiting.After(opt.Now) || (p.Waiting > 0 && p.OldestWaiting.IsZero()) {
			return Plan{}, ErrSnapshot
		}
		if _, ok := s.Repositories[p.Repository]; !ok {
			return Plan{}, ErrSnapshot
		}
		seen := map[string]bool{}
		for _, h := range p.Hosts {
			if _, ok := s.Hosts[h]; !ok || seen[h] {
				return Plan{}, ErrSnapshot
			}
			seen[h] = true
		}
		keys = append(keys, id)
	}
	sort.Strings(keys)
	for _, c := range s.Charges {
		if c.ID == "" || ids[c.ID] || !valid(c.Resources) {
			return Plan{}, ErrSnapshot
		}
		ids[c.ID] = true
		if _, ok := s.Hosts[c.Host]; !ok {
			return Plan{}, ErrSnapshot
		}
		var ok bool
		global, ok = add(global, c.Resources)
		if !ok {
			return Plan{}, ErrSnapshot
		}
		hosts[c.Host], ok = add(hosts[c.Host], c.Resources)
		if !ok {
			return Plan{}, ErrSnapshot
		}
		heavy[c.Host] += s.Hosts[c.Host].HeavyCharge(c.Resources)
		if c.Pool != "" {
			p, exists := s.Pools[c.Pool]
			if !exists {
				return Plan{}, ErrSnapshot
			}
			repos[p.Repository], ok = add(repos[p.Repository], c.Resources)
			if !ok {
				return Plan{}, ErrSnapshot
			}
			if c.Resources[3] > math.MaxInt64-pools[c.Pool] {
				return Plan{}, ErrSnapshot
			}
			pools[c.Pool] += c.Resources[3]
			poolResources[c.Pool], ok = add(poolResources[c.Pool], c.Resources)
			if !ok {
				return Plan{}, ErrSnapshot
			}
		}
	}
	out := Plan{Revision: s.Revision, ObservedAt: s.ObservedAt, Assignments: []Assignment{}, RemainingQueued: map[string]int64{}}
	queued := map[string]int64{}
	warm := map[string]int64{}
	for _, id := range keys {
		p := s.Pools[id]
		if p.AvailableIdle > pools[id] || p.PendingWarm > pools[id]-p.AvailableIdle {
			return Plan{}, ErrSnapshot
		}
		queued[id] = p.Waiting
		warm[id] = max(int64(0), p.WarmIdle-p.AvailableIdle-p.PendingWarm)
		out.RemainingQueued[id] = p.Waiting
	}
	for phase := 0; phase < 2; phase++ {
		demand := queued
		if phase == 1 {
			demand = warm
		}
		for len(out.Assignments) < opt.MaxAssignments {
			selected, host := "", ""
			var best placementRank
			soleHostDemand := map[string]int{}
			var constrained map[string][]string
			if (opt.PreserveSoleFits || opt.Strategy != "" || len(opt.Preferred) > 0 || len(opt.Trials) > 0) && phase == 0 {
				constrained = map[string][]string{}
			}
			var ranks map[string]placementRank
			explain := opt.Review != nil && phase == 0 && len(out.Assignments) == 0
			if explain || (constrained != nil && jobs != nil) {
				ranks = map[string]placementRank{}
			}
			if explain {
				*opt.Review = Review{}
			}
			for _, id := range keys {
				p := s.Pools[id]
				r := s.Repositories[p.Repository]
				if pref, shared := opt.Shares[p.Repository]; shared && opt.Lendable <= 0 {
					r.MaxRunners = min(r.MaxRunners, pref.Normal)
				}
				if explain {
					review := &CandidateReview{Idle: p.AvailableIdle}
					(*opt.Review)[id] = review
					block := func(reason string) { review.Reasons = append(review.Reasons, reason) }
					if !profileFits(id) {
						block("Group profile ceiling")
					}
					if p.Budget != nil && !fits(poolResources[id], p.Size, *p.Budget) {
						block("Pool resource budget")
					}
					if pools[id] >= p.MaxRunners {
						block("Pool stopped or at its effective maximum")
					}
					if repos[p.Repository][3] >= r.MaxRunners {
						block("Repository maximum")
					}
					if !fits(global, p.Size, s.Global) {
						block("Fleet budget")
					}
					if len(p.Hosts) == 0 {
						block("No approved destination")
					}
					if len(p.Hosts) == 1 {
						h := p.Hosts[0]
						review.Reasons = append(review.Reasons, hostReasons(s.Hosts[h], hosts[h], heavy[h], p.Size, groupFits(id, h, p.Size))...)
					}
				}
				if !profileFits(id) || (p.Budget != nil && !fits(poolResources[id], p.Size, *p.Budget)) || pools[id] >= p.MaxRunners || repos[p.Repository][3] >= r.MaxRunners || !fits(global, p.Size, s.Global) {
					continue
				}
				// Only the sole fit (if any) matters here. For multiple fits,
				// the final host selection below breaks ties lexically.
				placement := ""
				fitCount := 0
				for _, h := range p.Hosts {
					if s.Hosts[h].AcceptNew && groupFits(id, h, p.Size) && s.Hosts[h].fits(hosts[h], heavy[h], p.Size) {
						if placement == "" {
							placement = h
						}
						fitCount++
						if fitCount == 2 {
							break
						} // Only unique versus multiple fits matters.
					}
				}
				if placement == "" {
					continue
				}
				oldest := p.OldestWaiting
				hasDemand := demand[id] > 0
				var service ServiceRank
				if phase == 0 && jobs != nil {
					path := jobs.path(id)
					if jobs.exhausted {
						return Plan{}, ErrSnapshot
					}
					hasDemand = len(path) > 0
					if hasDemand {
						job := jobs.rows[path[0].row]
						oldest = job.CreatedAt
						if len(path) == 1 {
							service = opt.Service[[2]string{job.ID, id}]
						}
					}
				}
				if !hasDemand {
					continue
				}
				if fitCount == 1 {
					soleHostDemand[placement]++
					if constrained != nil {
						constrained[placement] = append(constrained[placement], id)
					}
				}
				rank := placementRank{service: service, repo: p.Repository, priority: r.Priority, stockPriority: p.StockPriority, share: share(repos[p.Repository], s.Global, weight(r))}
				if s.Groups != nil && len(s.Groups.Ranking) > 0 {
					group := s.Groups.ByPool[id]
					policy := s.Groups.Ranking[group]
					rank.groupPriority = policy.Priority
					if weightedGroups {
						if groupShares[group] == nil {
							groupShares[group] = share(groupUsage[group], s.Global, max(1, int64(policy.Weight)))
						}
						rank.groupShare = groupShares[group]
					}
				}
				if phase == 0 {
					if preference, ok := opt.Shares[p.Repository]; ok {
						n := repos[p.Repository][3]
						switch {
						case n < preference.Protected:
							rank.preference = 100 + preference.Repayment
						case n < preference.Normal:
							rank.preference = 1 + preference.Repayment
						default:
							rank.preference = -1
						}
					}
					rank.oldest = oldest
					rank.aged = hasPriorities && !oldest.IsZero() && !oldest.After(opt.Now.Add(-priorityAgingWindow))
				}
				if ranks != nil {
					ranks[id] = rank
				}
				if selected == "" || rank.precedes(best) {
					selected = id
					host = placement
					best = rank
				}
			}
			if selected != "" && constrained != nil && jobs != nil && len(s.Pools[selected].Hosts) == 1 {
				var review Review
				if explain {
					review = *opt.Review
				}
				if winner := jobs.path(selected); opt.PreserveSoleFits || opt.Strategy != "" || len(winner) == 1 && opt.Preferred[jobs.rows[winner[0].row].ID] != "" {
					selected = preferTemplate(opt, s, jobs, selected, ranks, constrained, hosts, heavy, review)
				}
				// A trial can only reduce a direct winner on the same host,
				// after normal ranking and full independent fit checks.
				if path := jobs.path(selected); len(path) == 1 {
					pair := opt.Trials[jobs.rows[path[0].row].ID]
					if pair[0] == selected {
						from, to := s.Pools[selected], s.Pools[pair[1]]
						candidate, ok := ranks[pair[1]]
						original := ranks[selected]
						if ok && !candidate.precedes(original) && !original.precedes(candidate) && len(to.Hosts) == 1 && to.Hosts[0] == from.Hosts[0] && to.Repository == from.Repository && to.Size[0] <= from.Size[0] && to.Size[1] <= from.Size[1] && to.Size[2] <= from.Size[2] && to.Size[3] == from.Size[3] {
							if next := jobs.path(pair[1]); len(next) == 1 && next[0].row == path[0].row {
								selected = pair[1]
							}
						}
					}
				}
				host = s.Pools[selected].Hosts[0]
			}
			if explain {
				ordered := make([]string, 0, len(ranks))
				for _, id := range keys {
					if _, ok := ranks[id]; ok {
						ordered = append(ordered, id)
					}
				}
				sort.SliceStable(ordered, func(i, j int) bool { return ranks[ordered[i]].precedes(ranks[ordered[j]]) })
				// An equivalent template may have won the physical tie-break.
				if i := slices.Index(ordered, selected); i > 0 {
					copy(ordered[1:i+1], ordered[:i])
					ordered[0] = selected
				}
				for i, id := range ordered {
					(*opt.Review)[id].Rank = int64(i + 1)
				}
			}
			if selected == "" {
				// Only the initial queued phase with one unambiguous demand,
				// one creation pool, and one host produces a proposal.
				if phase == 0 && len(out.Assignments) == 0 && jobs != nil && len(jobs.rows) == 1 && s.Groups != nil {
					j := jobs.rows[0]
					if !jobs.done[j.ID] && len(j.Candidates) == 1 {
						id := j.Candidates[0]
						p := s.Pools[id]
						r := s.Repositories[p.Repository]
						if profileFits(id) && len(p.Hosts) == 1 && (p.Budget == nil || fits(poolResources[id], p.Size, *p.Budget)) &&
							pools[id] < p.MaxRunners && repos[p.Repository][3] < r.MaxRunners && fits(global, p.Size, s.Global) {
							h := p.Hosts[0]
							group := s.Groups.ByPool[id]
							sub := s.Groups.Subdivisions[id]
							if group != "" && s.Groups.AllowsPool(id, h) && (sub == "" || fits(plannedByGroup[sub], p.Size, s.Groups.Remaining[sub])) && s.Hosts[h].AcceptNew &&
								s.Hosts[h].fits(hosts[h], heavy[h], p.Size) {
								headroom := s.Groups.Remaining[group]
								withoutRunnerCap := headroom
								withoutRunnerCap[3] = p.Size[3]
								if !groupFits(id, h, p.Size) && fits(Resources{}, p.Size, withoutRunnerCap) {
									out.runnerCapProposal = &RunnerCapProposal{
										CandidateJobID: j.ID, Repository: p.Repository, Pool: id, Host: h, Group: group, Size: p.Size,
									}
								}
							}
						}
					}
				}
				break
			}
			p := s.Pools[selected]
			// Match the winner before assessing losses. Its other candidate
			// pools may no longer have any unmet demand. Paths computed here
			// share the next round's cache and the same operation bound.
			jobID := ""
			if phase == 0 && jobs != nil {
				jobID = jobs.consume(selected, queued, s.Pools)
			} else {
				demand[selected]--
			}
			// Pool/repository selection above is unchanged. Among fitting hosts
			// for that selected pool, avoid hosts that are the sole current fit
			// for demand-bearing pool candidates. These are not distinct job counts;
			// candidate pools may overlap. Never move or discount existing charges.
			// This bounded tie-break is not a maximum-packing guarantee.
			var destinations map[string]HostReview
			if constrained != nil && explain {
				destinations = make(map[string]HostReview, len(p.Hosts))
				(*opt.Review)[selected].Hosts = destinations
			}
			bestLoss := math.MaxInt
			for _, candidate := range p.Hosts {
				target, used := s.Hosts[candidate], hosts[candidate]
				allowed := groupFits(selected, candidate, p.Size)
				if !target.AcceptNew || !allowed || !target.fits(used, heavy[candidate], p.Size) {
					if destinations != nil {
						destinations[candidate] = HostReview{Reasons: hostReasons(target, used, heavy[candidate], p.Size, allowed)}
					}
					continue
				}
				// Each constrained pool appears under only one host, so this
				// lookahead adds at most one fit check per pool per round.
				loss := 0
				if (opt.PreserveSoleFits || opt.Strategy != "") && len(constrained[candidate]) > 0 {
					after, _ := add(used, p.Size) // already verified to fit
					for _, other := range constrained[candidate] {
						if other == selected {
							continue
						}
						if jobs != nil && len(jobs.path(other)) == 0 {
							if jobs.exhausted {
								return Plan{}, ErrSnapshot
							}
							soleHostDemand[candidate]--
							continue
						}
						if !target.fits(after, heavy[candidate]+target.HeavyCharge(p.Size), s.Pools[other].Size) {
							loss++
						}
					}
				}
				if destinations != nil {
					destinations[candidate] = HostReview{LostSoleFits: loss}
				}
				lessDemand := soleHostDemand[candidate] < soleHostDemand[host] ||
					(soleHostDemand[candidate] == soleHostDemand[host] && candidate < host)
				if constrained != nil && s.Restricted[candidate] != s.Restricted[host] {
					lessDemand = !s.Restricted[candidate]
				}
				choose := loss < bestLoss || (loss == bestLoss && lessDemand)
				if phase == 0 && opt.Strategy != "" {
					choose = preferRoute(opt, s, hosts, selected, candidate, selected, host, loss, bestLoss)
				}
				if choose {
					host, bestLoss = candidate, loss
				}
			}
			if destinations != nil {
				destinations[host] = HostReview{LostSoleFits: bestLoss, Selected: true}
			}
			if s.Groups != nil {
				if weightedGroups {
					group := s.Groups.ByPool[selected]
					var ok bool
					groupUsage[group], ok = add(groupUsage[group], p.Size)
					if !ok {
						return Plan{}, ErrSnapshot
					}
					delete(groupShares, group)
				}
				for _, id := range s.Groups.PoolGroups(selected) {
					if id == "" {
						continue
					}
					plannedByGroup[id], _ = add(plannedByGroup[id], p.Size)
					plannedByProfile[groupProfile{id, p.SizeProfile}] += p.Size[3]
				}
			}
			global, _ = add(global, p.Size)
			hosts[host], _ = add(hosts[host], p.Size)
			heavy[host] += s.Hosts[host].HeavyCharge(p.Size)
			if pref, shared := opt.Shares[p.Repository]; shared && repos[p.Repository][3] >= pref.Normal {
				opt.Lendable -= p.Size[3]
			}
			repos[p.Repository], _ = add(repos[p.Repository], p.Size)
			pools[selected]++
			poolResources[selected], _ = add(poolResources[selected], p.Size)
			out.Assignments = append(out.Assignments, Assignment{Pool: selected, Host: host, JobID: jobID, Warm: phase == 1, Resources: p.Size})
		}
	}
	for id, n := range queued {
		out.RemainingQueued[id] = n
	}
	if len(out.Assignments) != 0 {
		out.runnerCapProposal = nil
	}
	return out, nil
}

func hostReasons(target Host, used Resources, heavy int64, size Resources, allowed bool) []string {
	var reasons []string
	if !target.AllowsHeavy(heavy, size) {
		reasons = append(reasons, "Host heavy runner limit reached")
	}
	if !target.AcceptNew {
		reasons = append(reasons, "Host unavailable for new placements")
	}
	if !allowed {
		reasons = append(reasons, "Group membership or shared ceiling")
	}
	for i, axis := range []string{"CPU", "memory", "storage", "runner slots"} {
		if size[i] > target.Budget[i]-used[i] {
			reasons = append(reasons, "Host "+axis)
		}
	}
	return reasons
}

// Commissioned lanes use separate single-host templates. Compare only
// equally ranked, equally sized direct matches for the exact winning job.
// Paths requiring reassignment retain the ordinary pool choice.
func preferTemplate(opt Options, s Snapshot, jobs *jobQueue, selected string, ranks map[string]placementRank, constrained map[string][]string, used map[string]Resources, heavy map[string]int64, review Review) string {
	path := jobs.path(selected)
	if len(path) != 1 {
		return selected
	}
	row := path[0].row
	p, best := s.Pools[selected], ranks[selected]
	candidates := jobs.rows[row].Candidates
	if len(candidates) < 2 {
		return selected
	}
	bestLoss := math.MaxInt
	losses := map[string]int{}
	counted := map[string]bool{}
	for _, id := range candidates {
		other := s.Pools[id]
		rank, ok := ranks[id]
		if !ok || len(other.Hosts) != 1 || other.Repository != p.Repository || other.Size != p.Size || other.SizeProfile != p.SizeProfile || rank.precedes(best) || best.precedes(rank) {
			continue
		}
		if next := jobs.path(id); len(next) != 1 || next[0].row != row {
			continue
		}
		h := other.Hosts[0]
		loss, seen := losses[h]
		if !seen {
			after, _ := add(used[h], p.Size)
			for _, pool := range constrained[h] {
				if s.Hosts[h].fits(after, heavy[h]+s.Hosts[h].HeavyCharge(p.Size), s.Pools[pool].Size) {
					continue
				}
				// Alternative templates of this job alone create no independent
				// demand. Count each pool at most once, even with several jobs.
				if jobs.path(pool)[0].row != row || jobs.hasOtherDemand(pool, row) {
					counted[pool] = true
					loss++
				}
			}
			losses[h] = loss
		}
		if counted[id] {
			loss-- // The chosen pool itself is excluded from HostReview.
		}
		if review != nil {
			review[id].Hosts = map[string]HostReview{h: {LostSoleFits: loss}}
		}
		current := s.Pools[selected].Hosts[0]
		preferred := opt.Preferred[jobs.rows[row].ID]
		choose := loss < bestLoss || loss == bestLoss && !s.Restricted[h] && s.Restricted[current]
		if opt.Strategy != "" {
			choose = preferRoute(opt, s, used, id, h, selected, current, loss, bestLoss)
		}
		if opt.Strategy == "" && !opt.PreserveSoleFits {
			choose = false
		}
		if preferred != "" && (id == preferred || selected == preferred) && s.Restricted[h] == s.Restricted[current] && (loss == bestLoss || !opt.PreserveSoleFits) {
			choose = id == preferred
		}
		if choose {
			bestLoss, selected = loss, id
		}
	}
	return selected
}

func (q *jobQueue) hasOtherDemand(pool string, winner int) bool {
	for _, row := range q.byPool[pool] {
		if row != winner && !q.done[q.rows[row].ID] {
			return true
		}
	}
	return false
}

// Both routes already fit and have the same job, size and scheduling rank.
// Keep the reviewed pressure redirect ahead of any optional preference.
func preferRoute(opt Options, s Snapshot, used map[string]Resources, pool, host, otherPool, otherHost string, loss, bestLoss int) bool {
	if bestLoss == math.MaxInt {
		return true
	}
	if opt.PreserveSoleFits && loss != bestLoss {
		return loss < bestLoss
	}
	if s.Restricted[host] != s.Restricted[otherHost] {
		return !s.Restricted[host]
	}
	switch opt.Strategy {
	case "best_fit", "balanced":
		load := func(p, h string) *big.Rat {
			after, _ := add(used[h], s.Pools[p].Size)
			// One-lane templates always saturate the slot axis. Compare physical load.
			after[3] = 0
			return share(after, s.Hosts[h].Budget, 1)
		}
		if c := load(pool, host).Cmp(load(otherPool, otherHost)); c != 0 {
			return (c > 0) == (opt.Strategy == "best_fit")
		}
	case "shortest_completion", "lowest_cost":
		a, b := opt.Scores[[2]string{pool, host}], opt.Scores[[2]string{otherPool, otherHost}]
		if a != b {
			return a < b
		}
	}
	return host < otherHost || host == otherHost && pool < otherPool
}

// ProjectionRank evaluates a detached queue candidate with the planner's
// exact comparator. No credentials, assignments or grants are produced.
type ProjectionRank struct{ rank placementRank }

func RankProjection(group GroupRanking, repo Repository, used, global Resources, service ServiceRank, age time.Duration, aging, weighted bool, preference int) ProjectionRank {
	r := placementRank{groupPriority: group.Priority, priority: repo.Priority, preference: preference, service: service, share: share(used, global, weight(repo)), oldest: time.Unix(0, 0).Add(-age), aged: aging && age >= priorityAgingWindow}
	if weighted {
		r.groupShare = share(group.Charged, global, max(1, int64(group.Weight)))
	}
	return ProjectionRank{r}
}

func (r ProjectionRank) Precedes(other ProjectionRank) bool { return r.rank.precedes(other.rank) }
