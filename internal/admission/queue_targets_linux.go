package admission

import (
	"database/sql"
	"slices"
	"strconv"
	"time"
)

// A more specific rule replaces the entire inherited target. Reserved pools
// are soft first choices when fitting queued work competes for a free lane.
type QueueTargets struct {
	Version int           `json:"version"`
	Promote bool          `json:"promote"`
	Rules   []QueueTarget `json:"rules"`
}
type QueueTarget struct {
	Group      string   `json:"group"`
	Repository string   `json:"repository,omitempty"`
	Workflow   string   `json:"workflow,omitempty"`
	P95        int64    `json:"p95_seconds"`
	Max        int64    `json:"max_seconds"`
	Priority   uint32   `json:"priority"`
	BoostAfter int64    `json:"boost_after_seconds,omitempty"`
	Boost      uint32   `json:"boost,omitempty"`
	Reserved   []string `json:"reserved_pools,omitempty"`
}

func (t QueueTarget) Score(age time.Duration, pool string) (uint32, bool) {
	n := t.Priority
	if t.Boost > 0 && age >= time.Duration(t.BoostAfter)*time.Second {
		n += t.Boost
	}
	return n, slices.Contains(t.Reserved, pool)
}
func (q *QueueTargets) Resolve(group, repo, wf string) (QueueTarget, bool) {
	var best QueueTarget
	if q != nil {
		for _, t := range q.Rules {
			if t.Group != group || t.Repository != "" && t.Repository != repo || t.Workflow != "" && t.Workflow != wf {
				continue
			}
			if best.Group == "" || best.Repository == "" && t.Repository != "" || t.Workflow != "" {
				best = t
			}
		}
	}
	return best, best.Group != ""
}
func (p BrokerPolicy) validTargets(x *groupIndex) bool {
	q := p.Targets
	if q == nil {
		return true
	}
	if q.Version != 1 || q.Rules == nil || len(q.Rules) > 128 {
		return false
	}
	owner := map[string]string{}
	for _, r := range p.Repositories {
		for _, pool := range r.Pools {
			owner[pool.ID] = r.ID
		}
	}
	seen := map[[3]string]bool{}
	reserved := map[string]bool{}
	for _, t := range q.Rules {
		key := [3]string{t.Group, t.Repository, t.Workflow}
		g, ok := x.groups[t.Group]
		if !ok || g.ParentID != "" || seen[key] || t.P95 < 1 || t.Max < t.P95 || t.Max > 604800 || t.Priority > 1000000 || t.Boost > 1000 || t.Priority+t.Boost > 1000000 || t.BoostAfter < 0 || (t.Boost == 0) != (t.BoostAfter == 0) || t.BoostAfter > t.Max || len(t.Reserved) > 128 {
			return false
		}
		seen[key] = true
		if t.Workflow != "" {
			n, e := strconv.ParseInt(t.Workflow, 10, 64)
			if t.Repository == "" || e != nil || n <= 0 || strconv.FormatInt(n, 10) != t.Workflow {
				return false
			}
		}
		matches := func(id string) bool {
			return x.byPool[id] == t.Group && (t.Repository == "" || owner[id] == t.Repository)
		}
		found := false
		for pool := range owner {
			if matches(pool) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
		for _, id := range t.Reserved {
			if t.Repository == "" {
				// A repository override replaces a group default. Do not reserve
				// a pool that no job under the inherited rule could ever use.
				for _, other := range q.Rules {
					if other.Group == t.Group && other.Repository == owner[id] && other.Workflow == "" {
						return false
					}
				}
			}
			if !matches(id) || reserved[id] {
				return false
			}
			reserved[id] = true
		}
	}
	return true
}

// Confirm the soft slots could coexist on the configured topology at rest.
// Actual placements still recheck current ownership, health and all charges.
func checkTargetSlots(tx *sql.Tx, p BrokerPolicy, c Config, activation *Tier1ActivationSpec) error {
	if p.Targets == nil {
		return nil
	}
	var pools []string
	for _, t := range p.Targets.Rules {
		pools = append(pools, t.Reserved...)
	}
	if len(pools) == 0 {
		return nil
	}
	x, err := indexGroups(p)
	if err != nil {
		return err
	}
	profiles, err := sqliteBrokerPoolProfiles(tx)
	if err != nil {
		return err
	}
	repoLimits := map[string]int64{}
	limits := map[string]int64{}
	owners := map[string]string{}
	for _, r := range p.Repositories {
		repoLimits[r.ID] = r.MaxRunners
		for _, v := range r.Pools {
			limits[v.ID] = v.MaxRunners
			owners[v.ID] = r.ID
		}
	}
	used := Allocations{Hosts: map[string]Resources{}, Pools: map[string]Resources{}}
	repos := map[string]int64{}
	classes := map[[2]string]int64{}
	for _, id := range pools {
		pool := c.Pools[id]
		profile, ok := profiles[id]
		size := profile.Resources
		if !ok || owners[id] != profile.Repository || len(pool.Hosts) != 1 || limits[id] < 1 || scopeSlots(size, pool.Budget) < 1 {
			return ErrDenied
		}
		host := pool.Hosts[0]
		h, ok := c.Hosts[host]
		repos[profile.Repository]++
		if !ok || repos[profile.Repository] > repoLimits[profile.Repository] || (activation == nil || !activation.ConcurrentDirPools) && used.Hosts[host].Runners > 0 || !used.fitsHeavy(host, h, size) || !fits(used.Hosts[host], size, h.Budget) || !fits(used.Global, size, c.Global) || !x.allows(host, id, used, size) || !used.addPoolCharge(c, host, id, size) {
			return ErrDenied
		}
		for _, g := range []string{x.byPool[id], x.subdivision[id]} {
			k := [2]string{g, profile.SizeProfile}
			classes[k]++
			if n, ok := x.groups[g].ProfileLimits[profile.SizeProfile]; ok && classes[k] > n {
				return ErrDenied
			}
		}
	}
	return nil
}
