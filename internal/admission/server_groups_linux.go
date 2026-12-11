package admission

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"
)

// IDs survive renames. Pools have a unique group. A host can serve several
// groups under its single durable physical capacity budget.
type ServerGroup struct {
	ID            string           `json:"id"`
	Name          string           `json:"name"`
	Hosts         []string         `json:"hosts"`
	Repositories  []string         `json:"repositories"`
	Pools         []string         `json:"pools"`
	Limit         Resources        `json:"limit"`
	ProfileLimits map[string]int64 `json:"profile_limits"`
}

var ErrGroupMembership = errors.New("membership change needs fresh, uncharged members")

type groupIndex struct {
	byHost map[string][]string
	byPool map[string]string
	groups map[string]ServerGroup
}

func indexGroups(p BrokerPolicy) (*groupIndex, error) {
	x := &groupIndex{map[string][]string{}, map[string]string{}, map[string]ServerGroup{}}
	repos := map[string][]BrokerPoolPolicy{}
	pools := map[string]bool{}
	repoOwners := map[string]string{}
	for _, r := range p.Repositories {
		repos[r.ID] = r.Pools
		for _, v := range r.Pools {
			pools[v.ID] = true
		}
	}
	if len(p.Groups) > 128 {
		return nil, ErrDenied
	}
	for _, g := range p.Groups {
		if !routeUUID(g.ID) || x.groups[g.ID].ID != "" || !validHostID(g.Name) || len(g.Name) > 80 || strings.TrimSpace(g.Name) != g.Name || g.Repositories == nil || g.Pools == nil || len(g.Hosts) == 0 || len(g.Hosts) > 256 || len(g.Repositories)+len(g.Pools) > 1000 || g.Limit.Disk < 0 || len(g.ProfileLimits) > 128 || g.Limit.CPU < 0 || g.Limit.RAM < 0 || g.Limit.Runners < 0 || g.Limit.Runners > 1000000 || !validStoredMagnitude(g.Limit) {
			return nil, ErrDenied
		}
		for name, limit := range g.ProfileLimits {
			if !profileName(name) || limit < 0 || limit > 1000000 {
				return nil, ErrDenied
			}
		}
		x.groups[g.ID] = g
		for _, h := range g.Hosts {
			if !validHostID(h) || slices.Contains(x.byHost[h], g.ID) {
				return nil, ErrDenied
			}
			x.byHost[h] = append(x.byHost[h], g.ID)
		}
		for _, r := range g.Repositories {
			members, ok := repos[r]
			if !ok || repoOwners[r] != "" {
				return nil, ErrDenied
			}
			repoOwners[r] = g.ID
			for _, v := range members {
				if x.byPool[v.ID] != "" {
					return nil, ErrDenied
				}
				x.byPool[v.ID] = g.ID
			}
		}
		for _, v := range g.Pools {
			if !pools[v] || x.byPool[v] != "" {
				return nil, ErrDenied
			}
			x.byPool[v] = g.ID
		}
	}
	for _, ids := range x.byHost {
		slices.Sort(ids)
	}
	return x, nil
}

// Membership is checked after the pool's observed repository ownership is established.
func (g ServerGroup) includesPool(repo, pool string) bool {
	return slices.Contains(g.Repositories, repo) || slices.Contains(g.Pools, pool)
}

func (x *groupIndex) chargeOwner(host, pool string) string {
	groups := x.byHost[host]
	if len(groups) == 1 {
		return groups[0]
	}
	if group := x.byPool[pool]; group != "" && slices.Contains(groups, group) {
		return group
	}
	return ""
}

func (x *groupIndex) hasHost(group, host string) bool {
	if group == "" {
		return len(x.byHost[host]) == 0
	}
	return slices.Contains(x.byHost[host], group)
}

// GroupCharged returns attributable use for one named group. On a dedicated
// server retain its whole-host subtotal. On a shared server, each pool belongs
// to at most one group. Unattributed overhead remains in the physical budget.
func (p BrokerPolicy) GroupCharged(group string, a Allocations) (Resources, bool) {
	x, err := indexGroups(p)
	if err != nil {
		return Resources{}, false
	}
	return x.charged(group, a)
}

// GroupCharges resolves the membership index once for a coherent snapshot.
func (p BrokerPolicy) GroupCharges(a Allocations) (map[string]Resources, bool) {
	x, err := indexGroups(p)
	if err != nil {
		return nil, false
	}
	out := make(map[string]Resources, len(x.groups))
	for id := range x.groups {
		used, ok := x.charged(id, a)
		if !ok {
			return nil, false
		}
		out[id] = used
	}
	return out, true
}

func (x *groupIndex) charged(group string, a Allocations) (Resources, bool) {
	g, ok := x.groups[group]
	if !ok {
		return Resources{}, false
	}
	var used Resources
	for _, h := range g.Hosts {
		if len(x.byHost[h]) > 1 {
			if a.HostPools == nil && a.Hosts[h] != (Resources{}) {
				return Resources{}, false
			}
			for pool, size := range a.HostPools[h] {
				if x.byPool[pool] == group && !accumulate(&used, size) {
					return Resources{}, false
				}
			}
			continue
		}
		if !accumulate(&used, a.Hosts[h]) {
			return Resources{}, false
		}
	}
	return used, true
}
func (x *groupIndex) allows(host, pool string, ad Allocations, delta Resources) bool {
	if x == nil {
		return true
	}
	id := x.byPool[pool]
	if !x.hasHost(id, host) {
		return false
	}
	if id == "" {
		return true
	}
	g := x.groups[id]
	used, ok := x.charged(id, ad)
	return ok && fits(used, delta, g.Limit)
}

// checkGroupEdit is called under the same IMMEDIATE write lock as policy CAS
// and admission. Membership never moves a retained charge, including grants
// and unresolved inventory. Cap reductions do not drain or change old charges.
func checkGroupEdit(tx *sql.Tx, old, new BrokerPolicy, now time.Time) error {
	if len(old.Groups)+len(new.Groups) == 0 {
		return nil
	}
	a, e := indexGroups(old)
	if e != nil {
		return e
	}
	b, e := indexGroups(new)
	if e != nil {
		return e
	}
	c, ready, _, _, e := sqliteMetadata(tx)
	if e != nil {
		return e
	}
	// A host ID must exist locally; pool identities come from saved repo policy
	// and still need independently observed profiles at admission.
	for h := range b.byHost {
		if _, ok := c.Hosts[h]; !ok {
			return ErrDenied
		}
	}
	moved := func(from, to map[string]string) map[string]bool {
		out := map[string]bool{}
		for k, v := range from {
			if to[k] != v {
				out[k] = true
			}
		}
		for k, v := range to {
			if from[k] != v {
				out[k] = true
			}
		}
		return out
	}
	hosts, pools := map[string]bool{}, moved(a.byPool, b.byPool)
	for h, groups := range a.byHost {
		if !slices.Equal(groups, b.byHost[h]) {
			hosts[h] = true
		}
	}
	for h, groups := range b.byHost {
		if !slices.Equal(groups, a.byHost[h]) {
			hosts[h] = true
		}
	}
	// A pool might already have changed profile before a size quota existed.
	// Require a clean boundary only if introducing a quota could reclassify
	// retained history. Reducing an existing ceiling remains non-disruptive.
	addedLimits := map[string]map[string]bool{}
	for _, group := range new.Groups {
		for name := range group.ProfileLimits {
			if _, exists := a.groups[group.ID].ProfileLimits[name]; exists {
				continue
			}
			if addedLimits[group.ID] == nil {
				addedLimits[group.ID] = map[string]bool{}
			}
			addedLimits[group.ID][name] = true
		}
	}
	if len(addedLimits) != 0 {
		previous := map[string]string{}
		_, err := readBrokerPoolProfilesVisited(tx, nil, func(p BrokerPoolProfile) {
			limits := addedLimits[b.byPool[p.Pool]]
			last := previous[p.Pool]
			if last != "" && last != p.SizeProfile && (limits[last] || limits[p.SizeProfile]) {
				pools[p.Pool] = true
			}
			previous[p.Pool] = p.SizeProfile
		})
		if err != nil {
			return err
		}
	}
	if len(hosts)+len(pools) == 0 {
		return nil
	}
	if !ready || !sqliteObservationsFresh(c, now) {
		return ErrGroupMembership
	}
	alloc, e := groupEditAllocations(tx, c)
	if e != nil {
		return e
	}
	for h := range hosts {
		if alloc.Hosts[h] != (Resources{}) {
			return ErrGroupMembership
		}
	}
	for p := range pools {
		if alloc.Pools[p] != (Resources{}) {
			return ErrGroupMembership
		}
	}
	return nil
}

func groupEditAllocations(tx *sql.Tx, c Config) (Allocations, error) {
	r, e := sqliteReservations(tx)
	if e != nil {
		return Allocations{}, e
	}
	i, e := sqliteInventory(tx)
	if e != nil {
		return Allocations{}, e
	}
	released, e := sqliteReleasedKeys(tx)
	if e != nil {
		return Allocations{}, e
	}
	return sqliteAllocationsWithGrants(tx, c, r, i, released)
}

// A current pool-size mapping is the accounting class for per-profile limits.
// A change of class cannot move retained runners across a configured limit.
func checkProfileReassignment(tx *sql.Tx, config Config, old, next BrokerPoolProfile, now time.Time) error {
	policy, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return err
	}
	groups, err := indexGroups(policy)
	if err != nil {
		return err
	}
	limits := groups.groups[groups.byPool[old.Pool]].ProfileLimits
	_, fromLimited := limits[old.SizeProfile]
	_, toLimited := limits[next.SizeProfile]
	if !fromLimited && !toLimited {
		return nil
	}
	_, ready, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return err
	}
	if !ready || !sqliteObservationsFresh(config, now) {
		return ErrGroupMembership
	}
	alloc, err := groupEditAllocations(tx, config)
	if err != nil {
		return err
	}
	if alloc.Pools[old.Pool].Runners != 0 {
		return ErrGroupMembership
	}
	return nil
}
