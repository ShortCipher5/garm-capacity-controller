package admission

// RouteLimit is one independently binding condition. Counts and ceilings
// refer to the same snapshot. A zero optional disk budget is unbounded.
type RouteLimit struct {
	Name  string `json:"name"`
	Used  int64  `json:"used"`
	Need  int64  `json:"need"`
	Limit int64  `json:"ceiling"`
	Fixed bool   `json:"no_fit"`
}

func (v ForecastLedger) RouteLimits(route FleetScopeRow) ([]RouteLimit, bool) {
	p, ok := v.Profiles[route.PoolID]
	groups, e := indexGroups(v.Policy)
	if !ok || e != nil || !v.Ready || p.Repository != route.RepositoryID || p.SizeProfile != route.SizeProfile {
		return nil, false
	}
	a := Allocations{Hosts: map[string]Resources{}, Pools: map[string]Resources{}}
	var repo, lane int64
	profiles := map[string]int64{}
	for _, c := range v.Charges {
		if c.Pool == "" {
			used := a.Hosts[c.Host]
			if !accumulate(&used, c.Size) || !accumulate(&a.Global, c.Size) {
				return nil, false
			}
			a.Hosts[c.Host] = used
			continue
		}
		if !a.addPoolCharge(v.Config, c.Host, c.Pool, c.Size) {
			return nil, false
		}
		if c.Size.Runners == 0 {
			continue
		}
		owner, known := v.Profiles[c.Pool]
		if !known {
			return nil, false
		}
		if owner.Repository == p.Repository {
			repo += c.Size.Runners
		}
		if c.Pool == route.PoolID || !v.Concurrent && c.Host == route.Host {
			lane += c.Size.Runners
		}
		if owner.SizeProfile == p.SizeProfile {
			profiles[groups.byPool[c.Pool]] += c.Size.Runners
			profiles[groups.subdivision[c.Pool]] += c.Size.Runners
		}
	}
	size := p.Resources
	var out []RouteLimit
	add := func(name string, used, need, max int64) {
		if need > max-used {
			out = append(out, RouteLimit{name, used, need, max, need > max})
		}
	}
	budget := func(name string, u, b Resources) {
		add(name+" CPU (mCPU)", u.CPU, size.CPU, b.CPU)
		add(name+" memory (MiB)", u.RAM, size.RAM, b.RAM)
		if b.Disk > 0 {
			add(name+" disk (MiB)", u.Disk, size.Disk, b.Disk)
		}
		add(name+" slots", u.Runners, size.Runners, b.Runners)
	}
	add("Repository cap", repo, 1, route.RepositoryLimit)
	add("Pool cap", a.Pools[route.PoolID].Runners, 1, route.PoolLimit)
	for i, id := range []string{groups.byPool[route.PoolID], groups.subdivision[route.PoolID]} {
		if id == "" {
			continue
		}
		g := groups.groups[id]
		used, ok := groups.charged(id, a)
		if !ok {
			return nil, false
		}
		name := []string{"Group", "Subdivision"}[i]
		budget(name, used, g.Limit)
		if n, ok := g.ProfileLimits[p.SizeProfile]; ok {
			add(name+" size cap", profiles[id], 1, n)
		}
	}
	h := v.Config.Hosts[route.Host]
	if !a.fitsHeavy(route.Host, h, size) {
		add("Heavy runners", a.Heavy[route.Host], 1, h.FairUse.HeavyMax)
	}
	budget("Server", a.Hosts[route.Host], h.Budget)
	budget("Fleet", a.Global, v.Config.Global)
	budget("Pool", a.Pools[route.PoolID], v.Config.Pools[route.PoolID].Budget)
	add("Occupied lane", lane, 1, 1)
	return out, true
}
