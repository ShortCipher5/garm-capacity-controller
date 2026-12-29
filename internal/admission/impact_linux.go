package admission

import (
	"context"
	"database/sql"
	"maps"
	"slices"
	"sort"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
)

// ImpactPin is the only simulation data retained with a committed document.
type ImpactPin struct {
	At     time.Time `json:"observed_at"`
	Until  time.Time `json:"valid_until"`
	Ledger string    `json:"ledger"`
	Input  string    `json:"input"`
	Result string    `json:"result"`
}
type ImpactJob struct {
	Key        string   `json:"key"`
	Repository string   `json:"repository"`
	Workflow   string   `json:"workflow"`
	Profile    string   `json:"profile"`
	Arrival    int64    `json:"arrival_seconds"`
	Setup      int64    `json:"setup_seconds"`
	Duration   int64    `json:"duration_seconds"`
	Status     string   `json:"status"`
	Lower      bool     `json:"lower_bound"`
	Routes     []string `json:"routes"`
}
type Scenario struct {
	Jobs    []ImpactJob       `json:"jobs,omitempty"`
	Mapping map[string]string `json:"profile_by_pool,omitempty"`
}
type ImpactTrace struct {
	Source   string      `json:"source"`
	Feed     time.Time   `json:"feed,omitzero"`
	Coverage string      `json:"coverage"`
	Omitted  int         `json:"omitted"`
	Jobs     []ImpactJob `json:"jobs"`
}
type Placement struct {
	Order      int    `json:"order,omitempty"`
	State      string `json:"state"`
	Constraint string `json:"constraint"`
	Host       string `json:"host,omitempty"`
	Pool       string `json:"pool,omitempty"`
	Profile    string `json:"profile,omitempty"`
	Group      string `json:"group,omitempty"`
	Wait       *int64 `json:"wait_seconds,omitempty"`
	Cost       *int64 `json:"cost_micros,omitempty"`
	Currency   string `json:"currency,omitempty"`
	Heavy      bool   `json:"heavy,omitempty"`
	Protected  bool   `json:"protected,omitempty"`
	Miss       bool   `json:"max_miss,omitempty"`
	Tail       bool   `json:"over_p95_target,omitempty"`
}
type ImpactRow struct {
	Key      string    `json:"key"`
	Repo     string    `json:"repository"`
	Lower    bool      `json:"lower_bound"`
	Current  Placement `json:"current"`
	Proposed Placement `json:"proposed"`
	Change   string    `json:"change"`
	Reverse  string    `json:"reverse"`
}
type ImpactStats struct {
	Counts    map[string]int `json:"outcomes"`
	Median    *int64         `json:"median_seconds,omitempty"`
	Tail      *int64         `json:"p95_seconds,omitempty"`
	Protected int            `json:"protected"`
	Miss      int            `json:"max_misses"`
	Over      int            `json:"over_p95_target"`
	Lower     int            `json:"lower_bounds"`
	Displaced int            `json:"displaced"`
	Cost      *int64         `json:"cost_micros,omitempty"`
	Currency  string         `json:"currency,omitempty"`
}
type Impact struct {
	Pin      ImpactPin              `json:"pin"`
	Source   string                 `json:"source"`
	Revision string                 `json:"revision"`
	Coverage string                 `json:"coverage"`
	Feed     time.Time              `json:"feed,omitzero"`
	Omitted  int                    `json:"omitted"`
	Charges  int                    `json:"retained_charges"`
	Rows     []ImpactRow            `json:"rows"`
	Current  map[string]ImpactStats `json:"current"`
	Proposed map[string]ImpactStats `json:"proposed"`
	First    string                 `json:"first_change,omitempty"`
}

func (v ForecastLedger) ImpactState() string {
	v.At = time.Time{}
	// Outstanding accounting joins several maps. Enumeration order carries
	// no meaning and must never invalidate an unchanged reviewed document.
	v.Charges = slices.Clone(v.Charges)
	slices.SortFunc(v.Charges, func(a, b OutstandingCharge) int {
		if a.ID == b.ID {
			return compareID(fleetHash(a), fleetHash(b))
		}
		return compareID(a.ID, b.ID)
	})
	return fleetHash(v)
}

func (d *FleetDiff) BindImpact(pin ImpactPin) {
	d.Impact = &pin
	d.Review = fleetHash([]any{"impact/v1", d.Review, pin})
}
func (s *SQLiteStore) checkImpact(ctx context.Context, tx *sql.Tx, pin ImpactPin) bool {
	now := s.now()
	if now.Before(pin.At) || !now.Before(pin.Until) || pin.Until.After(pin.At.Add(2*time.Minute)) || !nonZeroDigest(pin.Input) || !nonZeroDigest(pin.Result) {
		return false
	}
	var v ForecastLedger
	return s.effectiveForecastTx(ctx, tx, &v) == nil && v.ImpactState() == pin.Ledger
}

func (sc Scenario) Valid(v ForecastLedger, d FleetDocument) bool {
	if len(sc.Jobs) > 64 || len(sc.Mapping) > 128 {
		return false
	}
	for pool, name := range sc.Mapping {
		if v.Profiles[pool].Pool == "" || d.Profiles[name].Runners != 1 {
			return false
		}
	}
	seen := map[string]bool{}
	for _, j := range sc.Jobs {
		if !placementToken.MatchString(j.Key) || seen[j.Key] || !placementToken.MatchString(j.Repository) || !placementToken.MatchString(j.Workflow) || !placementToken.MatchString(j.Profile) || j.Arrival < 0 || j.Arrival > 7*86400 || j.Setup < 0 || j.Setup > 86400 || j.Duration <= 0 || j.Duration > 7*86400 || len(j.Routes) > 32 || !slices.Contains([]string{"ready", "cancelled", "censored", "unknown", "unserved"}, j.Status) {
			return false
		}
		seen[j.Key] = true
		for _, pool := range j.Routes {
			if v.Profiles[pool].Repository != j.Repository {
				return false
			}
		}
	}
	return true
}

type impactOption struct {
	route     FleetScopeRow
	target    QueueTarget
	estimate  PlacementEstimate
	preferred bool
}
type impactWork struct {
	options []impactOption
	first   string
}
type occupancy struct {
	end    int64
	charge OutstandingCharge
}
type ranked struct {
	index   int
	option  impactOption
	age     int64
	fit     float64
	rank    capacitybroker.ProjectionRank
	reserve bool
	lost    int
}

func (a ranked) better(b ranked, placement string) bool {
	if b.index < 0 {
		return true
	}
	if a.index != b.index {
		if a.rank.Precedes(b.rank) {
			return true
		}
		if b.rank.Precedes(a.rank) {
			return false
		}
		return a.index < b.index
	}
	x, y := a.option, b.option
	if x.preferred != y.preferred {
		return x.preferred
	}
	switch placement {
	case "lowest_cost":
		if *x.estimate.CostMicros != *y.estimate.CostMicros {
			return *x.estimate.CostMicros < *y.estimate.CostMicros
		}
	case "shortest_completion":
		if x.estimate.CompletionSeconds != y.estimate.CompletionSeconds {
			return x.estimate.CompletionSeconds < y.estimate.CompletionSeconds
		}
	case "best_fit":
		if a.fit != b.fit {
			return a.fit > b.fit
		}
	case "balanced":
		if a.fit != b.fit {
			return a.fit < b.fit
		}
	case PlacementPreserveSoleFits:
		if a.lost != b.lost {
			return a.lost < b.lost
		}
	case PlacementDefault, "":
		return false
	}
	return x.route.Host < y.route.Host || x.route.Host == y.route.Host && x.route.PoolID < y.route.PoolID
}

func (v ForecastLedger) impactOptions(d FleetDocument, jobs []ImpactJob) ([]impactWork, string, error) {
	g, e := indexGroups(v.Policy)
	if e != nil {
		return nil, "", e
	}
	byRepo := map[string]BrokerRepositoryPolicy{}
	pools := map[string]int64{}
	for _, r := range v.Policy.Repositories {
		byRepo[r.ID] = r
		for _, p := range r.Pools {
			pools[p.ID] = p.MaxRunners
		}
	}
	strategy := v.Policy.Placement
	work := make([]impactWork, len(jobs))
	for i, j := range jobs {
		if j.Status != "ready" {
			continue
		}
		repo := byRepo[j.Repository]
		for _, r := range v.Scopes.Scopes {
			p := v.Profiles[r.PoolID]
			if r.RepositoryID != j.Repository || p.SizeProfile != j.Profile || (!slices.Contains(j.Routes, r.PoolID) && !slices.Contains(j.Routes, r.Host+"\x00"+r.PoolID)) || r.Status != "placements_enabled" && r.Status != "capacity_unavailable" || r.BirthReceipt != "" {
				continue
			}
			r.GroupID = g.byPool[r.PoolID]
			if !g.hasHost(r.GroupID, r.Host) || repo.MaxRunners == 0 || pools[r.PoolID] == 0 {
				continue
			}
			r.Status = "placements_enabled"
			r.RepositoryLimit = repo.MaxRunners
			r.PoolLimit = pools[r.PoolID]
			r.SizeProfile = p.SizeProfile
			target, _ := v.Policy.Targets.Resolve(r.GroupID, r.RepositoryID, j.Workflow)
			x := impactOption{route: r, target: target, preferred: d.Workflows[j.Repository][j.Workflow] == r.PoolID}
			if model := v.Policy.Model; model != nil {
				for _, m := range model.Routes {
					if m.Pool == r.PoolID && m.Host == r.Host && m.Profile == p.SizeProfile && m.ValidUntil > v.At.Unix() {
						x.estimate = m
						break
					}
				}
			}
			if strategy == "lowest_cost" && x.estimate.CostMicros == nil || strategy == "shortest_completion" && x.estimate.CompletionSeconds <= 0 {
				strategy = PlacementDefault
			}
			work[i].options = append(work[i].options, x)
		}
	}
	return work, strategy, nil
}
func (v ForecastLedger) model(ctx context.Context, d FleetDocument, jobs []ImpactJob, mapping map[string]string) ([]Placement, error) {
	v.Config.Hosts = maps.Clone(v.Config.Hosts)
	for id, b := range d.Servers {
		h := v.Config.Hosts[id]
		h.Budget = b
		v.Config.Hosts[id] = h
	}
	v.Profiles = maps.Clone(v.Profiles)
	for id, name := range mapping {
		p := v.Profiles[id]
		p.SizeProfile = name
		p.Resources = d.Profiles[name]
		v.Profiles[id] = p
	}
	work, strategy, err := v.impactOptions(d, jobs)
	if err != nil {
		return nil, err
	}
	result := make([]Placement, len(jobs))
	for i, j := range jobs {
		if j.Status != "ready" {
			result[i] = Placement{State: j.Status, Constraint: "observation"}
			continue
		}
		if !v.Ready {
			result[i] = Placement{State: "unknown", Constraint: "inventory or writer hold"}
			continue
		}
		if len(work[i].options) == 0 {
			result[i] = Placement{State: "ineligible", Constraint: "profile, route, membership or cap"}
		}
	}
	var active []occupancy
	var now int64
	checks, order := 0, 0

	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		next := int64(1 << 62)
		charges := slices.Clone(v.Charges)
		kept := active[:0]
		for _, x := range active {
			if x.end > now {
				kept = append(kept, x)
				charges = append(charges, x.charge)
				next = min(next, x.end)
			}
		}
		active = kept
		used := map[string]Resources{}
		ranking := v.ProjectionUsage(charges)
		for _, c := range charges {
			r := used[c.Host]
			accumulate(&r, c.Size)
			used[c.Host] = r
		}
		best := ranked{index: -1}
		for i, j := range jobs {
			if result[i].State != "" {
				continue
			}
			if now < j.Arrival {
				next = min(next, j.Arrival)
				continue
			}
			for _, o := range work[i].options {
				checks++
				if checks > 50000 || ctx.Err() != nil {
					return nil, ErrDenied
				}
				r := o.route
				p := v.Profiles[r.PoolID]
				if reason := v.ForecastConstraint(r, charges); reason != "" {
					if work[i].first == "" {
						work[i].first = reason
					}
					continue
				}
				h := v.Config.Hosts[r.Host]
				u := used[r.Host]
				accumulate(&u, p.Resources)
				fit := max(float64(u.CPU)/float64(max(1, h.Budget.CPU)), float64(u.RAM)/float64(max(1, h.Budget.RAM)))
				if h.Budget.Disk > 0 {
					fit = max(fit, float64(u.Disk)/float64(h.Budget.Disk))
				}
				a := ranked{index: i, option: o, age: now - j.Arrival, fit: fit}
				a.rank = ranking.Rank(r, j.Workflow, time.Duration(a.age)*time.Second)
				if q := v.Policy.Targets; q != nil && q.Promote {
					_, a.reserve = o.target.Score(time.Duration(a.age)*time.Second, r.PoolID)
				}
				if strategy == PlacementPreserveSoleFits {
					for k, w := range work {
						if k != i && jobs[k].Arrival <= now && result[k].State == "" && len(w.options) == 1 && w.options[0].route.Host == r.Host {
							a.lost++
						}
					}
				}
				if a.better(best, strategy) {
					best = a
				}
			}
		}
		if best.index < 0 {
			if next == 1<<62 {
				break
			}
			now = next
			continue
		}
		i, o := best.index, best.option
		r, j := o.route, jobs[i]
		p := v.Profiles[r.PoolID]
		wait := best.age + j.Setup
		constraint := work[i].first
		if constraint == "" {
			constraint = "rank or preference"
		}
		order++
		x := Placement{Order: order, State: "served", Constraint: constraint, Host: r.Host, Pool: r.PoolID, Profile: p.SizeProfile, Group: r.GroupID, Wait: &wait, Heavy: heavyCharge(v.Config.Hosts[r.Host], p.Resources) > 0, Protected: best.reserve || ranking.aging && best.age >= 1800, Cost: o.estimate.CostMicros, Miss: o.target.Max > 0 && wait > o.target.Max, Tail: o.target.P95 > 0 && wait > o.target.P95}
		if x.Cost != nil {
			x.Currency = v.Policy.Model.Currency
		}
		result[i] = x
		active = append(active, occupancy{now + j.Duration + j.Setup, OutstandingCharge{Pool: r.PoolID, Host: r.Host, Size: p.Resources}})
	}
	for i, x := range result {
		if x.State == "" {
			result[i] = Placement{State: "unserved", Constraint: work[i].first}
		}
	}
	return result, nil
}

func difference(a, b Placement) string {
	if a.State == "served" && b.State != "served" && a.Heavy {
		return "stranded heavy"
	}
	if b.State == "ineligible" && a.State != "ineligible" {
		return "newly ineligible"
	}
	if a.State == "served" && b.State != "served" {
		return "displaced"
	}
	if b.State == "served" && a.State != "served" {
		return "newly served"
	}
	if a.Wait != nil && b.Wait != nil {
		if *a.Wait < *b.Wait {
			return "longer"
		}
		if *a.Wait > *b.Wait {
			return "shorter"
		}
	}
	if fleetHash(a) != fleetHash(b) {
		return "changed"
	}
	return "unchanged"
}
func summarize(rows []ImpactRow, reverse bool) map[string]ImpactStats {
	stats := map[string]ImpactStats{}
	waits := map[string][]int64{}
	for _, row := range rows {
		x, y := row.Current, row.Proposed
		if !reverse {
			x, y = y, x
		}
		k := row.Repo
		s := stats[k]
		if s.Counts == nil {
			s.Counts = map[string]int{}
		}
		s.Counts[x.State]++
		if row.Lower {
			s.Lower++
		}
		if x.Protected {
			s.Protected++
		}
		if x.Miss {
			s.Miss++
		}
		if x.Tail {
			s.Over++
		}
		if y.Wait != nil && (x.Wait == nil || *x.Wait > *y.Wait) {
			s.Displaced++
		}
		if x.Wait != nil {
			if !row.Lower {
				waits[k] = append(waits[k], *x.Wait)
			}
			if s.Counts["served"] == 1 {
				s.Cost = new(int64)
				s.Currency = x.Currency
			}
			if x.Cost == nil {
				s.Cost = nil
				s.Currency = ""
			} else if s.Cost != nil {
				*s.Cost += *x.Cost
			}
		}
		stats[k] = s
	}
	for k, w := range waits {
		sort.Slice(w, func(i, j int) bool { return w[i] < w[j] })
		s := stats[k]
		s.Median = &w[(len(w)-1)/2]
		s.Tail = &w[(95*len(w)-1)/100]
		stats[k] = s
	}
	return stats
}

// CompareImpact has no store or provider. Both passes start with exactly the
// same charged resources. Only detached replay jobs can finish in the model.
func (v ForecastLedger) CompareImpact(ctx context.Context, rev string, t ImpactTrace, before, after FleetDocument, mapping map[string]string, until time.Time) (Impact, error) {
	var out Impact
	if len(t.Jobs) > 64 || len(v.Charges) > 10000 || len(v.Scopes.Scopes) > 2048 {
		return out, ErrDenied
	}
	pin := ImpactPin{At: v.At, Until: until, Ledger: v.ImpactState()}
	pin.Input = fleetHash([]any{"impact/v1", rev, pin.Ledger, t, before, v.At})
	out = Impact{Revision: rev, Source: t.Source, Coverage: t.Coverage, Feed: t.Feed, Omitted: t.Omitted, Charges: len(v.Charges), Rows: []ImpactRow{}}
	a, e := v.model(ctx, before, t.Jobs, nil)
	if e != nil {
		return Impact{}, e
	}
	if fleetHash(after.Policy) != fleetHash(before.Policy) {
		v.Policy = after.Policy
	}
	b, e := v.model(ctx, after, t.Jobs, mapping)
	if e != nil {
		return Impact{}, e
	}
	first := len(t.Jobs) + 1
	for i, j := range t.Jobs {
		row := ImpactRow{j.Key, j.Repository, j.Lower, a[i], b[i], difference(a[i], b[i]), difference(b[i], a[i])}
		if row.Change != "unchanged" {
			if out.First == "" {
				out.First = j.Key
			}
			for _, n := range []int{a[i].Order, b[i].Order} {
				if n > 0 && n < first {
					first = n
					out.First = j.Key
				}
			}
		}
		out.Rows = append(out.Rows, row)
	}
	out.Current = summarize(out.Rows, true)
	out.Proposed = summarize(out.Rows, false)
	pin.Result = fleetHash([]any{out, after, mapping})
	out.Pin = pin
	return out, nil
}

// ProjectionUsage captures charged resources at one scheduling event. Both
// reports and policy review use this view, never future completion guesses.
func (v ForecastLedger) ProjectionUsage(charges []OutstandingCharge) projectionUsage {
	u := projectionUsage{policy: v.Policy, global: projectionResources(v.Config.Global), groups: map[string]capacitybroker.GroupRanking{}, repos: map[string]capacitybroker.Repository{}, used: map[string]Resources{}}
	g, err := indexGroups(v.Policy)
	if err != nil {
		return u
	} // ForecastConstraint rejects invalid groups.
	u.aging = v.Policy.Sharing != nil
	for _, r := range v.Policy.Repositories {
		u.repos[r.ID] = capacitybroker.Repository{Priority: r.Priority, Weight: r.Weight}
		u.aging = u.aging || r.Priority > 0
	}
	for _, r := range v.Policy.Groups {
		if r.ParentID != "" {
			continue
		}
		u.groups[r.ID] = capacitybroker.GroupRanking{Weight: r.Weight, Priority: r.Priority}
		u.weighted = u.weighted || r.Weight > 0
		u.aging = u.aging || r.Priority > 0
	}
	if t := v.Policy.Targets; t != nil && t.Promote && len(t.Rules) > 0 {
		u.aging = true
	}
	for _, c := range charges {
		id := v.Profiles[c.Pool].Repository
		r := u.used[id]
		accumulate(&r, c.Size)
		u.used[id] = r
		group := g.byPool[c.Pool]
		gr := u.groups[group]
		for i, n := range projectionResources(c.Size) {
			gr.Charged[i] += n
		}
		u.groups[group] = gr
	}
	return u
}
func projectionResources(r Resources) capacitybroker.Resources {
	return capacitybroker.Resources{r.CPU, r.RAM, r.Disk, r.Runners}
}

type projectionUsage struct {
	policy          BrokerPolicy
	global          capacitybroker.Resources
	groups          map[string]capacitybroker.GroupRanking
	repos           map[string]capacitybroker.Repository
	used            map[string]Resources
	aging, weighted bool
}

func (u projectionUsage) Rank(r FleetScopeRow, workflow string, age time.Duration) capacitybroker.ProjectionRank {
	var service capacitybroker.ServiceRank
	if q := u.policy.Targets; q != nil && q.Promote {
		t, _ := q.Resolve(r.GroupID, r.RepositoryID, workflow)
		service.Priority, service.Reserved = t.Score(age, r.PoolID)
	}
	used := u.used[r.RepositoryID]
	preference := 0
	if c := u.policy.Sharing; c != nil {
		if x, ok := c.Shares[r.RepositoryID]; ok {
			switch {
			case used.Runners < x.Protected:
				preference = 100
			case used.Runners < x.Normal:
				preference = 1
			default:
				preference = -1
			}
		}
	}
	return capacitybroker.RankProjection(u.groups[r.GroupID], u.repos[r.RepositoryID], projectionResources(used), u.global, service, age, u.aging, u.weighted, preference)
}
