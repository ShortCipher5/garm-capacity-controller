package adminview

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// Prices are operator estimates in hundredths of one currency unit.
type PlanningConfig struct {
	Currency       string           `json:"currency"`
	Monthly        map[string]int64 `json:"monthly_cents"`
	Extra          int64            `json:"addition_cents"`
	Budget         int64            `json:"budget_cents"`
	Expires        time.Time        `json:"valid_until"`
	Copy           string           `json:"duplicate_host"`
	Remove         string           `json:"withdraw_host"`
	Outage         string           `json:"maintenance_host"`
	Target         int64            `json:"target_seconds"`
	Representative bool             `json:"representative_demand"`
}

func (c *PlanningConfig) valid() bool {
	if c == nil {
		return true
	}
	if c.Target <= 0 || c.Target > 86400 || c.Outage == c.Remove || c.Outage == "" || c.Copy == "" || c.Remove == "" || len(c.Monthly) > 128 || len(c.Copy) > 256 || len(c.Remove) > 256 || len(c.Outage) > 256 || c.Extra < 0 || c.Extra > 1e10 || c.Budget < 0 || c.Budget > 1e12 || c.Currency != "" && !regexp.MustCompile("^[A-Z]{3}$").MatchString(c.Currency) {
		return false
	}
	for id, n := range c.Monthly {
		if id == "" || len(id) > 256 || n < 0 || n > 1e10 {
			return false
		}
	}
	return true
}

type planningArrival struct {
	Key      attemptID
	Queued   time.Time
	Started  string
	Runner   string
	Revision string
}
type investmentBook struct {
	Arrivals []planningArrival  `json:"arrivals,omitempty"`
	Site     string             `json:"site"`
	Reports  []investmentReport `json:"reports"`
}

// Every scenario replays the same population. LowerBounds is a subset
// of Modeled. Omission reasons are disjoint and contain no identities.
type replayPopulation struct {
	Considered  int            `json:"considered"`
	Modeled     int            `json:"modeled"`
	LowerBounds int            `json:"lower_bounds"`
	Omitted     map[string]int `json:"omitted"`
}

type investmentReport struct {
	Population       *replayPopulation  `json:"population,omitempty"`
	Ledger           string             `json:"ledger,omitempty"`
	At               time.Time          `json:"at"`
	Feed             time.Time          `json:"feed,omitzero"`
	Policy           int64              `json:"policy_revision"`
	Inputs           PlanningConfig     `json:"inputs"`
	Demand           string             `json:"demand_digest"`
	Jobs             int                `json:"jobs"`
	Days             int                `json:"days"`
	ObservedLateDays int                `json:"observed_late_days"`
	Waiting          int                `json:"waiting"`
	Missing          int                `json:"missing"`
	Gaps             []string           `json:"gaps"`
	Scenarios        []investmentResult `json:"scenarios"`
	Cost             *investmentCost    `json:"cost,omitempty"`
	Decision         string             `json:"decision"`
}
type investmentResult struct {
	Population   *replayPopulation `json:"population,omitempty"`
	Name         string            `json:"name"`
	Monthly      *int64            `json:"monthly_cents,omitempty"`
	High         *int64            `json:"plus_20_percent_cents,omitempty"`
	Low          *int64            `json:"minus_20_percent_cents,omitempty"`
	Late         int               `json:"late"`
	Unserved     int               `json:"unserved"`
	LateDays     int               `json:"late_days"`
	OutageMisses int               `json:"maintenance_misses"`
	SlowMisses   int               `json:"slower_misses"`
	Reserve      int64             `json:"minimum_free_slots"`
	Changes      int               `json:"resized"`
	Tails        map[string]int64  `json:"p95_seconds"`
}
type investmentCost struct {
	Monthly   int64                    `json:"monthly_cents"`
	Idle      int64                    `json:"idle_monthly_cents"`
	Held      int64                    `json:"held_monthly_cents"`
	Other     int64                    `json:"other_monthly_cents"`
	Window    int64                    `json:"window_cents"`
	Remainder int64                    `json:"unattributed_cents"`
	Workflows map[string]executionCost `json:"workflows"`
}
type executionCost struct {
	Useful     int64 `json:"first_success_cents"`
	Retry      int64 `json:"retry_cents"`
	Failure    int64 `json:"failure_cents"`
	Executions int   `json:"executions"`
}
type replayWork struct {
	Key                    attemptID
	Arrival                time.Time
	Setup, Runtime, Retire time.Duration
	Host, Pool, Profile    string
	Size                   admission.Resources
	Routes, Smaller        []admission.FleetScopeRow
}

const investmentFile = "planning.v1.json"
const extraHost = "proposed-duplicate"

func (w *reportWorker) loadInvestments(site string) (investmentBook, error) {
	b := investmentBook{Site: site}
	path := filepath.Join(w.config.Directory, investmentFile)
	if _, e := os.Lstat(path); errors.Is(e, os.ErrNotExist) {
		return b, nil
	}
	raw, e := securefiles.Read(path, 1<<20)
	if e != nil || json.Unmarshal(raw, &b) != nil || b.Site != site || len(b.Arrivals) > 128 || len(b.Reports) > 8 {
		return investmentBook{}, ErrConfiguration
	}
	var at time.Time
	for _, r := range b.Reports {
		if !r.At.After(at) || r.At.After(time.Now()) || !r.Inputs.valid() {
			return investmentBook{}, ErrConfiguration
		}
		at = r.At
	}
	return b, nil
}
func investmentDigest(data any) string {
	raw, _ := json.Marshal(data)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
func pricing(v admission.ForecastLedger, c PlanningConfig) *investmentCost {
	if c.Currency == "" || !c.Expires.After(v.At) || len(c.Monthly) != len(v.Config.Hosts) {
		return nil
	}
	x := &investmentCost{Workflows: map[string]executionCost{}}
	for host, h := range v.Config.Hosts {
		price := c.Monthly[host]
		slots := h.Budget.Runners
		if price <= 0 || slots <= 0 {
			return nil
		}
		x.Monthly += price
		var busy, held, idle int64
		for _, r := range v.Charges {
			if r.Host != host {
				continue
			}
			switch {
			case r.State == "idle":
				idle += r.Size.Runners
			case r.State == "failed" || r.State == "unknown" || r.State == "orphan" || r.Condition == "conflict" || r.Condition == "missing" || r.Condition == "retiring":
				held += r.Size.Runners
			default:
				busy += r.Size.Runners
			}
		}
		if busy+held+idle > slots {
			return nil
		}
		x.Held += price * held / slots
		if h.Mode == "enabled" && h.Healthy {
			x.Idle += price * (slots - busy - held) / slots
		}
	}
	x.Other = x.Monthly - x.Idle - x.Held
	x.Window = x.Monthly * 7 / 30
	x.Remainder = x.Window
	return x
}
func (x *investmentCost) add(c PlanningConfig, v admission.ForecastLedger, j ciRecordedJob, d time.Duration) bool {
	slots := v.Config.Hosts[j.Server].Budget.Runners
	if slots <= 0 || c.Monthly[j.Server] <= 0 {
		return false
	}
	n := int64(float64(c.Monthly[j.Server]) * d.Hours() / 720 / float64(slots))
	if n > x.Remainder {
		return false
	}
	key := j.Source + "/" + j.Repository + "/" + j.Workflow
	row := x.Workflows[key]
	row.Executions++
	switch {
	case j.Conclusion != cihealth.ConclusionSuccess:
		row.Failure += n
	case j.Attempt != "1":
		row.Retry += n
	default:
		row.Useful += n
	}
	x.Workflows[key] = row
	x.Remainder -= n
	return true
}

func canModelSmaller(j ciRecordedJob, current, target admission.Resources) bool {
	u := j.AllocationUsage
	if u == nil || u.CPU == nil || u.RAM == nil || u.Disk.Used == nil || u.Samples < 3 || j.Conclusion != cihealth.ConclusionSuccess || current == target || target.CPU > current.CPU || target.RAM > current.RAM || target.Disk > current.Disk {
		return false
	}
	for _, p := range []struct {
		s     string
		n     int64
		scale float64
	}{{u.CPU.PeakMilliCPU, target.CPU, 1}, {u.RAM.SamplePeakBytes, target.RAM, 1048576}, {u.Disk.Used.SamplePeakBytes, target.Disk, 1048576}} {
		peak, e := strconv.ParseUint(p.s, 10, 64)
		if e != nil || float64(peak)+1 > 0.8*float64(p.n)*p.scale {
			return false
		}
	}
	return true
}
func (h *Handler) investmentJobs(ctx context.Context, r *investmentReport, v admission.ForecastLedger, f reportTiming) []replayWork {
	population := &replayPopulation{Omitted: map[string]int{}}
	r.Population = population
	omit := func(reason string) {
		population.Omitted[reason]++
		r.Missing++
	}
	counts := map[attemptID]int{}
	for _, j := range f.Recorded.Jobs {
		counts[recordedID(j)]++
	}
	days, late := map[string]bool{}, map[string]bool{}
	var jobs []replayWork
	for _, a := range f.View.Attempts {
		for _, j := range a.Jobs {
			if j.Status == "queued" {
				r.Waiting++
			}
		}
	}
	for _, j := range f.Recorded.Jobs {
		if ctx.Err() != nil {
			return nil
		}
		key := recordedID(j)
		start, _ := time.Parse(time.RFC3339Nano, j.StartedAt)
		end, _ := time.Parse(time.RFC3339Nano, j.CompletedAt)
		queued, reserved, released := j.Timeline["queued_at"], j.Timeline["lane_reserved"], j.Timeline["released"]
		if !start.IsZero() && start.Before(v.At.Add(-7*24*time.Hour)) {
			continue
		}
		population.Considered++
		switch {
		case counts[key] > 1:
			omit("duplicate_identity")
			continue
		case start.IsZero() || !end.After(start) || j.Conclusion == "":
			omit("execution")
			continue
		case reserved.IsZero() || reserved.After(start):
			omit("reservation")
			continue
		case released.Before(end) || released.After(v.At):
			omit("retirement")
			continue
		}
		if r.Cost != nil && !r.Cost.add(r.Inputs, v, j, end.Sub(start)) {
			r.Cost = nil
		}
		lowerBound := queued.IsZero()
		if lowerBound {
			queued = j.Timeline["first_queued_observed_at"]
		}
		if queued.IsZero() || queued.After(reserved) || queued.Before(v.At.Add(-7*24*time.Hour)) {
			omit("arrival")
			continue
		}
		x := replayWork{Key: key, Arrival: queued, Setup: start.Sub(reserved), Runtime: end.Sub(start), Retire: released.Sub(end), Host: j.Server, Profile: j.Profile}
		for _, sc := range v.Scopes.Scopes {
			p := v.Profiles[sc.PoolID]
			if j.Server == sc.Host && sc.GroupID == j.GroupID && p.SizeProfile == j.Profile && ciInt(p.Sequence) == j.Revision && ciInt(p.Resources.CPU) == j.CPU && ciInt(p.Resources.RAM) == j.RAM && ciInt(p.Resources.Disk) == j.Disk {
				x.Pool, x.Size = sc.PoolID, p.Resources
			}
		}
		if x.Pool == "" || h.forecastRoute == nil {
			omit("profile_or_route")
			continue
		}
		for _, sc := range v.Scopes.Scopes {
			p := v.Profiles[sc.PoolID]
			if sc.GroupID != j.GroupID || sc.Status != "placements_enabled" || p.Repository != v.Profiles[x.Pool].Repository || !h.forecastRoute(j.Source, j.Repository, j.Workflow, sc) {
				continue
			}
			if p.Resources == x.Size && sc.SizeProfile == x.Profile {
				x.Routes = append(x.Routes, sc)
			}
			if canModelSmaller(j, x.Size, p.Resources) {
				x.Smaller = append(x.Smaller, sc)
			}
		}
		if len(x.Routes) == 0 {
			omit("no_eligible_route")
			continue
		}
		if lowerBound {
			population.LowerBounds++
			r.Missing++
		}
		day := queued.UTC().Format(time.DateOnly)
		days[day] = true
		if waitSeconds(start.Sub(queued)) > r.Inputs.Target {
			late[day] = true
		}
		jobs = append(jobs, x)
	}
	sort.SliceStable(jobs, func(i, j int) bool {
		if jobs[i].Arrival.Equal(jobs[j].Arrival) {
			return investmentDigest(jobs[i].Key) < investmentDigest(jobs[j].Key)
		}
		return jobs[i].Arrival.Before(jobs[j].Arrival)
	})
	r.Jobs, r.Days, r.ObservedLateDays = len(jobs), len(days), len(late)
	population.Modeled = len(jobs)
	if r.Missing > 0 {
		r.Decision = "Defer ranking. Missing or approximate evidence may hide demand on the busiest routes. Costs describe the configured fleet."
	}
	r.Demand = investmentDigest(jobs)
	return jobs
}

// Duplicate physical capacity and templates on detached maps. Keep the
// original fleet, group and repository ceilings unchanged.
func duplicateTemplate(v admission.ForecastLedger, source string) (admission.ForecastLedger, map[string]admission.FleetScopeRow) {
	out := v
	out.Config.Hosts = maps.Clone(v.Config.Hosts)
	out.Config.Hosts[extraHost] = v.Config.Hosts[source]
	out.Config.Pools = maps.Clone(v.Config.Pools)
	out.Profiles = maps.Clone(v.Profiles)
	out.Fair = maps.Clone(v.Fair)
	out.Fair[extraHost] = v.Fair[source]
	out.Policy.Repositories = slices.Clone(v.Policy.Repositories)
	out.Policy.Groups = slices.Clone(v.Policy.Groups)
	copied := map[string]admission.FleetScopeRow{}
	for _, sc := range v.Scopes.Scopes {
		if sc.Host != source || sc.Status != "placements_enabled" {
			continue
		}
		id := sc.PoolID
		hash := investmentDigest([]string{"planning", id})
		clone := hash[:8] + "-" + hash[8:12] + "-" + hash[12:16] + "-" + hash[16:20] + "-" + hash[20:32]
		sc.Host, sc.PoolID = extraHost, clone
		copied[id] = sc
		p := v.Profiles[id]
		p.Pool = clone
		out.Profiles[clone] = p
		pool := v.Config.Pools[id]
		pool.Hosts = []string{extraHost}
		out.Config.Pools[clone] = pool
		for i, repo := range out.Policy.Repositories {
			if repo.ID != sc.RepositoryID {
				continue
			}
			for _, item := range repo.Pools {
				if item.ID == id {
					item.ID = clone
					out.Policy.Repositories[i].Pools = append(slices.Clone(repo.Pools), item)
					break
				}
			}
		}
		for i, g := range out.Policy.Groups {
			if !slices.Contains(g.Hosts, source) {
				continue
			}
			if !slices.Contains(g.Hosts, extraHost) {
				g.Hosts = append(slices.Clone(g.Hosts), extraHost)
			}
			if slices.Contains(g.Pools, id) {
				g.Pools = append(slices.Clone(g.Pools), clone)
			}
			out.Policy.Groups[i] = g
		}
	}
	return out, copied
}

// Replay one fixed trace in arrival order. No estimated release is carried
// outside this projection. Unresolved real charges remain throughout.
func replayInvestment(ctx context.Context, v admission.ForecastLedger, c PlanningConfig, jobs []replayWork, name string, outage, slow bool) investmentResult {
	return traceInvestment(ctx, v, c, jobs, name, outage, slow, nil)
}

func traceInvestment(ctx context.Context, v admission.ForecastLedger, c PlanningConfig, jobs []replayWork, name string, outage, slow bool, trace projectionTrace) investmentResult {
	res := investmentResult{Name: name, Tails: map[string]int64{}}
	copied := map[string]admission.FleetScopeRow{}
	if name == "add" {
		v, copied = duplicateTemplate(v, c.Copy)
	}
	down := func(id string) bool { return outage && id == c.Outage || name == "remove" && id == c.Remove }
	var slots int64
	for id, h := range v.Config.Hosts {
		if !down(id) && h.Mode == "enabled" && h.Healthy {
			slots += h.Budget.Runners
		}
	}
	slots = min(slots, v.Config.Global.Runners)
	var active []struct {
		charge admission.OutstandingCharge
		end    time.Time
	}
	for _, q := range v.Charges {
		slots -= q.Size.Runners
	}
	res.Reserve = max(0, slots)
	waits := map[string][]int64{}
	days := map[string]bool{}
	now := time.Time{}
	pending := slices.Clone(jobs)
	for len(pending) > 0 {
		if ctx.Err() != nil {
			return res
		}
		if pending[0].Arrival.After(now) {
			now = pending[0].Arrival
		}
		charges := slices.Clone(v.Charges)
		next := time.Time{}
		live := active[:0]
		for _, q := range active {
			if !q.end.After(now) {
				continue
			}
			live = append(live, q)
			charges = append(charges, q.charge)
			if next.IsZero() || q.end.Before(next) {
				next = q.end
			}
		}
		active = live

		waiting := pending[:0]
		for _, j := range pending {
			if ctx.Err() != nil {
				return res
			}
			if j.Arrival.After(now) {
				if next.IsZero() || j.Arrival.Before(next) {
					next = j.Arrival
				}
				waiting = append(waiting, j)
				continue
			}
			routes := slices.Clone(j.Routes)
			if name == "smaller" {
				routes = append(slices.Clone(j.Smaller), routes...)
			}
			for _, sc := range j.Routes {
				if extra, ok := copied[sc.PoolID]; ok {
					routes = append(routes, extra)
				}
			}
			if name != "spread" && name != "smaller" {
				sort.SliceStable(routes, func(a, b int) bool { return routes[a].PoolID == j.Pool && routes[b].PoolID != j.Pool })
			}
			if name == "spread" {
				load := map[string]int{}
				for _, q := range charges {
					load[q.Host] += int(q.Size.Runners)
				}
				sort.SliceStable(routes, func(a, b int) bool { return load[routes[a].Host] < load[routes[b].Host] })
			}
			chosen := admission.FleetScopeRow{}
			for _, sc := range routes {
				if down(sc.Host) {
					continue
				}
				reason := v.ForecastConstraint(sc, charges)
				trace.block(j.Key, reason)
				if reason == "" {
					chosen = sc
					break
				}
			}
			if chosen.PoolID == "" && !next.IsZero() {
				waiting = append(waiting, j)
				continue
			}
			late := false
			if chosen.PoolID == "" {
				res.Unserved++
				late = true
			} else {
				size := v.Profiles[chosen.PoolID].Resources
				if size != j.Size {
					res.Changes++
				}
				runtime := j.Runtime
				if slow {
					runtime += runtime / 5
				}
				start := now.Add(j.Setup)
				end := start.Add(runtime + j.Retire)
				trace.place(j.Key, chosen.PoolID, start.Sub(j.Arrival), end.Sub(j.Arrival))
				active = append(active, struct {
					charge admission.OutstandingCharge
					end    time.Time
				}{admission.OutstandingCharge{Host: chosen.Host, Pool: chosen.PoolID, Size: size}, end})
				charges = append(charges, active[len(active)-1].charge)
				if next.IsZero() || end.Before(next) {
					next = end
				}
				res.Reserve = min(res.Reserve, max(0, slots-int64(len(active))))
				wait := waitSeconds(start.Sub(j.Arrival))
				repo := j.Key.Source + "/" + j.Key.Repo
				waits[repo] = append(waits[repo], wait)
				if wait > c.Target {
					res.Late++
					late = true
				}
			}
			if late {
				days[j.Arrival.UTC().Format(time.DateOnly)] = true
			}
		}
		pending = waiting
		now = next
	}
	res.LateDays = len(days)
	for repo, times := range waits {
		slices.Sort(times)
		res.Tails[repo] = times[(95*len(times)-1)/100]
	}
	return res
}

func (h *Handler) investment(ctx context.Context, feed reportTiming, c PlanningConfig) (investmentReport, error) {
	v, e := h.store.ReadForecastLedger(ctx)
	if e != nil {
		return investmentReport{}, e
	}
	r := investmentReport{Ledger: v.ImpactState(), At: v.At, Feed: feed.At, Inputs: c, Policy: v.Policy.Revision, Decision: "Defer purchasing until evidence gaps are resolved."}
	gap := func(reason string) { r.Gaps = append(r.Gaps, reason) }
	if !v.Ready || len(v.Charges) > 256 || len(v.Config.Hosts) > 64 || len(v.Scopes.Scopes) > 64 {
		gap("Inventory unavailable or replay bounds exceeded")
		return r, nil
	}
	if _, collision := v.Config.Hosts[extraHost]; collision || v.Config.Hosts[c.Copy].Mode != "enabled" || v.Config.Hosts[c.Remove].Mode != "enabled" || v.Config.Hosts[c.Outage].Mode != "enabled" {
		gap("Scenario hosts must be distinct from the proposed ID and currently enabled")
		return r, nil
	}
	if !c.Representative {
		gap("Operator has not confirmed representative demand")
	}
	if feed.At.IsZero() || !feed.Recorded.Expires.After(v.At) || feed.Coverage != "observed_subset" || feed.Recorded.Limited {
		gap("Expired, absent or partial demand history")
	}
	r.Cost = pricing(v, c)
	jobs := h.investmentJobs(ctx, &r, v, feed)
	if r.Cost == nil || c.Budget == 0 || c.Extra == 0 {
		gap("Missing or expired prices, budget or attribution")
	}
	if r.Missing > 0 || r.Waiting > 0 {
		gap("Incomplete timelines or outstanding queued work")
	}
	if r.Days < 5 || len(jobs) < 30 {
		gap("Fewer than 30 completions or five distinct days in seven")
	}
	if len(jobs) == 0 {
		return r, ctx.Err()
	}
	if len(v.Charges) > 0 {
		for _, q := range v.Charges {
			if q.Size.Runners > 0 {
				gap("Current reservations are held throughout the replay")
				break
			}
		}
	}
	best := int64(math.MaxInt64)
	choice := ""
	for _, name := range []string{"current", "spread", "smaller", "add", "remove"} {
		x := replayInvestment(ctx, v, c, jobs, name, false, false)
		o := replayInvestment(ctx, v, c, jobs, name, true, false)
		s := replayInvestment(ctx, v, c, jobs, name, false, true)
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		x.Population = r.Population
		x.OutageMisses = o.Late + o.Unserved
		x.SlowMisses = s.Late + s.Unserved
		if r.Cost != nil && (name != "add" || c.Extra > 0) {
			price := r.Cost.Monthly
			if name == "add" {
				price += c.Extra
			}
			if name == "remove" {
				price -= c.Monthly[c.Remove]
			}
			hi, lo := (price*6+4)/5, price*4/5
			x.Monthly, x.High, x.Low = &price, &hi, &lo
			if len(r.Gaps) == 0 && hi <= c.Budget && x.OutageMisses+x.SlowMisses+x.Late+x.Unserved == 0 && price < best && (name != "smaller" || x.Changes > 0) {
				best, choice = price, name
			}
		}
		r.Scenarios = append(r.Scenarios, x)
	}
	if !feed.Recorded.Expires.After(time.Now()) || !c.Expires.After(time.Now()) {
		gap("Demand or cost inputs expired during replay")
	}
	if !h.store.ForecastCurrent(ctx, v.Head) {
		gap("Ledger changed during replay")
	}
	if len(r.Gaps) == 0 {
		switch choice {
		case "":
			r.Decision = "Defer. No scenario clears the wait target, maintenance outage, slower runtime and stressed budget."
		case "add":
			if r.ObservedLateDays < 3 || r.Scenarios[0].LateDays < 3 {
				r.Decision = "Defer. Existing pressure is not sustained on three observed and simulated days."
			} else {
				r.Decision = "Review adding a duplicate host. Sustained misses persist on the current fleet and no cheaper scenario meets the stressed limits."
			}
		case "current":
			r.Decision = "Keep current capacity. The current fleet meets the wait target and stress cases."
		case "smaller":
			r.Decision = "Review smaller profile trials before purchasing. The sampled fit meets the stress cases."
		case "spread":
			r.Decision = "Review spreading placements first. This meets the stress cases at current cost."
		case "remove":
			r.Decision = "Review a reversible host withdrawal. It is the lowest-cost scenario meeting all stress cases."
		}
	}
	return r, nil
}

// Timeline enrichment only exposes queued_at while the job is also in
// the live timing page. Preserve that exact observation for the same
// immutable recorded runner while the current reader still supplies it.
func matchArrivals(f reportTiming, previous []planningArrival) (reportTiming, []planningArrival) {
	if f.At.IsZero() || f.Recorded.Expires.IsZero() {
		return f, previous
	}
	prior := map[attemptID]planningArrival{}
	for _, p := range previous {
		prior[p.Key] = p
	}
	var saved []planningArrival
	f.Recorded.Jobs = slices.Clone(f.Recorded.Jobs)
	for i, j := range f.Recorded.Jobs {
		k := recordedID(j)
		p := prior[k]
		queued := j.Timeline["queued_at"]
		if p.Started == j.StartedAt && p.Runner == j.Runner && p.Revision == j.Revision && !p.Queued.IsZero() {
			if !queued.IsZero() && !queued.Equal(p.Queued) {
				f.Recorded.Limited = true
				continue
			}
			queued = p.Queued
		}
		started, e := time.Parse(time.RFC3339Nano, j.StartedAt)
		if e != nil || j.Runner == "" || j.Revision == "" || queued.IsZero() || queued.After(started) || queued.Before(f.At.Add(-7*24*time.Hour)) || j.Timeline == nil {
			continue
		}
		f.Recorded.Jobs[i].Timeline = maps.Clone(j.Timeline)
		f.Recorded.Jobs[i].Timeline["queued_at"] = queued
		saved = append(saved, planningArrival{k, queued, j.StartedAt, j.Runner, j.Revision})
	}
	return f, saved
}
func (h *Handler) runInvestment(ctx context.Context, f reportTiming, current func(context.Context) bool, next *reportStatus) {
	w := h.reports
	c := w.config.Planning
	if c == nil {
		return
	}
	next.PlanningError = "Planning refresh unavailable"
	f, arrivals := matchArrivals(f, next.Arrivals)
	report, e := h.investment(ctx, f, *c)
	if e != nil || ctx.Err() != nil {
		return
	}
	history := slices.Clone(next.Planning)
	if n := len(history); n > 0 {
		if !report.At.After(history[n-1].At) {
			return
		}
		if history[n-1].At.Truncate(time.Hour) == report.At.Truncate(time.Hour) {
			history = history[:n-1]
		}
	}
	history = append(history, report)
	history = history[max(0, len(history)-min(w.config.Retain, 8)):]
	book := investmentBook{Site: next.History.Site, Reports: history, Arrivals: arrivals}
	if w.publish(ctx, investmentFile, book, 1<<20, current) != nil {
		return
	}
	next.Arrivals = arrivals
	next.Planning, next.PlanningError = history, ""
}
