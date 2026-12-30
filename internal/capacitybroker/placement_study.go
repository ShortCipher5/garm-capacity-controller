package capacitybroker

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
)

// PlacementStudy is an isolated one-pool simulation. Every resource limit
// is finite. Allowed carries mandatory route compatibility, including image,
// profile and permission checks, supplied by a synthetic fixture.
type PlacementStudy struct {
	Revision string
	Global   Resources
	Pool     Resources
	Hosts    []StudyHost
	Held     []StudyCharge
	Jobs     []StudyJob
	Probe    StudyJob
}

type StudyHost struct {
	ID, Rack, Storage string
	Host
	PressureBP int64
}

type StudyCharge struct {
	Host string
	Size Resources
}

type StudyJob struct {
	ID, Family, Prefer string
	Allowed            []string
	Size               Resources
	Arrival            int
	Large              bool
}

type StudyCandidate struct {
	Host            string
	Remaining       Resources
	HeavyRemaining  *int64
	Blocked         []string
	LoadBP          int64
	PressureBP      int64
	AffinityBonusBP int64
	ScoreBP         int64
}

type StudyStep struct {
	Job, Family, Selected    string
	GlobalFree, PoolFree     Resources
	AggregateFree            Resources
	Fragmented               bool
	Candidates               []StudyCandidate
	Feasible, NextHeavyHosts []string
	WithoutPreference        string
	RecoveredTopChoices      []string
	PreferenceCostBP         int64
}

type StudyDomain struct {
	Commitments int64
	Repeated    bool
	Unknown     bool
}

type StudyWait struct {
	Job                string
	LaterAdmittedSmall int
	NoFitAtArrival     bool
}

type StudyReplay struct {
	Policy           string
	Steps            []StudyStep
	AdmittedByFamily map[string]int
	WaitingLarge     []StudyWait
	FinalCharges     Resources
	Racks, Storage   map[string]StudyDomain
}

type StudySensitivity struct {
	Host                          string
	MeasurementsBP                []int64
	Raw, WithHysteresis           []string
	RawChanges, HysteresisChanges int
	ThresholdBP                   int64
}

type StudyReport struct {
	Revision, Scope, Ranking string
	Replays                  []StudyReplay
	Sensitivity              []StudySensitivity
}

var studyName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func studyResource(v Resources) bool {
	for _, n := range v {
		if n < 0 || n > 1<<40 {
			return false
		}
	}
	return true
}

func studySize(v Resources) bool {
	return studyResource(v) && v[0] > 0 && v[1] > 0 && v[3] == 1
}

func (f PlacementStudy) validate() bool {
	if !studyName.MatchString(f.Revision) || !studyResource(f.Global) || !studyResource(f.Pool) ||
		len(f.Hosts) < 1 || len(f.Hosts) > 16 || len(f.Held) > 256 || len(f.Jobs) < 1 || len(f.Jobs) > 128 {
		return false
	}
	hosts := map[string]bool{}
	for _, h := range f.Hosts {
		if !studyName.MatchString(h.ID) || hosts[h.ID] || !studyResource(h.Budget) ||
			h.PressureBP < 0 || h.PressureBP > 10000 || h.HeavyCPU < 0 || h.HeavyCPU > 1<<40 ||
			h.HeavyMax < 0 || h.HeavyMax > h.Budget[3] || h.HeavyCPU == 0 && h.HeavyMax != 0 ||
			h.Storage != "" && !studyName.MatchString(h.Storage) || h.Rack != "" && !studyName.MatchString(h.Rack) {
			return false
		}
		hosts[h.ID] = true
	}
	for _, h := range f.Held {
		if !hosts[h.Host] || !studySize(h.Size) {
			return false
		}
	}
	seen := map[string]bool{}
	last := 0
	for i, j := range append(slices.Clone(f.Jobs), f.Probe) {
		if !studyName.MatchString(j.ID) || seen[j.ID] || !studyName.MatchString(j.Family) ||
			!studySize(j.Size) || len(j.Allowed) == 0 || len(j.Allowed) > len(hosts) ||
			j.Prefer != "" && !hosts[j.Prefer] || i < len(f.Jobs) && j.Arrival < last {
			return false
		}
		seen[j.ID], last = true, j.Arrival
		for k, host := range j.Allowed {
			if !hosts[host] || slices.Contains(j.Allowed[:k], host) {
				return false
			}
		}
	}
	return f.Probe.Large
}

type studyUsage struct {
	total Resources
	host  map[string]Resources
	heavy map[string]int64
}

func newStudyUsage() studyUsage {
	return studyUsage{host: map[string]Resources{}, heavy: map[string]int64{}}
}

// Input cardinality and magnitude bounds keep all sums below 2^50.
func (u *studyUsage) charge(h StudyHost, size Resources) {
	u.total, _ = add(u.total, size)
	u.host[h.ID], _ = add(u.host[h.ID], size)
	u.heavy[h.ID] += h.HeavyCharge(size)
}

func studyFree(limit, used Resources) Resources {
	for i := range limit {
		limit[i] = max(0, limit[i]-used[i])
	}
	return limit
}

func (f PlacementStudy) options(u studyUsage, j StudyJob) StudyStep {
	step := StudyStep{Job: j.ID, Family: j.Family, GlobalFree: studyFree(f.Global, u.total), PoolFree: studyFree(f.Pool, u.total)}
	global, pool := fits(u.total, j.Size, f.Global), fits(u.total, j.Size, f.Pool)
	var single bool
	for _, h := range f.Hosts {
		if !slices.Contains(j.Allowed, h.ID) {
			continue
		}
		used := u.host[h.ID]
		c := StudyCandidate{Host: h.ID, Remaining: studyFree(h.Budget, used), PressureBP: h.PressureBP}
		if !h.AcceptNew {
			c.Blocked = append(c.Blocked, "host_closed")
		} else {
			step.AggregateFree, _ = add(step.AggregateFree, c.Remaining)
			single = single || fits(used, j.Size, h.Budget)
		}
		if !global {
			c.Blocked = append(c.Blocked, "global")
		}
		if !pool {
			c.Blocked = append(c.Blocked, "pool")
		}
		if h.HeavyCPU > 0 {
			n := max(0, h.HeavyMax-u.heavy[h.ID])
			c.HeavyRemaining = &n
			if !h.AllowsHeavy(u.heavy[h.ID], j.Size) {
				c.Blocked = append(c.Blocked, "heavy")
			}
		}
		for i, name := range []string{"cpu", "memory", "storage", "slots"} {
			if used[i] > h.Budget[i] || j.Size[i] > c.Remaining[i] {
				c.Blocked = append(c.Blocked, name)
			}
			if h.Budget[i] > 0 {
				c.LoadBP = max(c.LoadBP, min(used[i], h.Budget[i])*10000/h.Budget[i])
			}
		}
		if len(c.Blocked) == 0 && global && pool && h.AcceptNew && h.fits(used, u.heavy[h.ID], j.Size) {
			step.Feasible = append(step.Feasible, h.ID)
			if h.ID == j.Prefer {
				c.AffinityBonusBP = 1000
			}
		}
		step.Candidates = append(step.Candidates, c)
	}
	step.Fragmented = global && pool && !single && fits(Resources{}, j.Size, step.AggregateFree)
	return step
}

// Hosts are sorted before scoring. Strict improvement leaves ties at the
// smallest ID. Affinity changes a score only after mandatory filtering.
func (s *StudyStep) rank(policy string) {
	var best, neutral, chosenBase int64 = -1, -1, -1
	for i := range s.Candidates {
		c := &s.Candidates[i]
		if !slices.Contains(s.Feasible, c.Host) {
			continue
		}
		load := 10000 - c.LoadBP
		if policy == "pack" {
			load = c.LoadBP
		}
		base := (5*load + 4*(10000-c.PressureBP)) / 10
		if policy == "first_fit" || policy == "large_first" {
			base, c.AffinityBonusBP = 0, 0
		}
		c.ScoreBP = base + c.AffinityBonusBP
		if c.ScoreBP > best {
			best, s.Selected, chosenBase = c.ScoreBP, c.Host, base
		}
		if base > neutral {
			neutral, s.WithoutPreference = base, c.Host
		}
	}
	s.PreferenceCostBP = neutral - chosenBase
	for _, c := range s.Candidates {
		if slices.Contains(s.Feasible, c.Host) && c.ScoreBP < best && c.ScoreBP-c.AffinityBonusBP == neutral {
			s.RecoveredTopChoices = append(s.RecoveredTopChoices, c.Host)
		}
	}
}

func studyDomain(m map[string]StudyDomain, id string, count int64) {
	if id == "" {
		id = "(unknown)"
	}
	v := m[id]
	v.Commitments += count
	v.Unknown = id == "(unknown)"
	v.Repeated = v.Commitments > 1 && !v.Unknown
	m[id] = v
}

func (f PlacementStudy) initial() studyUsage {
	u := newStudyUsage()
	for _, c := range f.Held {
		for _, h := range f.Hosts {
			if h.ID == c.Host {
				u.charge(h, c.Size)
			}
		}
	}
	return u
}

func (f PlacementStudy) replay(policy string) (StudyReplay, error) {
	out := StudyReplay{Policy: policy, AdmittedByFamily: map[string]int{}, Racks: map[string]StudyDomain{}, Storage: map[string]StudyDomain{}}
	u := f.initial()
	jobs := slices.Clone(f.Jobs)
	var arrivalUsage studyUsage
	for i := range jobs {
		if i == 0 || jobs[i-1].Arrival != jobs[i].Arrival {
			arrivalUsage = studyUsage{u.total, maps.Clone(u.host), maps.Clone(u.heavy)}
			// At most one promotion per simultaneous batch, by up to
			// three positions. Never displace an earlier arrival.
			if policy == "large_first" {
				for k := i; k < min(len(jobs), i+4) && jobs[k].Arrival == jobs[i].Arrival; k++ {
					if jobs[k].Large && len(f.options(u, jobs[k]).Feasible) > 0 {
						job := jobs[k]
						copy(jobs[i+1:k+1], jobs[i:k])
						jobs[i] = job
						break
					}
				}
			}
		}
		job := jobs[i]
		step := f.options(u, job)
		step.rank(policy)
		if step.Selected != "" {
			if !slices.Contains(step.Feasible, step.Selected) {
				return StudyReplay{}, ErrSnapshot
			}
			for _, h := range f.Hosts {
				if h.ID == step.Selected {
					u.charge(h, job.Size)
				}
			}
			out.AdmittedByFamily[job.Family]++
			if !job.Large {
				for k := range out.WaitingLarge {
					out.WaitingLarge[k].LaterAdmittedSmall++
				}
			}
		} else if job.Large && len(f.options(newStudyUsage(), job).Feasible) > 0 {
			// Usage is monotone in this no-release experiment. A request
			// blocked now will remain blocked through the horizon.
			out.WaitingLarge = append(out.WaitingLarge, StudyWait{Job: job.ID, NoFitAtArrival: len(f.options(arrivalUsage, job).Feasible) == 0})
		}
		step.NextHeavyHosts = f.options(u, f.Probe).Feasible
		out.Steps = append(out.Steps, step)
	}
	out.FinalCharges = u.total
	for _, h := range f.Hosts {
		studyDomain(out.Racks, h.Rack, u.host[h.ID][3])
		studyDomain(out.Storage, h.Storage, u.host[h.ID][3])
	}
	return out, nil
}

// Perturb only measured pressure, leaving the initial commitments and job
// fixed. The previous choice can survive only within the feasible set.
func (f PlacementStudy) sensitivity(i int) StudySensitivity {
	h := f.Hosts[i]
	out := StudySensitivity{Host: h.ID, ThresholdBP: 25}
	u := f.initial()
	var previous, raw string
	for _, delta := range []int64{0, 50, -50, 50, -50, 0} {
		value := max(0, min(10000, h.PressureBP+delta))
		f.Hosts[i].PressureBP = value
		step := f.options(u, f.Jobs[0])
		step.rank("spread")
		selected := step.Selected
		scores := map[string]int64{}
		for _, c := range step.Candidates {
			scores[c.Host] = c.ScoreBP
		}
		if slices.Contains(step.Feasible, previous) && scores[selected]-scores[previous] <= out.ThresholdBP {
			selected = previous
		}
		if raw != "" && raw != step.Selected {
			out.RawChanges++
		}
		if previous != "" && previous != selected {
			out.HysteresisChanges++
		}
		out.MeasurementsBP = append(out.MeasurementsBP, value)
		out.Raw = append(out.Raw, step.Selected)
		out.WithHysteresis = append(out.WithHysteresis, selected)
		raw, previous = step.Selected, selected
	}
	f.Hosts[i] = h
	return out
}

func ComparePlacements(f PlacementStudy) (StudyReport, error) {
	if !f.validate() {
		return StudyReport{}, ErrSnapshot
	}
	f.Hosts = slices.Clone(f.Hosts)
	slices.SortFunc(f.Hosts, func(a, b StudyHost) int { return cmp.Compare(a.ID, b.ID) })
	out := StudyReport{Revision: f.Revision, Scope: "Synthetic advisory only. No release or provisioning. No completion forecast.",
		Ranking: "First fit uses host ID. Spread rewards low dominant load, pack rewards high load (50%). Low pressure adds 40% and soft affinity 10%. Highest score wins, then smallest ID."}
	for _, policy := range []string{"first_fit", "large_first", "spread", "pack"} {
		replay, err := f.replay(policy)
		if err != nil {
			return StudyReport{}, err
		}
		out.Replays = append(out.Replays, replay)
	}
	for i := range f.Hosts {
		out.Sensitivity = append(out.Sensitivity, f.sensitivity(i))
	}
	return out, nil
}
