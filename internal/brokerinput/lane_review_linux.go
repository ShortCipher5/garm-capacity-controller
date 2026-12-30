package brokerinput

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type shadowRound struct {
	strategy, fallback string
	assignments        map[string]capacitybroker.Assignment
	failed             bool
}

// LaneReview is populated only for an opted-in caller. No references are
// retained by the allocator. A proposed transfer never proves a prepared hit.
type LaneReview struct {
	rounds    []shadowRound
	Snapshot  capacitybroker.Snapshot
	Pools     capacitybroker.Review
	Transfers []capacitybroker.Assignment
}

func recordedSize(v capacitybroker.Resources) *observations.Resources {
	ram, disk := v[1]<<20, v[2]<<20
	return &observations.Resources{CPU: &v[0], RAM: &ram, Disk: &disk, Runners: &v[3]}
}

// Events reports first-round ranks and final planner correlations separately.
// Stock job creation is not queue arrival. Run and attempt are unavailable here.
func (r LaneReview) Events(view tier1writer.PlanningStateResponse, obs garmapi.DemandObservation, defs map[string]int64, numeric map[string]int64, plan capacitybroker.JobPlan, now time.Time) []observations.Event {
	var out []observations.Event
	used := map[string]capacitybroker.Resources{}
	assignments := map[string][]string{}
	supply := map[string]garmapi.RunnerSupply{}
	for _, row := range obs.Supply {
		supply[row.PoolID] = row
	}
	prepared := map[string]int64{}
	for _, p := range view.State.DirPreparations {
		if p.State == "prepared" {
			prepared[p.Pool]++
		}
	}
	for _, c := range r.Snapshot.Charges {
		u := used[c.Host]
		for i, n := range c.Resources {
			u[i] += n
		}
		used[c.Host] = u
		if len(assignments[c.Host]) < 12 {
			assignments[c.Host] = append(assignments[c.Host], fmt.Sprintf("repo %d · %x", numeric[r.Snapshot.Pools[c.Pool].Repository], sha256.Sum256([]byte(c.ID))))
		}
	}
	estimates := currentEstimates(view.State.Policy, r.Snapshot, now.Unix())
	for _, job := range obs.Jobs {
		key := queuedKey(job)
		if numeric[job.RepositoryID] <= 0 || job.WorkflowJobID <= 0 {
			continue
		}
		d := &observations.Decision{Candidates: []observations.Candidate{}, SnapshotAt: &plan.ObservedAt, PolicyRevision: strconv.FormatInt(view.State.Policy.Revision, 10), Fairness: "First-round pool order · weighted share and priority with 30-minute aging when enabled"}
		d.Strategy = view.State.Policy.Placement
		if d.Strategy == "" {
			d.Strategy = admission.PlacementDefault
		}
		for _, round := range r.rounds {
			a := round.assignments[key]
			alt := observations.Alternative{Strategy: round.strategy, Fallback: round.fallback, Excluded: round.failed, Host: a.Host, Pool: a.Pool}
			if v, ok := estimates[[2]string{a.Pool, a.Host}]; ok {
				alt.CostMicros = v.CostMicros
				alt.Currency = view.State.Policy.Model.Currency
				alt.CompletionSeconds = v.CompletionSeconds
			}
			d.Alternatives = append(d.Alternatives, alt)
		}
		if view.State.Policy.Placement == admission.PlacementPreserveSoleFits {
			d.Fairness += " · Prefer equivalent destinations that strand fewer sole-fit pools"
		}
		e := observations.Event{Source: "stock-lane-planner", Kind: "decision", Confidence: "controller", OccurredAt: now, ObservedAt: now, JobID: strconv.FormatInt(job.WorkflowJobID, 10), Repository: strconv.FormatInt(numeric[job.RepositoryID], 10), Workflow: strconv.FormatInt(defs[key], 10), Labels: job.Labels, Decision: d}
		if t := view.State.Policy.Targets; t != nil && t.Promote {
			d.Fairness += " · Service targets enabled using stock job age"
		}
		if defs[key] <= 0 {
			e.Workflow = ""
			d.Refusal = "Workflow identity unavailable. No commissioned eligibility can be confirmed"
		}
		if age := min(time.Minute, view.State.Config.MaxObservationAge); age > 0 {
			until := plan.ObservedAt.Add(age)
			d.SnapshotValidUntil = &until
		}
		e.EventID = fmt.Sprintf("%x", sha256.Sum256([]byte(plan.Revision+"|"+key+"|"+now.UTC().Format(time.RFC3339Nano))))
		for _, repo := range view.State.Policy.Repositories {
			if repo.ID == job.RepositoryID {
				priority, weight := int64(repo.Priority), int64(repo.Weight)
				d.Priority = &priority
				d.Weight = &weight
				d.MaximumRunners = &repo.MaxRunners
			}
		}
		for _, a := range plan.Assignments {
			if a.JobID != key && len(d.Competitors) < 64 {
				d.Competitors = append(d.Competitors, fmt.Sprintf("repo %d · job %s → %s", numeric[r.Snapshot.Pools[a.Pool].Repository], strings.TrimPrefix(a.JobID, r.Snapshot.Pools[a.Pool].Repository+":"), a.Host))
			}
		}
		group := ""
		for _, pool := range job.CandidatePoolIDs {
			route, ok := view.LaneRoutes[pool]
			if !ok || route.Host == "" {
				continue
			}
			if group == "" {
				group = route.Group
			} else if group != route.Group {
				group = "?"
			}
			p := r.Snapshot.Pools[pool]
			c := observations.Candidate{Group: route.Group, Requested: recordedSize(p.Size), Server: route.Host, Pool: pool, Profile: p.SizeProfile, Capacity: recordedSize(r.Snapshot.Hosts[route.Host].Budget), Reserved: recordedSize(used[route.Host]), Assignments: assignments[route.Host]}
			if row, ok := supply[pool]; ok {
				c.RegisteredIdle, c.Busy, c.Creating = &row.Idle, &row.Busy, &row.Creating
			}
			if view.PreparationPools[pool] == route.Host {
				n := prepared[pool]
				c.Prepared = &n
			}
			if cr := r.Pools[pool]; cr != nil {
				c.Idle = &cr.Idle
				c.Reasons = slices.Clone(cr.Reasons)
				if cr.Rank > 0 {
					c.Rank = &cr.Rank
				}
			}
			if route.SuccessorHeld {
				c.Reasons = append(c.Reasons, "Original successor evidence pending")
			}
			if !dirQuotaReady(view, route.Host, pool) {
				c.Reasons = append(c.Reasons, "No current DIR CPU quota for this pool. Check the host's enrolled capsule slices and inventory readback.")
			}
			if status := view.State.FairUse[route.Host]; status.Held && status.Reason != "" {
				c.Reasons = append(c.Reasons, status.Reason)
			}
			if job.Locked {
				c.Reasons = append(c.Reasons, "Stock placement already attempted")
			}
			if defs[key] <= 0 || !slices.Contains(route.Workflows, defs[key]) {
				c.Reasons = append(c.Reasons, "Workflow outside commissioned route")
			}
			for _, hold := range view.LaneWork {
				if hold.WorkflowJobID == job.WorkflowJobID && r.Snapshot.Pools[hold.Pool].Repository == job.RepositoryID {
					c.Reasons = append(c.Reasons, "Existing lane retained")
				}
			}
			eligible := len(c.Reasons) == 0
			if !eligible || c.Rank != nil {
				c.Eligible = &eligible
			}
			if cr := r.Pools[pool]; cr != nil && eligible {
				if r.Snapshot.Restricted[route.Host] {
					c.Reasons = append(c.Reasons, "Shared server preference or CPU pressure. Prefer an equivalent dedicated server when scarce capacity is preserved.")
				}
				if destination, ok := cr.Hosts[route.Host]; ok {
					c.Reasons = append(c.Reasons, fmt.Sprintf("Other pools losing their only host in round one · %d", destination.LostSoleFits))
				}
			}
			for _, a := range plan.Assignments {
				if a.JobID != key && a.Host == route.Host && d.Priority != nil {
					other := r.Snapshot.Pools[a.Pool].Repository
					if winner, found := r.Snapshot.Repositories[other]; found && int64(winner.Priority) > *d.Priority {
						c.HigherPriority = true
					}
				}
				if a.JobID == key && a.Pool == pool {
					c.Selected = true
					eligible = true
					c.Eligible = &eligible
					e.Server = a.Host
					e.Pool = pool
					e.Profile = p.SizeProfile
					e.Resources = recordedSize(a.Resources)
					e.Group = route.Group
					if slices.Contains(r.Transfers, a) {
						c.Reasons = []string{"Prepared transfer proposed"}
					}
				}
			}
			for _, coverage := range []struct {
				m      map[string]string
				reason string
			}{{plan.CoveredByIdle, "Matched existing idle supply"}, {plan.CoveredByGrant, "Outstanding grant"}, {plan.DeferredByInflight, "Waiting for in-flight provisioning"}} {
				if coverage.m[key] == pool {
					c.Reasons = append(c.Reasons, coverage.reason)
				}
			}
			d.Candidates = append(d.Candidates, c)
		}
		if len(d.Candidates) == 0 && d.Refusal == "" {
			d.Refusal = "No commissioned destination for the matching stock pools"
			if len(job.CandidatePoolIDs) == 0 {
				owned, matched := 0, 0
				for _, pool := range obs.Pools {
					if pool.OwnerID != job.RepositoryID {
						continue
					}
					owned++
					match := true
					for _, label := range job.Labels {
						if !slices.ContainsFunc(pool.Tags, func(tag string) bool { return strings.ToLower(tag) == label }) {
							match = false
							break
						}
					}
					if match {
						matched++
					}
				}
				switch {
				case owned == 0:
					d.Refusal = "No stock pool for repository"
				case matched == 0:
					d.Refusal = "No stock pool matches all requested labels"
				case len(job.IdleOnlyPoolIDs) > 0:
					d.Refusal = "Only disabled pools with idle registrations match"
				default:
					d.Refusal = "Only disabled stock pools match"
				}
			}
		}
		if e.Group == "" && group != "?" {
			e.Group = group
		}
		for _, g := range view.State.Policy.Groups {
			if g.ID == e.Group {
				d.GroupLimit = &g.Limit.Runners
			}
		}
		idle := int64(0)
		d.MinimumIdle = &idle
		out = append(out, e)
	}
	return out
}
