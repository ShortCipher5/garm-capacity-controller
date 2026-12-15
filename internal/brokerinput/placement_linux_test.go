package brokerinput

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Four smaller jobs can share one server. The fifth job needs a whole
// server and has a single commissioned route. Only the oldest job can
// choose between two otherwise equivalent templates.
func TestPlacementFiveRepositoriesTwoHosts(t *testing.T) {
	s, obs, source, opt := enrolledCycleFixture(t)
	small := s.PoolProfiles[pool].Resources
	small.RAM, small.CPU = 1024, 500
	heavy := admission.Resources{CPU: 12000, RAM: 24576, Disk: 4000, Runners: 1}
	s.Config.Global = admission.Resources{CPU: 16000, RAM: 32768, Disk: 368 * 1024, Runners: 8}
	worker := s.Config.Hosts["host"]
	worker.Budget.RAM, worker.Budget.Disk = 8192, 128*1024
	s.Config.Hosts["worker"] = worker
	wide := s.Config.Hosts["host"]
	wide.Budget.CPU, wide.Budget.RAM = heavy.CPU, heavy.RAM
	wide.Budget.Disk = 240 * 1024
	s.Config.Hosts["host"] = wide
	s.HostBindings["worker"] = s.HostBindings["host"]
	routes := map[string]tier1writer.LanePlanningRoute{}
	defs := map[string]int64{}
	numbers := map[string]int64{}
	remote := obs.Pools[0]
	obs.Pools = nil
	obs.Jobs = nil
	obs.Supply = nil
	s.Policy.Repositories = nil
	for i := 0; i < 5; i++ {
		owner := fmt.Sprintf("11111111-1111-4111-8111-%012d", i)
		r := admission.BrokerRepositoryPolicy{ID: owner, Weight: 1, MaxRunners: 1}
		job := garmapi.QueuedJob{WorkflowJobID: 1, RepositoryID: owner, CreatedAt: opt.Now.Add(time.Duration(i-6) * time.Second)}
		defs[owner+":1"] = 21
		numbers[owner] = int64(i + 1)
		hosts := []string{"worker"}
		size := small
		if i >= 3 {
			size.CPU, size.RAM = 1500, 3072
		}
		if i == 0 {
			hosts = []string{"host", "worker"}
		}
		if i == 1 {
			hosts = []string{"host"}
			size = heavy
		}
		for j, h := range hosts {
			id := fmt.Sprintf("22222222-2222-4222-8222-%012d", i*2+j)
			r.Pools = append(r.Pools, admission.BrokerPoolPolicy{ID: id, MaxRunners: 1})
			job.CandidatePoolIDs = append(job.CandidatePoolIDs, id)
			p := s.PoolProfiles[pool]
			p.Repository, p.Pool, p.Resources, p.Authority.PoolID = owner, id, size, id
			p.Domains = []admission.BrokerProfileDomain{{Host: h, HostBindingSequence: 4, Sequence: 8}}
			s.PoolProfiles[id] = p
			s.Config.Pools[id] = admission.Pool{Budget: size, Hosts: []string{h}}
			remote.ID, remote.OwnerID, remote.RepositoryID = id, owner, owner
			obs.Pools = append(obs.Pools, remote)
			obs.Supply = append(obs.Supply, garmapi.RunnerSupply{PoolID: id})
			routes[id] = tier1writer.LanePlanningRoute{Host: h, Group: "shared", Workflows: []int64{21}}
		}
		s.Policy.Repositories = append(s.Policy.Repositories, r)
		obs.Jobs = append(obs.Jobs, job)
	}
	delete(s.PoolProfiles, pool)
	delete(s.Config.Pools, pool)
	for _, test := range []struct {
		strategy, host string
		count          int
		elapsed        int
	}{
		{"", "host", 4, 0},
		{admission.PlacementPreserveSoleFits, "worker", 5, 0},
		{admission.PlacementDefault, "host", 4, 0},
		{admission.PlacementPreserveSoleFits, "host", 1, 180},
		{admission.PlacementPreserveSoleFits, "worker", 5, 181},
		{admission.PlacementPreserveSoleFits, "worker", 4, 182},
	} {
		if test.elapsed > 0 {
			worker.FairUse = &admission.FairUse{Windows: []pressurepolicy.CPUWindow{{Minutes: 180, Limit: 5000}}}
			if test.elapsed == 182 {
				worker.FairUse.HeavyCPU, worker.FairUse.HeavyMax = 1500, 1
			}
			var samples []pressurepolicy.Counter
			for i := 0; i <= test.elapsed; i++ {
				samples = append(samples, pressurepolicy.Counter{At: opt.Now.Add(time.Duration(i-test.elapsed) * time.Minute).UnixMilli(), Boot: "boot", Online: 4, Ticks: [8]uint64{uint64(min(i, 90)) * 24000, 0, 0, uint64(max(i-90, 0)) * 24000}})
			}
			status := worker.FairUse.Evaluate(opt.Now, samples)
			if status.Held != (test.elapsed == 180) || len(status.Windows) != 1 || status.Windows[0].Remaining != float64(test.elapsed-180)*60 {
				t.Fatalf("unexpected rolling CPU window %+v", status)
			}
			s.FairUse = map[string]admission.FairStatus{"worker": status}
			s.Config.Hosts["worker"] = worker
		}
		s.Policy.Placement = test.strategy
		s.Policy.Revision++
		view := tier1writer.PlanningStateResponse{State: s, LaneRoutes: routes, ConcurrentDirPools: true}
		review := LaneReview{}
		plan, _, err := SelectReviewedLane(view, obs, defs, opt.Now, &review)
		if err != nil || len(plan.Assignments) != test.count || plan.Assignments[0].Host != test.host {
			t.Fatalf("%q lanes %+v %v", test.strategy, plan, err)
		}
		grant, batch, err := enrolledCycle(s, nil, obs, source, opt, time.Minute)
		if err != nil || !reflect.DeepEqual(grant.Assignments, plan.Assignments) || len(batch.Grants) != test.count || batch.Grants[0].Host != test.host {
			t.Fatalf("%q grant %+v %v", test.strategy, grant, err)
		}
		preview, err := stockPlan(review.Snapshot, s.Policy, obs, opt, true, true)
		if err != nil || !reflect.DeepEqual(preview.Assignments, plan.Assignments) {
			t.Fatalf("preview %+v %v", preview, err)
		}
		if test.elapsed == 180 {
			events := review.Events(view, obs, defs, numbers, plan, opt.Now)
			c := events[0].Decision.Candidates[1]
			if c.Eligible == nil || *c.Eligible || !strings.Contains(strings.Join(c.Reasons, " "), s.FairUse["worker"].Reason) {
				t.Fatalf("missing pressure hold %+v", c)
			}
		}
		if test.count == 5 {
			events := review.Events(view, obs, defs, numbers, plan, opt.Now)
			c := events[0].Decision.Candidates
			if !strings.Contains(strings.Join(c[0].Reasons, " "), "round one · 1") || !c[1].Selected || c[1].Rank == nil || *c[1].Rank != 1 {
				t.Fatalf("review %+v", c)
			}
		}
	}
}
