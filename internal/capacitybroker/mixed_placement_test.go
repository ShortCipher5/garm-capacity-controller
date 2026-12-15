package capacitybroker

import (
	"reflect"
	"testing"
	"time"
)

func mixedPlacementFixture() (Snapshot, Options, []QueuedDemand) {
	s, o := fixture()
	small := Resources{4000, 8192, 4096, 1}
	large := Resources{12000, 24576, 12288, 1}
	s.Global = Resources{20000, 40960, 20480, 3}
	s.Hosts = map[string]Host{
		"wide":   {Budget: large, AcceptNew: true},
		"worker": {Budget: Resources{8000, 16384, 8192, 2}, AcceptNew: true},
	}
	s.Pools = map[string]Pool{
		"flex":  {Repository: "a", Hosts: []string{"worker", "wide"}, Size: small, MaxRunners: 1, SizeProfile: "small"},
		"heavy": {Repository: "b", Hosts: []string{"wide", "worker"}, Size: large, MaxRunners: 1, SizeProfile: "large"},
		"local": {Repository: "b", Hosts: []string{"worker"}, Size: small, MaxRunners: 1, SizeProfile: "small"},
	}
	s.Groups = &GroupHeadroom{
		ByPool:           map[string]string{"flex": "shared", "heavy": "shared", "local": "shared"},
		ByHost:           map[string]string{"wide": "shared", "worker": "shared"},
		Remaining:        map[string]Resources{"shared": s.Global},
		ProfileRemaining: map[string]map[string]int64{"shared": {"small": 2, "large": 1}},
	}
	return s, o, []QueuedDemand{
		{ID: "first", Candidates: []string{"flex"}, CreatedAt: o.Now.Add(-2 * time.Minute)},
		{ID: "second", Candidates: []string{"heavy"}, CreatedAt: o.Now.Add(-time.Minute)},
		{ID: "third", Candidates: []string{"local"}, CreatedAt: o.Now},
	}
}

func TestPreserveSoleFitsMixedProfiles(t *testing.T) {
	s, o, jobs := mixedPlacementFixture()
	var review Review
	o.Review = &review
	base, err := BuildForJobs(s, o, jobs)
	if err != nil || len(base.Assignments) != 2 || base.Assignments[0].Host != "wide" || len(base.RemainingJobs) != 1 || base.RemainingJobs[0].ID != "second" || review["flex"].Hosts != nil {
		t.Fatalf("baseline %+v %v", base, err)
	}
	o.PreserveSoleFits = true
	plan, err := BuildForJobs(s, o, jobs)
	if err != nil || len(plan.Assignments) != 3 || len(plan.RemainingJobs) != 0 || review["flex"].Rank != 1 {
		t.Fatalf("mixed placement %+v %v", plan, err)
	}
	for i, host := range []string{"worker", "wide", "worker"} {
		if a := plan.Assignments[i]; a.JobID != jobs[i].ID || a.Host != host || a.Warm || a.Resources != s.Pools[a.Pool].Size {
			t.Fatalf("assignment %d %+v", i, a)
		}
	}
	want := map[string]HostReview{"wide": {LostSoleFits: 1}, "worker": {Selected: true}}
	if !reflect.DeepEqual(review["flex"].Hosts, want) {
		t.Fatalf("unexpected explanation %+v", review["flex"])
	}
	p := s.Pools["flex"]
	p.Hosts = []string{"wide", "worker"}
	s.Pools["flex"] = p
	o.Review = nil
	again, err := BuildForJobs(s, o, jobs)
	if err != nil || !reflect.DeepEqual(plan, again) {
		t.Fatalf("order or review changed placement %+v %v", again, err)
	}
}

func TestPreserveSoleFitsHonorsPhysicalCharges(t *testing.T) {
	for axis, reason := range []string{"Host CPU", "Host memory", "Host storage", "Host runner slots"} {
		s, o, jobs := mixedPlacementFixture()
		var review Review
		o.Review = &review
		o.PreserveSoleFits = true
		var charge Resources
		charge[axis] = s.Hosts["worker"].Budget[axis] - s.Pools["flex"].Size[axis] + 1
		s.Charges = []Charge{{ID: "unresolved", Host: "worker", Resources: charge}}
		plan, err := BuildForJobs(s, o, jobs)
		if err != nil || len(plan.Assignments) != 1 || plan.Assignments[0].Host != "wide" || len(plan.RemainingJobs) != 2 ||
			!reflect.DeepEqual(review["flex"].Hosts["worker"].Reasons, []string{reason}) || s.Charges[0].Resources != charge {
			t.Fatalf("%s %+v %+v %v", reason, plan, review["flex"], err)
		}
	}
}

func TestPreserveSoleFitsRespectsSharedCapsAndWarmSupply(t *testing.T) {
	s, o, jobs := mixedPlacementFixture()
	o.PreserveSoleFits = true
	s.Groups.ProfileRemaining["shared"]["small"] = 1
	plan, err := BuildForJobs(s, o, jobs)
	if err != nil || len(plan.Assignments) != 2 || len(plan.RemainingJobs) != 1 || plan.RemainingJobs[0].ID != "third" {
		t.Fatalf("profile cap %+v %v", plan, err)
	}
	limit := s.Global
	limit[3] = 1
	s.Groups.Remaining["shared"] = limit
	plan, err = BuildForJobs(s, o, jobs)
	if err != nil || len(plan.Assignments) != 1 || plan.Assignments[0].JobID != "first" {
		t.Fatalf("group cap %+v %v", plan, err)
	}
	s, o, _ = mixedPlacementFixture()
	for id, p := range s.Pools {
		p.WarmIdle = 1
		s.Pools[id] = p
	}
	base, err := Build(s, o)
	if err != nil || len(base.Assignments) != 2 || !base.Assignments[0].Warm {
		t.Fatalf("warm baseline %+v %v", base, err)
	}
	o.PreserveSoleFits = true
	warm, err := Build(s, o)
	if err != nil || !reflect.DeepEqual(base, warm) {
		t.Fatalf("warm placement changed %+v %v", warm, err)
	}
}

func TestSoleHeavyRouteFourAndTwelveCPU(t *testing.T) {
	s, o, jobs := mixedPlacementFixture()
	s.Hosts["worker"] = Host{Budget: Resources{4000, 8192, 4096, 1}, AcceptNew: true}
	s.Global = Resources{16000, 32768, 16384, 2}
	s.Groups.Remaining["shared"] = s.Global
	o.PreserveSoleFits = true
	plan, err := BuildForJobs(s, o, jobs[:2])
	if err != nil || len(plan.Assignments) != 2 || plan.Assignments[0].Host != "worker" || plan.Assignments[1].Host != "wide" {
		t.Fatal(plan, err)
	}
	// A held small server cannot receive work just to preserve the heavy fit.
	small := s.Hosts["worker"]
	small.AcceptNew = false
	s.Hosts["worker"] = small
	plan, err = BuildForJobs(s, o, jobs[:2])
	if err != nil || len(plan.Assignments) != 1 || plan.Assignments[0].Host != "wide" || len(plan.RemainingJobs) != 1 {
		t.Fatal(plan, err)
	}
}

func TestPreserveSoleFitsSharedHostsAfterJobMatch(t *testing.T) {
	s, o, jobs := mixedPlacementFixture()
	s.Hosts["worker"] = Host{Budget: s.Pools["flex"].Size, AcceptNew: true}
	s.Global = Resources{16000, 32768, 16384, 2}
	s.Groups = &GroupHeadroom{
		ByPool:      map[string]string{"flex": "small", "local": "small", "heavy": "large"},
		SharedHosts: map[string][]string{"worker": {"small", "large"}, "wide": {"small", "large"}},
		Remaining:   map[string]Resources{"small": s.Global, "large": s.Global},
	}
	local := s.Pools["local"]
	local.Repository = "a"
	s.Pools["local"] = local
	jobs[0].Candidates = []string{"local", "flex"}
	var review Review
	o.Review = &review
	base, err := BuildForJobs(s, o, jobs[:2])
	if err != nil || len(base.Assignments) != 1 || base.Assignments[0].Host != "wide" || review["flex"].Hosts != nil {
		t.Fatalf("default placement %+v %v", base, err)
	}
	o.PreserveSoleFits = true
	plan, err := BuildForJobs(s, o, jobs[:2])
	want := map[string]HostReview{"wide": {LostSoleFits: 1}, "worker": {Selected: true}}
	if err != nil || len(plan.Assignments) != 2 || plan.Assignments[0].Host != "worker" || plan.Assignments[1].Host != "wide" || !reflect.DeepEqual(review["flex"].Hosts, want) {
		t.Fatalf("alternative for matched job %+v %+v %v", plan, review["flex"], err)
	}
	// An independent queued job still needs the local pool.
	plan, err = BuildForJobs(s, o, jobs)
	if err != nil || len(plan.Assignments) != 2 || review["flex"].Hosts["worker"].LostSoleFits != 1 {
		t.Fatalf("independent local demand %+v %+v %v", plan, review["flex"], err)
	}
}

func TestPreserveSoleFitsTemplateConstraints(t *testing.T) {
	s, o, jobs := mixedPlacementFixture()
	o.PreserveSoleFits = true
	wide := s.Pools["flex"]
	wide.Hosts = []string{"wide"}
	s.Pools["flex"] = wide
	local := s.Pools["local"]
	local.Repository = wide.Repository
	s.Pools["local"] = local
	jobs[0].Candidates = []string{"local", "flex"}
	jobs = jobs[:2]
	check := func(t *testing.T, first string, count int) {
		t.Helper()
		plan, err := BuildForJobs(s, o, jobs)
		if err != nil || len(plan.Assignments) != count || plan.Assignments[0].Pool != first {
			t.Fatalf("want %s and %d assignments, got %+v %v", first, count, plan, err)
		}
	}
	check(t, "local", 2)
	wide.StockPriority = 1
	s.Pools["flex"] = wide
	check(t, "flex", 1)
	wide.StockPriority = 0
	s.Pools["flex"] = wide
	host := s.Hosts["worker"]
	host.AcceptNew = false
	s.Hosts["worker"] = host
	check(t, "flex", 1)
	host.AcceptNew = true
	s.Hosts["worker"] = host
	jobs[0].Candidates = []string{"flex"}
	check(t, "flex", 1)
}

func TestPreserveSoleFitsRedirectsCPUWarning(t *testing.T) {
	s, o, j := mixedPlacementFixture()
	s.Restricted = map[string]bool{"wide": true}
	for _, v := range []struct {
		opt      bool
		expected string
	}{{false, "wide"}, {true, "worker"}} {
		o.PreserveSoleFits = v.opt
		plan, err := BuildForJobs(s, o, j[:1])
		if err != nil || len(plan.Assignments) != 1 || plan.Assignments[0].Host != v.expected {
			t.Fatalf("%+v %v", plan, err)
		}
	}
}
