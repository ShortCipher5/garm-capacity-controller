package capacitybroker

import (
	"testing"
	"time"
)

func groupRankFixture() (Snapshot, Options) {
	s, o := fixture()
	s.Groups = &GroupHeadroom{SharedHosts: map[string][]string{"h": {"x", "y"}}, ByPool: map[string]string{"a": "x", "b": "y"}, Remaining: map[string]Resources{"x": s.Global, "y": s.Global}, Ranking: map[string]GroupRanking{"x": {}, "y": {}, "": {}}}
	s.Repositories["a"] = Repository{Priority: 8, MaxRunners: 6}
	return s, o
}

func TestGroupRankPriorityAgingAndQueueBeforeWarm(t *testing.T) {
	s, o := groupRankFixture()
	o.MaxAssignments = 1
	check := func(want string) {
		t.Helper()
		plan, err := Build(s, o)
		if err != nil || len(plan.Assignments) != 1 || plan.Assignments[0].Pool != want || plan.Assignments[0].Warm {
			t.Fatalf("want queued %s got %+v %v", want, plan, err)
		}
	}
	check("a")
	s.Groups.Ranking["y"] = GroupRanking{Priority: 1}
	check("b")
	a := s.Pools["a"]
	a.OldestWaiting = o.Now.Add(-time.Hour)
	s.Pools["a"] = a
	check("a")
	a.OldestWaiting = o.Now
	s.Pools["a"] = a
	b := s.Pools["b"]
	b.Waiting, b.WarmIdle = 0, 1
	s.Pools["b"] = b
	check("a")
}

func TestGroupRankWeightTracksSharedUsageAndPlannedGrants(t *testing.T) {
	s, o := groupRankFixture()
	s.Groups.Ranking["y"] = GroupRanking{Weight: 2}
	// Two repositories in x must not gain a second group share.
	s.Repositories["c"] = Repository{MaxRunners: 6}
	c := s.Pools["a"]
	c.Repository = "c"
	s.Pools["c"] = c
	s.Groups.ByPool["c"] = "x"
	plan, err := Build(s, o)
	if err != nil || len(plan.Assignments) != 6 || counts(plan)["b"] != 4 {
		t.Fatal(plan, err)
	}
	// Retained disk dominates y even with weight two.
	held := Resources{10, 10, 3500, 1}
	s.Charges = []Charge{{ID: "held", Pool: "b", Host: "h", Resources: held}}
	s.Groups.Ranking["y"] = GroupRanking{Weight: 2, Charged: held}
	s.Groups.Remaining["y"] = Resources{5990, 5990, 2500, 5}
	plan, err = Build(s, o)
	if err != nil || len(plan.Assignments) != 2 || counts(plan)["b"] != 0 {
		t.Fatal(plan, err)
	}
	delete(s.Groups.Ranking, "x")
	if _, err := Build(s, o); err == nil {
		t.Fatal("accepted partial ranking")
	}
}
