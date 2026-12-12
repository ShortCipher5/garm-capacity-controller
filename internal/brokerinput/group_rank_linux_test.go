package brokerinput

import (
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
)

func TestGroupRankSnapshotUsesDisjointCharges(t *testing.T) {
	s, profiles, opt := ledgerFixture()
	a := admission.ServerGroup{ID: "33333333-3333-4333-8333-333333333333", Name: "Outer", Hosts: []string{"host"}, Repositories: []string{repo}, Pools: []string{}, Limit: s.Config.Global}
	b := a
	b.ID = "44444444-4444-4444-8444-444444444444"
	b.Name = "Sub"
	b.ParentID = a.ID
	s.Policy.Groups = []admission.ServerGroup{a, b}
	held := profiles[pool].Size
	s.Allocated = admission.Allocations{Global: held, Hosts: map[string]admission.Resources{"host": held}, Pools: map[string]admission.Resources{pool: held}}
	charges := []admission.BrokerPlanningCharge{{ID: "lane:retained", Host: "host", Pool: pool, Resources: held}}
	prior, err := ledgerSnapshot(s, charges, profiles, opt)
	if err != nil || prior.Groups.Ranking != nil {
		t.Fatalf("legacy %v", err)
	}
	s.Policy.Groups[0].Priority = 8
	s.Policy.Groups[0].Weight = 5
	snap, err := ledgerSnapshot(s, charges, profiles, opt)
	if err != nil {
		t.Fatal(err)
	}
	ranks := snap.Groups.Ranking
	if snap.Revision == prior.Revision || len(ranks) != 2 || ranks[a.ID] != (capacitybroker.GroupRanking{Priority: 8, Weight: 5, Charged: resources(held)}) || ranks[""].Charged != (capacitybroker.Resources{}) || snap.Groups.Remaining[a.ID][3] != 3 || snap.Groups.Remaining[b.ID][3] != 3 {
		t.Fatal(snap.Groups)
	}
	s.Allocated.Global.CPU--
	if _, err := ledgerSnapshot(s, charges, profiles, opt); err == nil {
		t.Fatal("accepted inconsistent group totals")
	}
}

func TestGroupRankStockQueueSelectsEligiblePoolWithinSharedHost(t *testing.T) {
	s, profiles, opt := ledgerFixture()
	_, _, obs, _ := fixture()
	s.Config.Pools[scPoolB] = s.Config.Pools[pool]
	profiles[scPoolB] = profiles[pool]
	s.Policy.Repositories[0].Pools = append(s.Policy.Repositories[0].Pools, admission.BrokerPoolPolicy{ID: scPoolB, MaxRunners: 2})
	g := admission.ServerGroup{ID: "33333333-3333-4333-8333-333333333333", Name: "East", Hosts: []string{"host"}, Repositories: []string{}, Pools: []string{pool}, Limit: s.Config.Global}
	h := g
	h.ID = "44444444-4444-4444-8444-444444444444"
	h.Name = "West"
	h.Pools = []string{scPoolB}
	h.Priority = 7
	s.Policy.Groups = []admission.ServerGroup{g, h}
	p := obs.Pools[0]
	p.ID = scPoolB
	obs.Pools = append(obs.Pools, p)
	r := obs.Supply[0]
	r.PoolID = scPoolB
	obs.Supply = append(obs.Supply, r)
	obs.Jobs[0].CandidatePoolIDs = append(obs.Jobs[0].CandidatePoolIDs, scPoolB)
	check := func(want string) {
		t.Helper()
		snap, err := ledgerSnapshot(s, nil, profiles, opt)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := Stock(snap, s.Policy, obs, opt)
		if err != nil || len(plan.Assignments) != 1 || plan.Assignments[0].Pool != want || plan.Assignments[0].JobID != repo+":1" {
			t.Fatalf("want pool %s got %+v %v", want, plan, err)
		}
	}
	check(scPoolB)
	s.Policy.Groups[1].Limit.Runners = 0
	check(pool)
}
