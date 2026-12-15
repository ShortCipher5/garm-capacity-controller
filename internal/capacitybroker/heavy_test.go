package capacitybroker

import (
	"slices"
	"testing"
)

func TestHeavySharedGroups(t *testing.T) {
	s, opt := fixture()
	var review Review
	opt.Review = &review
	s.Groups = &GroupHeadroom{SharedHosts: map[string][]string{}, ByPool: map[string]string{}, Remaining: map[string]Resources{"one": s.Global, "two": s.Global}}
	s.Hosts = map[string]Host{}
	for _, id := range []string{"x", "y", "z"} {
		s.Hosts[id] = Host{Budget: s.Global, AcceptNew: true, HeavyCPU: 1000, HeavyMax: 1}
		s.Groups.SharedHosts[id] = []string{"one", "two"}
	}
	for i, id := range []string{"a", "b", "c", "d", "e"} {
		s.Repositories[id] = Repository{MaxRunners: 1}
		p := s.Pools["a"]
		p.Repository = id
		p.Waiting = 1
		p.Hosts = []string{"x", "y", "z"}
		if id == "a" {
			p.Hosts = []string{"x"}
		}
		if id == "e" {
			p.Size[0]--
		}
		s.Pools[id] = p
		s.Groups.ByPool[id] = []string{"one", "two"}[i%2]
	}
	s.Charges = []Charge{{ID: "retained", Host: "x", Resources: s.Pools["a"].Size}}
	plan, err := Build(s, opt)
	if err != nil || len(plan.Assignments) != 3 || counts(plan)["e"] != 1 || !slices.Contains(review["a"].Reasons, "Host heavy runner limit reached") {
		t.Fatal(plan, review, err)
	}
	seen := map[string]bool{"x": true}
	for _, a := range plan.Assignments {
		if a.Pool == "e" {
			continue
		}
		if seen[a.Host] {
			t.Fatal(plan)
		}
		seen[a.Host] = true
	}
}
