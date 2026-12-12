package admission

import (
	"testing"
	"time"
)

func TestGroupRankPolicyCAS(t *testing.T) {
	cfg := fixture(time.Now())
	s := sqliteFixtureStore(t, cfg, true)
	g := ServerGroup{ID: "11111111-1111-4111-8111-111111111111", Name: "West", Hosts: []string{"a"}, Repositories: []string{}, Pools: []string{}, Limit: cfg.Global, Weight: 4, Priority: 8}
	p := BrokerPolicy{Repositories: []BrokerRepositoryPolicy{}, Groups: []ServerGroup{g}}
	if err := s.ReplaceBrokerPolicy(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	saved, err := s.BrokerPolicy(t.Context())
	if err != nil || len(saved.Groups) != 1 || saved.Groups[0].Priority != 8 || saved.Groups[0].Weight != 4 {
		t.Fatal(saved, err)
	}
	saved.Groups[0].Priority = 1_000_001
	if ValidateBrokerPolicy(saved) == nil {
		t.Fatal("unbounded priority")
	}
	saved.Groups[0].Priority = 0
	saved.Groups[0].Weight = 1_000_001
	if ValidateBrokerPolicy(saved) == nil {
		t.Fatal("unbounded weight")
	}
	saved.Groups[0].Weight = 0
	if err := s.ReplaceBrokerPolicy(t.Context(), saved); err != nil {
		t.Fatal(err)
	}
	child := g
	child.ID = "22222222-2222-4222-8222-222222222222"
	child.ParentID = g.ID
	saved.Groups = append(saved.Groups, child)
	if ValidateBrokerPolicy(saved) == nil {
		t.Fatal("ranked subdivision")
	}
	saved.Groups[1].Priority, saved.Groups[1].Weight = 0, 0
	if err := ValidateBrokerPolicy(saved); err != nil {
		t.Fatal(err)
	}
}
