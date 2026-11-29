package brokerinput

import (
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"strings"
	"sync"
	"testing"
)

func TestNamedGroupAdmissionAcrossRepositoriesAndRestart(t *testing.T) {
	ctx := t.Context()
	pools := []scPool{{scPoolA, scRepoA, false}, {scPoolB, scRepoB, false}}
	stock, trust, _ := scStock(t, pools, nil, nil)
	s, path := enrolledSharedCapacityStore(t, stock, trust, pools, nil)
	p, e := s.BrokerPolicy(ctx)
	if e != nil {
		t.Fatal(e)
	}
	p.Groups = []admission.ServerGroup{{ID: "33333333-3333-4333-8333-333333333333", Name: "Shared CI", Hosts: []string{"host"}, Repositories: []string{scRepoA}, Pools: []string{scPoolB}, Limit: admission.Resources{CPU: 1000, RAM: 1000, Runners: 1}}}
	if e = s.ReplaceBrokerPolicy(ctx, p); e != nil {
		t.Fatal(e)
	}
	if e = s.ReplaceBrokerPolicy(ctx, p); !errors.Is(e, admission.ErrBrokerConflict) {
		t.Fatalf("stale edit: %v", e)
	}
	other, e := admission.OpenSQLite(path, admission.Config{})
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	var wg sync.WaitGroup
	start := make(chan struct{})
	var first, second error
	batch := sharedGrantBatch(t, s, "group race", scPoolA)
	wg.Go(func() { <-start; _, first = s.IssueBrokerGrants(ctx, batch) })
	wg.Go(func() { <-start; _, second = other.AdmitPlacement(ctx, sharedPlacement(scPoolB, "competing")) })
	close(start)
	wg.Wait()
	if (first == nil) == (second == nil) {
		t.Fatalf("expected one accepted: %v %v", first, second)
	}
	after, e := other.ReadBrokerGrantState(ctx)
	if e != nil {
		t.Fatal(e)
	}
	charged, ok := after.Policy.Groups[0].Charged(after.Allocated)
	if !ok || charged != scSize || after.Allocated.Global != scSize {
		t.Fatalf("charge %+v", after.Allocated)
	}
	for _, id := range []string{scPoolA, scPoolB} {
		_, e := other.Admit(ctx, admission.Request{Key: "blocked", Pool: id, Host: "host", Resources: scSize})
		if !errors.Is(e, admission.ErrDenied) {
			t.Fatalf("direct over-cap admission %s: %v", id, e)
		}
	}
	p = after.Policy
	p.Groups = []admission.ServerGroup{}
	if e = other.ReplaceBrokerPolicy(ctx, p); !errors.Is(e, admission.ErrGroupMembership) {
		t.Fatalf("deleted charge: %v", e)
	}
	// Older clients needn't know the groups field, but cannot disable it.
	p.Groups = nil
	if e = other.ReplaceBrokerPolicy(ctx, p); e != nil {
		t.Fatal(e)
	}
	p, e = other.BrokerPolicy(ctx)
	if e != nil || len(p.Groups) != 1 {
		t.Fatalf("lost group %+v %v", p, e)
	}
}

func TestGroupLimitReductionRetainsGrantChargesAndBlocksStockRedemption(t *testing.T) {
	ctx := t.Context()
	pools := []scPool{{scPoolA, scRepoA, false}, {scPoolB, scRepoB, false}}
	stock, trust, _ := scStock(t, pools, nil, nil)
	s, path := enrolledSharedCapacityStore(t, stock, trust, pools, nil)
	p, err := s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	g := admission.ServerGroup{ID: "33333333-3333-4333-8333-333333333333", Name: "Shared CI", Hosts: []string{"host"}, Repositories: []string{scRepoA, scRepoB}, Pools: []string{}, Limit: admission.Resources{CPU: scSize.CPU, RAM: scSize.RAM, Runners: 1}}
	p.Groups = []admission.ServerGroup{g}
	if err = s.ReplaceBrokerPolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	batch := sharedGrantBatch(t, s, "cross repo batch", scPoolA)
	batch.Grants = append(batch.Grants, batch.Grants[0])
	batch.Grants[1].Authority = scAuthority(scPoolB)
	if _, err = s.IssueBrokerGrants(ctx, batch); !errors.Is(err, admission.ErrBrokerGrant) {
		t.Fatalf("group cap did not reject entire batch: %v", err)
	}
	state, err := s.ReadBrokerGrantState(ctx)
	if err != nil || len(state.Grants) != 0 || state.Allocated.Global != (admission.Resources{}) {
		t.Fatalf("partial charge on rejected batch: %+v %v", state.Allocated, err)
	}
	if _, err = s.IssueBrokerGrants(ctx, sharedGrantBatch(t, s, "one available slot", scPoolA)); err != nil {
		t.Fatal(err)
	}
	p = state.Policy
	p.Groups[0].Limit.Runners = 0
	if err = s.ReplaceBrokerPolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	other, err := admission.OpenSQLite(path, admission.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	placement := sharedPlacement(scPoolA, "reserved-before-cap-lowered")
	if _, err = other.AdmitStockProviderPlacement(ctx, placement, scAuthority(scPoolA), strings.Repeat("e", 64)); !errors.Is(err, admission.ErrBrokerGrant) {
		t.Fatalf("superseded grant authorized placement: %v", err)
	}
	if _, err = other.IssueBrokerGrants(ctx, sharedGrantBatch(t, other, "new work from other repository", scPoolB)); !errors.Is(err, admission.ErrBrokerGrant) {
		t.Fatalf("ignored reduced group cap: %v", err)
	}
	after, err := other.ReadBrokerGrantState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	used, ok := after.Policy.Groups[0].Charged(after.Allocated)
	if !ok || used != scSize || after.Allocated.Global != scSize || after.Policy.Groups[0].Limit.Runners != 0 || len(after.Reservations) != 0 || len(after.Grants) != 1 || !after.Grants[0].Superseded() {
		t.Fatalf("lost commitment or created runner: charge=%+v global=%+v reservations=%d grants=%+v", used, after.Allocated.Global, len(after.Reservations), after.Grants)
	}
}
