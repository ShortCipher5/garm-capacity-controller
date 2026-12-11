package brokerinput

import (
	"errors"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"strings"
	"sync"
	"testing"
	"time"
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
	charged, ok := after.Policy.GroupCharged(after.Policy.Groups[0].ID, after.Allocated)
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
	used, ok := after.Policy.GroupCharged(after.Policy.Groups[0].ID, after.Allocated)
	if !ok || used != scSize || after.Allocated.Global != scSize || after.Policy.Groups[0].Limit.Runners != 0 || len(after.Reservations) != 0 || len(after.Grants) != 1 || !after.Grants[0].Superseded() {
		t.Fatalf("lost commitment or created runner: charge=%+v global=%+v reservations=%d grants=%+v", used, after.Allocated.Global, len(after.Reservations), after.Grants)
	}
}

func TestMixedSizesConcurrentDemandUsesSharedDiskAndSizeBudgets(t *testing.T) {
	pools := []scPool{{scPoolA, scRepoA, false}, {scPoolB, scRepoB, false}, {scPoolC, scRepoC, false}}
	heavy := admission.Resources{CPU: 2000, RAM: 1750, Disk: 1700, Runners: 1}
	for _, tc := range []struct {
		name      string
		disk      int64
		small     int64
		wantSmall int64
	}{
		{"aggregate small cap across pools", 4000, 1, 1},
		{"disk cap across hosts", 2900, 4, 1},
		{"mixed three-slot group", 4000, 3, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			jobs := []string{scPoolA, scPoolB, scPoolC, scPoolB, scPoolC, scPoolA}
			stock, trust, source := scStock(t, pools, jobs, nil)
			s, path := sizedSharedCapacityStore(t, stock, trust, pools, nil, map[string]admission.Resources{"host-a": {CPU: 1000, RAM: 4000, Disk: 4000, Runners: 4}, "host-b": {CPU: 4000, RAM: 4000, Disk: 4000, Runners: 4}}, map[string]fixtureProfile{scPoolC: {"heavy", heavy}})
			policy, err := s.BrokerPolicy(ctx)
			if err != nil {
				t.Fatal(err)
			}
			policy.Repositories[2].Priority = 10
			policy.Groups = []admission.ServerGroup{{ID: "33333333-3333-4333-8333-333333333333", Name: "Builds", Hosts: []string{"host-a", "host-b"}, Repositories: []string{scRepoA, scRepoB}, Pools: []string{scPoolC}, Limit: admission.Resources{CPU: 4000, RAM: 4000, Disk: tc.disk, Runners: 4}, ProfileLimits: map[string]int64{"small": tc.small, "heavy": 1}}}
			if err := s.ReplaceBrokerPolicy(ctx, policy); err != nil {
				t.Fatal(err)
			}
			opt := capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 8}
			obs, err := source.Observe(ctx)
			if err != nil {
				t.Fatal(err)
			}
			state, charges, err := s.ReadBrokerPlanningState(ctx)
			if err != nil {
				t.Fatal(err)
			}
			opt.Now = time.Now().UTC()
			plan, batch, err := enrolledCycle(state, charges, obs, source.SourceIdentity(), opt, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			if len(plan.Assignments) != int(tc.wantSmall)+1 || plan.Assignments[0].Pool != scPoolC || plan.Assignments[0].Host != "host-b" {
				t.Fatalf("assignments %+v", plan.Assignments)
			}
			if len(plan.RemainingJobs) != len(jobs)-len(plan.Assignments) {
				t.Fatalf("unserved jobs %+v", plan.RemainingJobs)
			}
			// Two independent SQLite connections race for the entire planned batch.
			other, err := admission.OpenSQLite(path, admission.Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			start := make(chan struct{})
			results := make(chan error, 2)
			var wg sync.WaitGroup
			for i, store := range []*admission.SQLiteStore{s, other} {
				batchCopy := batch
				batchCopy.ID = strings.Repeat(fmt.Sprint(i+1), 64)
				wg.Go(func() { <-start; _, err := store.IssueBrokerGrants(ctx, batchCopy); results <- err })
			}
			close(start)
			wg.Wait()
			close(results)
			accepted := 0
			for err := range results {
				if err == nil {
					accepted++
				} else if !errors.Is(err, admission.ErrBrokerConflict) && !errors.Is(err, admission.ErrBrokerGrant) {
					t.Fatal(err)
				}
			}
			if accepted != 1 {
				t.Fatalf("%d batches accepted", accepted)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if err := other.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := admission.OpenSQLite(path, admission.Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			after, err := reopened.ReadBrokerGrantState(ctx)
			if err != nil {
				t.Fatal(err)
			}
			expected := admission.Resources{CPU: heavy.CPU + tc.wantSmall*scSize.CPU, RAM: heavy.RAM + tc.wantSmall*scSize.RAM, Disk: heavy.Disk + tc.wantSmall*scSize.Disk, Runners: 1 + tc.wantSmall}
			charged, ok := after.Policy.GroupCharged(after.Policy.Groups[0].ID, after.Allocated)
			if !ok || charged != expected || after.Allocated.Global != expected || after.Allocated.Pools[scPoolC] != heavy {
				t.Fatalf("charged %+v, expected %+v", after.Allocated, expected)
			}
			for _, pool := range []string{scPoolA, scPoolB, scPoolC} {
				size := after.PoolProfiles[pool].Resources
				if _, err := reopened.Admit(ctx, admission.Request{Key: "additional-" + pool, Pool: pool, Host: "host-b", Resources: size}); !errors.Is(err, admission.ErrDenied) {
					t.Fatalf("excess admission %s: %v", pool, err)
				}
			}
		})
	}
}

func TestSharedHostAttributesConcurrentMixedSizeGroupsAndKeepsPhysicalCap(t *testing.T) {
	ctx := t.Context()
	pools := []scPool{{scPoolA, scRepoA, false}, {scPoolB, scRepoB, false}}
	stock, trust, source := scStock(t, pools, []string{scPoolA, scPoolB, scPoolB}, nil)
	heavy := admission.Resources{CPU: 2000, RAM: 1600, Disk: 1700, Runners: 1}
	hostBudget := admission.Resources{CPU: 3000, RAM: 4000, Disk: 4000, Runners: 4}
	s, path := sizedSharedCapacityStore(t, stock, trust, pools, nil, map[string]admission.Resources{"shared": hostBudget}, map[string]fixtureProfile{scPoolB: {"heavy", heavy}})
	policy, err := s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const build = "33333333-3333-4333-8333-333333333333"
	const release = "44444444-4444-4444-8444-444444444444"
	policy.Groups = []admission.ServerGroup{
		{ID: build, Name: "Build", Hosts: []string{"shared"}, Repositories: []string{scRepoA}, Pools: []string{}, Limit: hostBudget},
		{ID: release, Name: "Release", Hosts: []string{"shared"}, Repositories: []string{}, Pools: []string{scPoolB}, Limit: hostBudget},
	}
	if err := s.ReplaceBrokerPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	state, charges, err := s.ReadBrokerPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	obs, err := source.Observe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	plan, _, err := enrolledCycle(state, charges, obs, source.SourceIdentity(), capacitybroker.Options{Now: time.Now(), MaxAge: time.Minute, MaxAssignments: 4}, time.Minute)
	if err != nil || len(plan.Assignments) != 2 || len(plan.RemainingJobs) != 1 || plan.Assignments[0].Pool == plan.Assignments[1].Pool {
		t.Fatalf("shared host plan: %+v, %v", plan, err)
	}
	other, err := admission.OpenSQLite(path, admission.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	place := func(store *admission.SQLiteStore, pool, name string, size admission.Resources) error {
		req := sharedPlacement(pool, name)
		req.Hosts = []string{"shared"}
		req.Resources = size
		_, err := store.AdmitPlacement(ctx, req)
		return err
	}
	start := make(chan struct{})
	smallDone, heavyDone := make(chan error, 1), make(chan error, 1)
	go func() { <-start; smallDone <- place(s, scPoolA, "small-first", scSize) }()
	go func() { <-start; heavyDone <- place(other, scPoolB, "heavy-first", heavy) }()
	close(start)
	smallErr, heavyErr := <-smallDone, <-heavyDone
	if smallErr != nil || heavyErr != nil {
		t.Fatalf("independent groups with physical room: small=%v heavy=%v", smallErr, heavyErr)
	}
	if err := place(s, scPoolA, "another-small", scSize); !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("physical CPU ceiling bypassed: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := admission.OpenSQLite(path, admission.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	after, _, err := reopened.ReadBrokerPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byGroup, ok := after.Policy.GroupCharges(after.Allocated)
	expected := admission.Resources{CPU: 3000, RAM: 2600, Disk: 2700, Runners: 2}
	if !ok || byGroup[build] != scSize || byGroup[release] != heavy || after.Allocated.Hosts["shared"] != expected || after.Allocated.Global != expected {
		t.Fatalf("group charges %+v physical %+v", byGroup, after.Allocated)
	}
	if details := after.GroupChargeDetails(); len(details) != 2 {
		t.Fatalf("lost shared-host charge details: %+v", details)
	}
	// Moving an occupied host to exclusive membership cannot reattribute old charges.
	changed := after.Policy
	changed.Groups = changed.Groups[:1]
	if err := reopened.ReplaceBrokerPolicy(ctx, changed); !errors.Is(err, admission.ErrGroupMembership) {
		t.Fatalf("moved retained charges: %v", err)
	}
}

func TestMixedSizeGroupsRaceForLastSharedHostHeadroom(t *testing.T) {
	ctx := t.Context()
	pools := []scPool{{scPoolA, scRepoA, false}, {scPoolB, scRepoB, false}}
	stock, trust, _ := scStock(t, pools, nil, nil)
	heavy := admission.Resources{CPU: 2000, RAM: 1500, Disk: 1500, Runners: 1}
	host := admission.Resources{CPU: 2000, RAM: 4000, Disk: 4000, Runners: 4}
	s, path := sizedSharedCapacityStore(t, stock, trust, pools, nil, map[string]admission.Resources{"shared": host}, map[string]fixtureProfile{scPoolB: {"heavy", heavy}})
	policy, err := s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i, g := range []string{"33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"} {
		policy.Groups = append(policy.Groups, admission.ServerGroup{ID: g, Name: "Build " + fmt.Sprint(i+1), Hosts: []string{"shared"}, Repositories: []string{}, Pools: []string{pools[i].id}, Limit: host})
	}
	if err := s.ReplaceBrokerPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	other, err := admission.OpenSQLite(path, admission.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	type result struct {
		index int
		size  admission.Resources
		err   error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for i, store := range []*admission.SQLiteStore{s, other} {
		go func() {
			<-start
			req := sharedPlacement(pools[i].id, fmt.Sprintf("concurrent-%d", i))
			req.Hosts = []string{"shared"}
			if i == 1 {
				req.Resources = heavy
			}
			_, err := store.AdmitPlacement(ctx, req)
			results <- result{i, req.Resources, err}
		}()
	}
	close(start)
	winners := 0
	var accepted result
	for range 2 {
		r := <-results
		if r.err == nil {
			winners++
			accepted = r
		} else if !errors.Is(r.err, admission.ErrDenied) {
			t.Fatal(r.err)
		}
	}
	after, _, err := s.ReadBrokerPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	attributed, ok := after.Policy.GroupCharges(after.Allocated)
	if !ok || winners != 1 || len(after.Reservations) != 1 || after.Allocated.Global != accepted.size || after.Allocated.Hosts["shared"] != accepted.size || attributed[policy.Groups[accepted.index].ID] != accepted.size || attributed[policy.Groups[1-accepted.index].ID] != (admission.Resources{}) {
		t.Fatalf("winners %d charges %+v groups %+v", winners, after.Allocated, attributed)
	}
}

func TestScalingSubdivisionRestrictsPlannerWithinSharedParent(t *testing.T) {
	ctx := t.Context()
	pools := []scPool{{scPoolA, scRepoA, false}, {scPoolB, scRepoB, false}}
	stock, trust, source := scStock(t, pools, []string{scPoolA, scPoolA, scPoolB, scPoolB}, nil)
	budget := admission.Resources{CPU: 4000, RAM: 4000, Disk: 4000, Runners: 4}
	s, _ := sizedSharedCapacityStore(t, stock, trust, pools, nil, map[string]admission.Resources{"shared": budget, "other": budget}, nil)
	p, err := s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const parent = "33333333-3333-4333-8333-333333333333"
	const child = "44444444-4444-4444-8444-444444444444"
	p.Groups = []admission.ServerGroup{
		{ID: parent, Name: "Builders", Hosts: []string{"shared", "other"}, Repositories: []string{scRepoA, scRepoB}, Pools: []string{}, Limit: admission.Resources{CPU: 3000, RAM: 3000, Disk: 3000, Runners: 3}},
		{ID: child, ParentID: parent, Name: "A builds", Hosts: []string{"shared"}, Repositories: []string{scRepoA}, Pools: []string{}, Limit: budget, ProfileLimits: map[string]int64{"small": 1}},
	}
	if err = s.ReplaceBrokerPolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	obs, err := source.Observe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	state, charges, err := s.ReadBrokerPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	plan, batch, err := enrolledCycle(state, charges, obs, source.SourceIdentity(), capacitybroker.Options{Now: time.Now(), MaxAge: time.Minute, MaxAssignments: 8}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, a := range plan.Assignments {
		count[a.Pool]++
		if a.Pool == scPoolA && a.Host != "shared" {
			t.Fatalf("nested host bypass: %+v", a)
		}
	}
	if count[scPoolA] != 1 || count[scPoolB] != 2 || len(plan.RemainingJobs) != 1 {
		t.Fatalf("unexpected mixed plan %+v", plan)
	}
	if _, err := s.IssueBrokerGrants(ctx, batch); err != nil {
		t.Fatal(err)
	}
	after, _, err := s.ReadBrokerPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	groups, ok := after.Policy.GroupCharges(after.Allocated)
	if !ok || groups[parent] != after.Allocated.Global || groups[parent].Runners != 3 || groups[child] != scSize {
		t.Fatalf("nested charge %+v %+v", groups, after.Allocated)
	}
}
