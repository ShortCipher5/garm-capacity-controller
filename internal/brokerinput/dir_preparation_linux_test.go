//go:build linux

package brokerinput

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type preparationCall struct {
	count      int
	generation uint64
	sequence   int64
	pool, id   string
	until      time.Time
}

func (c *preparationCall) ReadDirPreparationEligibility(_ context.Context, _ uint64, id string, job int64) (bool, error) {
	if job <= 0 {
		return false, capacitybroker.ErrSnapshot
	}
	return id != pool, nil
}

type unavailableEligibility struct{ *preparationCall }

func (unavailableEligibility) ReadDirPreparationEligibility(context.Context, uint64, string, int64) (bool, error) {
	return false, tier1writer.ErrConflict
}

func (c *preparationCall) PlanDirPreparation(_ context.Context, g uint64, seq int64, p, id string, until time.Time) error {
	*c = preparationCall{c.count + 1, g, seq, p, id, until}
	return nil
}

func preparationView(t *testing.T) (tier1writer.PlanningStateResponse, garmapi.DemandObservation, capacitybroker.Options) {
	t.Helper()
	s, obs, _, opt := enrolledCycleFixture(t)
	p := s.PoolProfiles[pool]
	p.SizeProfile = "small"
	s.PoolProfiles[pool] = p
	s.Policy.Repositories[0].Pools[0].MinPrepared = 1
	s.Policy.Repositories[0].Pools[0].MaxRunners = 1
	s.Config.Global = p.Resources
	return tier1writer.PlanningStateResponse{Generation: 1, ConcurrentDirPools: true, State: s, PreparationPools: map[string]string{pool: "host"}, WorkflowBoundPools: map[string]bool{pool: true}, LaneRoutes: map[string]tier1writer.LanePlanningRoute{pool: {Host: "host", Group: "group", Workflows: []int64{42}}}}, obs, opt
}

func retainPreparation(v *tier1writer.PlanningStateResponse) admission.DirPreparation {
	p := admission.DirPreparation{ID: strings.Repeat("a", 64), Pool: pool, Host: "host", Repository: repo, Profile: "small", GroupID: "group", Size: scSize, Generation: 1, BackingDigest: strings.Repeat("b", 64), State: "prepared"}
	v.State.DirPreparations = []admission.DirPreparation{p}
	v.Charges = []admission.BrokerPlanningCharge{{ID: "preparation:" + p.ID, Host: p.Host, Pool: pool, Resources: p.Size}}
	v.State.Allocated = admission.Allocations{Global: scSize, Hosts: map[string]admission.Resources{"host": scSize}, Pools: map[string]admission.Resources{pool: scSize}, HostPools: map[string]map[string]admission.Resources{"host": {pool: scSize}}}
	return p
}

func TestPreparationPlanOnlyAfterDemandWithPressureAndScopeFence(t *testing.T) {
	v, obs, opt := preparationView(t)
	var c preparationCall
	run := func(veto ActivePlacementVeto, guard PreparationGuard) error {
		_, err := planDirPreparation(t.Context(), &c, v, obs, opt, veto, guard, false)
		return err
	}
	if err := run(nil, nil); err != nil || c.count != 0 {
		t.Fatalf("prepared ahead of job %v %+v", err, c)
	}
	obs.Jobs = nil
	if _, batch, err := enrolledCycle(activeIdleTargets(v, obs), v.Charges, obs, obs.SourceIdentity(), opt, time.Minute); err != nil || len(batch.Grants) != 0 {
		t.Fatal("prepared target became stock grant")
	}
	v.SuspendedDirPools = map[string]bool{pool: true}
	if err := run(nil, nil); err != nil || c.count != 0 {
		t.Fatal("prepared on suspended pool", err)
	}
	v.SuspendedDirPools = nil
	deadline := time.Now().Add(20 * time.Second)
	veto := func(_ context.Context, _ tier1writer.PlanningStateResponse, g []admission.BrokerGrantSpec) (time.Time, error) {
		if len(g) != 1 || g[0].Authority.PoolID != pool || g[0].Host != "host" || g[0].HostBindingSequence != 4 {
			t.Fatal("unbound pressure scope")
		}
		return deadline, nil
	}
	denied := func(context.Context, tier1writer.PlanningStateResponse, []admission.BrokerGrantSpec) (time.Time, error) {
		return time.Time{}, ErrPlacementPressureHeld
	}
	if !errors.Is(run(denied, nil), ErrPlacementPressureHeld) || c.count != 0 {
		t.Fatal("ignored pressure")
	}
	if !errors.Is(run(veto, func(string) error { return tier1writer.ErrFenced }), tier1writer.ErrFenced) || c.count != 0 {
		t.Fatal("dispatched after gateway scope drift")
	}
	if err := run(veto, nil); err != nil || c.count != 1 || c.pool != pool || c.id != "" || c.sequence != v.State.Sequence || c.generation != v.Generation || !c.until.Equal(deadline) {
		t.Fatalf("preparation request %+v %v", c, err)
	}
	p := retainPreparation(&v)
	if err := run(nil, nil); err != nil || c.count != 1 {
		t.Fatalf("duplicate preparation %+v %v", c, err)
	}
	v.State.Policy.Repositories[0].Pools[0].MinPrepared = 0
	v.State.DirPreparations[0].State = "preparing"
	v.State.DirPreparations[0].BackingDigest = ""
	if err := run(nil, nil); err != nil || c.count != 2 || c.id != p.ID || v.State.Allocated.Global != scSize {
		t.Fatal("cancellation request lost its original charge")
	}
	v.State.DirPreparations[0] = p
	if err := run(denied, nil); err != nil || c.count != 3 || c.id != p.ID || v.State.Allocated.Global != scSize {
		t.Fatalf("exact withdrawal not requested %+v %v", c, err)
	}
}

func TestPreparationTransferUsesApprovedJobAtFullCapacity(t *testing.T) {
	v, obs, opt := preparationView(t)
	retainPreparation(&v)
	job := repo + ":1"
	for _, tc := range []struct {
		state string
		def   int64
		count int
	}{
		{"preparing", 42, 0}, {"withdrawing", 42, 0}, {"prepared", 43, 0}, {"prepared", 42, 1},
	} {
		v.State.DirPreparations[0].State = tc.state
		plan, _, err := SelectStockLane(v, obs, map[string]int64{job: tc.def}, opt.Now)
		if err != nil || len(plan.Assignments) != tc.count || len(plan.CoveredByIdle) != 0 || len(plan.CoveredByGrant) != 0 {
			t.Fatalf("%v %+v %v", tc, plan, err)
		}
		if tc.count == 1 {
			a := plan.Assignments[0]
			if a.Host != "host" || a.Pool != pool || a.JobID != job || a.Warm || a.Resources != resources(scSize) || len(plan.RemainingJobs) != 0 {
				t.Fatalf("wrong handoff %+v", plan)
			}
		}
	}
	if len(obs.Jobs) != 1 || v.State.Allocated.Global != scSize {
		t.Fatal("planning altered caller")
	}
	obs.Jobs[0].CreatedAt = opt.Now.Add(time.Minute)
	if _, _, err := SelectStockLane(v, obs, map[string]int64{job: 42}, opt.Now); err == nil {
		t.Fatal("matched future job before stock validation")
	}
	obs.Jobs[0].CreatedAt = obs.StartedAt
	v.Charges = nil
	if _, _, err := SelectStockLane(v, obs, map[string]int64{job: 42}, opt.Now); err == nil {
		t.Fatal("matched uncharged preparation")
	}
}

type allPreparationEligible struct{ *preparationCall }

func (allPreparationEligible) ReadDirPreparationEligibility(context.Context, uint64, string, int64) (bool, error) {
	return true, nil
}

func TestPreparationCompetingDemandRequestsPositiveWithdrawal(t *testing.T) {
	t.Run("overlapping labels", func(t *testing.T) { testPreparationCompetitor(t, repo) })
	t.Run("other repository with locked local job", func(t *testing.T) { testPreparationCompetitor(t, scRepoB) })
}

func testPreparationCompetitor(t *testing.T, otherRepo string) {
	v, _, opt := preparationView(t)
	_, _, source := scStock(t, []scPool{{pool, repo, false}, {scPoolB, otherRepo, false}}, []string{scPoolB}, nil, "linux")
	obs, err := source.Observe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	v.State.PendingBirthPools = map[string]admission.PendingBirthPool{}
	for _, remote := range obs.Pools {
		v.State.Config.Pools[remote.ID] = v.State.Config.Pools[pool]
		v.State.PendingBirthPools[remote.ID] = admission.PendingBirthPool{Host: "host", Repository: remote.RepositoryID, SourceIdentity: obs.SourceIdentity(), PoolFingerprint: remote.OwnershipFingerprint, SizeProfile: "small", Resources: scSize}
	}
	v.State.PoolProfiles = nil
	competitor := admission.BrokerPoolPolicy{ID: scPoolB, MaxRunners: 1}
	var target *admission.BrokerPoolPolicy
	if otherRepo == repo {
		v.State.Policy.Repositories[0].Pools = append(v.State.Policy.Repositories[0].Pools, competitor)
		target = &v.State.Policy.Repositories[0].Pools[1]
		if len(obs.Jobs) != 1 || len(obs.Jobs[0].CandidatePoolIDs) != 2 {
			t.Fatal("expected overlapping labels")
		}
	} else {
		v.State.Policy.Repositories = append(v.State.Policy.Repositories, admission.BrokerRepositoryPolicy{ID: otherRepo, Weight: 1, MaxRunners: 1, Pools: []admission.BrokerPoolPolicy{competitor}})
		target = &v.State.Policy.Repositories[1].Pools[0]
	}
	v.WorkflowBoundPools[scPoolB] = true
	opt.Now = time.Now()
	var c preparationCall
	p := retainPreparation(&v)
	obs.Jobs[0].Locked = true
	if _, err := planDirPreparation(t.Context(), &c, v, obs, opt, nil, nil, false); err != nil || c.count != 0 {
		t.Fatal("stock lock triggered withdrawal")
	}
	obs.Jobs[0].Locked = false
	target.MaxRunners = 0
	if _, err := planDirPreparation(t.Context(), &c, v, obs, opt, nil, nil, false); err != nil || c.count != 0 {
		t.Fatal("paused competitor triggered withdrawal")
	}
	target.MaxRunners = 1
	if _, err := planDirPreparation(t.Context(), unavailableEligibility{&c}, v, obs, opt, nil, nil, false); !errors.Is(err, tier1writer.ErrConflict) || c.count != 0 {
		t.Fatal("unknown eligibility triggered withdrawal")
	}
	var planner preparationPlanner = &c
	if otherRepo == repo {
		if _, err := planDirPreparation(t.Context(), allPreparationEligible{&c}, v, obs, opt, nil, nil, false); err != nil || c.count != 0 {
			t.Fatalf("matching image withdrawn %v", err)
		}
	} else {
		obs.Jobs = append(obs.Jobs, garmapi.QueuedJob{RepositoryID: repo, WorkflowJobID: 2, Locked: true, CreatedAt: obs.StartedAt, CandidatePoolIDs: []string{pool}})
		planner = allPreparationEligible{&c}
	}
	if _, err := planDirPreparation(t.Context(), planner, v, obs, opt, nil, nil, false); err != nil || c.count != 1 || c.id != p.ID || c.pool != pool {
		t.Fatalf("competing job blocked %+v %v", c, err)
	}
}

func TestPreparationShrinkingCeilings(t *testing.T) {
	v, _, opt := preparationView(t)
	_, _, source := scStock(t, []scPool{{pool, repo, false}, {scPoolB, repo, false}}, []string{scPoolB}, nil, "linux")
	obs, err := source.Observe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	opt.Now = time.Now()
	s := &v.State
	s.PendingBirthPools = map[string]admission.PendingBirthPool{}
	s.PoolProfiles = nil
	for _, remote := range obs.Pools {
		s.Config.Pools[remote.ID] = s.Config.Pools[pool]
		s.PendingBirthPools[remote.ID] = admission.PendingBirthPool{Host: "host", Repository: repo, SourceIdentity: obs.SourceIdentity(), PoolFingerprint: remote.OwnershipFingerprint, SizeProfile: "small", Resources: scSize}
	}
	r := &s.Policy.Repositories[0]
	r.MaxRunners = 2
	r.Pools = append(r.Pools, admission.BrokerPoolPolicy{ID: scPoolB, MaxRunners: 1, MinPrepared: 1})
	v.WorkflowBoundPools[scPoolB] = true
	v.PreparationPools[scPoolB] = "host"
	v.LaneRoutes[scPoolB] = v.LaneRoutes[pool]
	a := retainPreparation(&v)
	b := a
	b.ID, b.Pool = strings.Repeat("d", 64), scPoolB
	s.DirPreparations = append(s.DirPreparations, b)
	v.Charges = append(v.Charges, admission.BrokerPlanningCharge{ID: "preparation:" + b.ID, Pool: b.Pool, Host: "host", Resources: scSize})
	total := admission.Resources{CPU: 2000, RAM: 2000, Disk: 2000, Runners: 2}
	s.Allocated.Global, s.Allocated.Hosts["host"], s.Config.Global = total, total, total
	s.Allocated.Pools[b.Pool], s.Allocated.HostPools["host"][b.Pool] = scSize, scSize
	g := admission.ServerGroup{ID: "44444444-4444-4444-8444-444444444444", Name: "test", Hosts: []string{"host"}, Repositories: []string{repo}, Pools: []string{}, Limit: total}
	s.Policy.Groups = []admission.ServerGroup{g}
	run := func(expected string) {
		t.Helper()
		var c preparationCall
		if _, err := planDirPreparation(t.Context(), &c, v, obs, opt, nil, nil, false); err != nil || c.pool != expected || c.count > 1 || c.count == 1 && c.id == "" {
			t.Fatalf("wanted withdrawal %q got %+v %v", expected, c, err)
		}
		if s.Allocated.Global != total || s.Allocated.Pools[a.Pool] != scSize || s.Allocated.Pools[b.Pool] != scSize {
			t.Fatal("withdrawal proposal changed charges")
		}
	}
	run("")
	r.MaxRunners = 1
	first := min(pool, scPoolB)
	run(first)
	s.DirPreparations[0], s.DirPreparations[1] = b, a
	run(first)
	jobs := map[string]int64{queuedKey(obs.Jobs[0]): 42}
	if plan, _, err := SelectStockLane(v, obs, jobs, opt.Now); err != nil || len(plan.Assignments) != 0 {
		t.Fatalf("over-budget transfer %+v %v", plan, err)
	}
	s.DirPreparations[0].State = "withdrawing"
	run("")
	s.DirPreparations[0].State = "preparing"
	s.DirPreparations[0].BackingDigest = ""
	run(scPoolB)
	s.DirPreparations[0] = b
	r.MaxRunners = 2
	s.Policy.Groups[0].Limit.Disk = 0
	run("")
	s.Policy.Groups[0].Limit.Runners = 1
	run(first)
	// A proposed grant must not hide a required withdrawal, even if
	// grant redemption would be refused against the full ledger.
	var beforeGrant preparationCall
	if changed, err := planDirPreparation(t.Context(), &beforeGrant, v, obs, opt, nil, nil, true); err != nil || !changed || beforeGrant.pool != first || beforeGrant.id == "" {
		t.Fatalf("missed shrink before issue %+v %v", beforeGrant, err)
	}
	s.Policy.Groups[0].Limit = total
	if changed, err := planDirPreparation(t.Context(), &beforeGrant, v, obs, opt, nil, nil, true); err != nil || changed || beforeGrant.count != 1 {
		t.Fatalf("preparation outranked eligible grant %+v %v", beforeGrant, err)
	}
	s.Policy.Groups[0].ProfileLimits = map[string]int64{"small": 1}
	run(first)
	s.Policy.Groups[0].ProfileLimits = nil
	s.Config.Global = scSize
	run(first)
	s.Config.Global = total
	host := s.Config.Hosts["host"]
	host.Budget.CPU = 1000
	s.Config.Hosts["host"] = host
	run(first)
	host.Budget = total
	s.Config.Hosts["host"] = host
	cfg := s.Config.Pools[b.Pool]
	cfg.Budget.RAM = 500
	s.Config.Pools[b.Pool] = cfg
	run(b.Pool)
}

func TestPreparationInventoryHoldOnlyAllowsExplicitWithdrawal(t *testing.T) {
	v, obs, opt := preparationView(t)
	p := retainPreparation(&v)
	var c preparationCall
	run := func(g PreparationGuard) error { return withdrawStoppedPreparation(t.Context(), &c, v, obs, opt, g) }
	v.State.Ready = false
	if err := run(nil); err != nil || c.count != 0 {
		t.Fatal("hold alone triggered withdrawal", err)
	}
	target := &v.State.Policy.Repositories[0].Pools[0]
	target.MinPrepared = 0
	if err := run(func(string) error { return tier1writer.ErrFenced }); !errors.Is(err, tier1writer.ErrFenced) || c.count != 0 {
		t.Fatal("gateway fence ignored", err)
	}
	v.Charges[0].ID = "foreign"
	if err := run(nil); err == nil || c.count != 0 {
		t.Fatal("missing charge accepted")
	}
	v.Charges[0].ID = "preparation:" + p.ID
	fingerprint := obs.Pools[0].OwnershipFingerprint
	obs.Pools[0].OwnershipFingerprint = "foreign"
	if err := run(nil); err == nil || c.count != 0 {
		t.Fatal("changed pool accepted")
	}
	obs.Pools[0].OwnershipFingerprint = fingerprint
	if err := run(nil); err != nil || c.count != 1 || c.id != p.ID || c.pool != p.Pool || c.generation != p.Generation || c.sequence != v.State.Sequence || v.State.Allocated.Global != p.Size {
		t.Fatal("explicit withdrawal refused", c, err)
	}
	target.MinPrepared = 1
	host := v.State.Config.Hosts[p.Host]
	host.Mode = "draining"
	v.State.Config.Hosts[p.Host] = host
	if err := run(nil); err != nil || c.count != 2 || c.id != p.ID {
		t.Fatal("drain refused", err)
	}
	v.State.DirPreparations[0].State = "withdrawing"
	if err := run(nil); err != nil || c.count != 2 {
		t.Fatal("duplicate withdrawal", err)
	}
}
