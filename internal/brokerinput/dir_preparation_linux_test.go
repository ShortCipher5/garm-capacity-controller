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
		return planDirPreparation(t.Context(), &c, v, obs, opt, veto, guard)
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
	if err := planDirPreparation(t.Context(), &c, v, obs, opt, nil, nil); err != nil || c.count != 0 {
		t.Fatal("stock lock triggered withdrawal")
	}
	obs.Jobs[0].Locked = false
	target.MaxRunners = 0
	if err := planDirPreparation(t.Context(), &c, v, obs, opt, nil, nil); err != nil || c.count != 0 {
		t.Fatal("paused competitor triggered withdrawal")
	}
	target.MaxRunners = 1
	if err := planDirPreparation(t.Context(), unavailableEligibility{&c}, v, obs, opt, nil, nil); !errors.Is(err, tier1writer.ErrConflict) || c.count != 0 {
		t.Fatal("unknown eligibility triggered withdrawal")
	}
	var planner preparationPlanner = &c
	if otherRepo == repo {
		if err := planDirPreparation(t.Context(), allPreparationEligible{&c}, v, obs, opt, nil, nil); err != nil || c.count != 0 {
			t.Fatalf("matching image withdrawn %v", err)
		}
	} else {
		obs.Jobs = append(obs.Jobs, garmapi.QueuedJob{RepositoryID: repo, WorkflowJobID: 2, Locked: true, CreatedAt: obs.StartedAt, CandidatePoolIDs: []string{pool}})
		planner = allPreparationEligible{&c}
	}
	if err := planDirPreparation(t.Context(), planner, v, obs, opt, nil, nil); err != nil || c.count != 1 || c.id != p.ID || c.pool != pool {
		t.Fatalf("competing job blocked %+v %v", c, err)
	}
}
