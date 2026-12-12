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
	if err := run(nil, nil); err != nil || c.count != 1 {
		t.Fatal("withdrew uncertain original")
	}
	v.State.DirPreparations[0].State = "prepared"
	if err := run(denied, nil); err != nil || c.count != 2 || c.id != p.ID || v.State.Allocated.Global != scSize {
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
	v.Charges = nil
	if _, _, err := SelectStockLane(v, obs, map[string]int64{job: 42}, opt.Now); err == nil {
		t.Fatal("matched uncharged preparation")
	}
}

func TestPreparationCompetingDemandRequestsPositiveWithdrawal(t *testing.T) {
	v, _, opt := preparationView(t)
	_, _, source := scStock(t, []scPool{{pool, repo, false}, {scPoolB, scRepoB, false}}, []string{scPoolB}, nil)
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
	v.State.Policy.Repositories = append(v.State.Policy.Repositories, admission.BrokerRepositoryPolicy{ID: scRepoB, Weight: 1, MaxRunners: 1, Pools: []admission.BrokerPoolPolicy{{ID: scPoolB, MaxRunners: 1}}})
	v.WorkflowBoundPools[scPoolB] = true
	opt.Now = time.Now()
	var c preparationCall
	p := retainPreparation(&v)
	if err := planDirPreparation(t.Context(), &c, v, obs, opt, nil, nil); err != nil || c.count != 1 || c.id != p.ID || c.pool != pool {
		t.Fatalf("competing job blocked %+v %v", c, err)
	}
}
