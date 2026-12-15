package brokerinput

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Capture the real provisioner's reserve RPC. The fixture uses a durable
// SQLite grant for its capacity CAS and makes no host storage effects.
type laneSelectionWriter struct {
	laneprovision.WriterLaneAPI
	store  *admission.SQLiteStore
	routes map[string]tier1writer.LanePlanningRoute
}

func (w laneSelectionWriter) ReadPlanningState(ctx context.Context) (tier1writer.PlanningStateResponse, error) {
	s, c, work, e := w.store.ReadNewLanePlanningState(ctx)
	return tier1writer.PlanningStateResponse{Generation: 1, State: s, Charges: c, LaneWork: work, LaneRoutes: w.routes}, e
}
func (w laneSelectionWriter) ReserveDirLane(ctx context.Context, req tier1writer.GuardedDirLaneReserveRequest) (tier1writer.GuardedDirLaneReserveResponse, error) {
	r := req.Reservation
	if req.WaitOnly {
		return tier1writer.GuardedDirLaneReserveResponse{}, admission.ErrDirLaneCapacityHeld
	}
	state, err := w.store.ReadBrokerGrantState(ctx)
	if err != nil {
		return tier1writer.GuardedDirLaneReserveResponse{}, err
	}
	p := state.PoolProfiles[r.Pool]
	at := time.Now().UTC()
	if req.PlanningSequence <= 0 || !at.Before(req.PlanUntil) {
		return tier1writer.GuardedDirLaneReserveResponse{}, admission.ErrBrokerConflict
	}
	_, err = w.store.IssueBrokerGrants(ctx, admission.BrokerGrantBatch{ID: req.OperationID, ExpectedSequence: req.PlanningSequence, PolicyRevision: state.Policy.Revision, EvidenceNotBefore: &at,
		Grants: []admission.BrokerGrantSpec{{Authority: p.Authority, Host: r.Host, HostBindingSequence: state.HostBindings[r.Host].Sequence, Resources: p.Resources, Execution: p.Execution, ExpiresAt: at.Add(time.Minute)}}})
	r.State, r.Generation, r.Sequence = "reserved", req.Generation, req.PlanningSequence+1
	return tier1writer.GuardedDirLaneReserveResponse{Reservation: r}, err
}

func TestProductionLaneCandidatesReserveAccordingToPriorityAndWeight(t *testing.T) {
	const group = "88888888-8888-4888-8888-888888888888"
	for _, test := range []string{"priority", "weight"} {
		t.Run(test, func(t *testing.T) {
			pools := []scPool{{scPoolA, scRepoA, false}, {scPoolB, scRepoB, false}}
			stock, trust, source := scStock(t, pools, []string{scPoolA, scPoolB}, nil)
			held := []string{}
			if test == "weight" {
				held = []string{scPoolA, scPoolB}
			}
			// Source fixture records any retained runner on its first host.
			limit := admission.Resources{CPU: 4000, RAM: 4000, Disk: 4000, Runners: 4}
			store, _ := sizedSharedCapacityStore(t, stock, trust, pools, nil, map[string]admission.Resources{"host": limit}, nil)
			p, err := store.BrokerPolicy(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if test == "priority" {
				p.Repositories[1].Priority = 100
			} else {
				p.Repositories[1].Weight = 4
			}
			p.Groups = []admission.ServerGroup{{ID: group, Name: "Shared", Hosts: []string{"host"}, Repositories: []string{scRepoA, scRepoB}, Pools: []string{}, Limit: admission.Resources{CPU: 4000, RAM: 4000, Disk: 4000, Runners: int64(len(held) + 1)}}}
			if err = store.ReplaceBrokerPolicy(t.Context(), p); err != nil {
				t.Fatal(err)
			}
			for _, pool := range held {
				req := sharedPlacement(pool, "retained-"+pool)
				if _, err := store.AdmitPlacement(t.Context(), req); err != nil {
					t.Fatal(err)
				}
				if err := store.RecordState(t.Context(), req.Key, "running"); err != nil {
					t.Fatal(err)
				}
			}
			writer := laneSelectionWriter{store: store, routes: map[string]tier1writer.LanePlanningRoute{scPoolA: {Group: group, Host: "host", Workflows: []int64{21}}, scPoolB: {Group: group, Host: "host", Workflows: []int64{21}}}}
			sourceFor := func() laneprovision.GarmDemandSource {
				return laneprovision.GarmDemandSource{GroupID: group, Demand: source, Planning: writer, Select: SelectStockLane, NumericByGarmRepo: map[string]int64{scRepoA: 11, scRepoB: 12}, Definitions: func(context.Context, string, int64) (int64, error) { return 21, nil }}
			}
			type outcome struct {
				pool     string
				selected bool
				err      error
			}
			out := make(chan outcome, 2)
			gate := make(chan struct{})
			for _, pool := range pools {
				pin := strings.Repeat("a", 64)
				host := laneprovision.HostConfig{PoolScoped: true, Host: "host", LeaseEndpoint: "https://localhost", OwnerEndpoint: "https://localhost", LeaseServerKeySHA256: pin, OwnerKey: pin, StorageKey: pin, PolicyGeneration: 1, ExclusionPolicySHA256: pin, OnboardedMarker: "/marker",
					Allocation: dircustody.AllocateSpec{AllocationID: pin, Controller: "controller", RepositoryID: pool.repo, GroupID: group, Host: "host", GARMPoolID: pool.id, NativeProject: "default", NativePool: "guarded", NativeServerKey: pin, NativeOrigin: pin, NativeScope: pin, DomainID: pin, PolicyDigest: pin, OwnerIncarnation: pin, OwnerScopeSHA256: pin, BackingDirectory: "/backing", BackingFileName: "alloc.img", SourceDirectory: "/mounts/source", AllocatedBytes: 1 << 20, MKFSPath: "/mkfs", MKFSSHA256: pin, LoopReservationDir: "/locks", ReservationDir: "/reservation"}}
				cfg := laneprovision.ProductionConfig{Controller: "controller", Hosts: []laneprovision.HostConfig{host}, RepositoryIDs: map[int64]string{11: scRepoA, 12: scRepoB}, AllowedRepositories: map[string][]int64{group: {11, 12}}, AllowedWorkflows: map[string][]int64{group: {21}}}
				effects, err := laneprovision.NewProductionEffects(cfg, writer, sourceFor(), func(context.Context, dircustody.AllocateSpec) (dircustody.AllocationResult, error) {
					panic("unexpected host effect")
				}, nil)
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					<-gate
					key := laneprovision.LaneKey{Host: "host", GroupID: group, Controller: "controller", Pool: pool.id, Epoch: 1}
					item, err := effects.SelectDemand(t.Context(), key)
					if err != nil {
						out <- outcome{pool: pool.id, err: err}
						return
					}
					_, err = effects.Reserve(t.Context(), key, tier1writer.DeterministicOperationID("lane", pool.id), item)
					out <- outcome{pool: pool.id, selected: !item.WaitOnly, err: err}
				}()
			}
			close(gate)
			for range 2 {
				r := <-out
				if r.pool == scPoolB && (!r.selected || r.err != nil) || r.pool == scPoolA && (r.selected || (laneprovision.Classify(r.err) != "no_admitted_demand" && laneprovision.Classify(r.err) != "capacity_in_flight")) {
					t.Fatalf("pool=%s selected=%t error=%v", r.pool, r.selected, r.err)
				}
			}
			after, err := store.ReadBrokerGrantState(t.Context())
			if err != nil || len(after.Grants) != 1 || after.Grants[0].Spec.Authority.PoolID != scPoolB {
				t.Fatalf("wrong durable reservation %+v %v", after.Grants, err)
			}
		})
	}
}

func TestActiveStockIdleFloorIsCappedAndWorkflowBoundPoolNeverPrewarms(t *testing.T) {
	state := admission.BrokerGrantState{Policy: admission.BrokerPolicy{Repositories: []admission.BrokerRepositoryPolicy{{Pools: []admission.BrokerPoolPolicy{{ID: "normal", MaxRunners: 2}, {ID: "workflow", MaxRunners: 5, WarmIdle: 4}}}}}}
	view := tier1writer.PlanningStateResponse{State: state, WorkflowBoundPools: map[string]bool{"normal": false, "workflow": true}}
	var obs garmapi.DemandObservation
	if err := json.Unmarshal([]byte(`{"pools":[{"id":"normal","min_idle_runners":4},{"id":"workflow","min_idle_runners":2}]}`), &obs); err != nil {
		t.Fatal(err)
	}
	result := activeIdleTargets(view, obs).Policy.Repositories[0].Pools
	if result[0].WarmIdle != 2 || result[1].WarmIdle != 0 || state.Policy.Repositories[0].Pools[1].WarmIdle != 4 {
		t.Fatalf("effective warm policy %+v", result)
	}
}

func TestNewLaneSelectionRespectsPhysicalHostAcrossPoolTemplates(t *testing.T) {
	const group = "88888888-8888-4888-8888-888888888888"
	limit := admission.Resources{CPU: 4000, RAM: 4000, Disk: 4000, Runners: 4}
	for _, tc := range []struct {
		name, repoB string
		jobs        []string
		busy        bool
		want        int
	}{
		{"busy alternate", scRepoB, []string{scPoolA}, true, 1},
		{"empty hosts", scRepoA, []string{scPoolA, scPoolA, scPoolA}, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			pools := []scPool{{scPoolA, scRepoA, false}, {scPoolB, tc.repoB, false}, {scPoolC, scRepoA, false}}
			stock, trust, source := scStock(t, pools, tc.jobs, nil, "linux")
			store, _ := sizedSharedCapacityStore(t, stock, trust, pools, nil, map[string]admission.Resources{"host-a": limit, "host-b": limit}, nil)
			if tc.busy {
				req := sharedPlacement(scPoolB, "retained-original")
				req.Hosts = []string{"host-a"}
				if _, err := store.AdmitPlacement(ctx, req); err != nil {
					t.Fatal(err)
				}
				if err := store.RecordState(ctx, req.Key, "running"); err != nil {
					t.Fatal(err)
				}
			}
			state, charges, _, err := store.ReadNewLanePlanningState(ctx)
			if err != nil {
				t.Fatal(err)
			}
			obs, err := source.Observe(ctx)
			if err != nil {
				t.Fatal(err)
			}
			view := tier1writer.PlanningStateResponse{Generation: 1, State: state, Charges: charges, LaneRoutes: map[string]tier1writer.LanePlanningRoute{
				scPoolA: {Host: "host-a", Group: group, Workflows: []int64{21}},
				scPoolB: {Host: "host-a", Group: group, Workflows: []int64{21}},
				scPoolC: {Host: "host-b", Group: group, Workflows: []int64{21}},
			}}
			if tc.busy {
				view.LaneWork = []admission.LanePlanningWork{{Host: "host-a", Pool: scPoolB, WorkflowJobID: 44}}
			}
			definitions := map[string]int64{scRepoA + ":1": 21, scRepoA + ":2": 21, scRepoA + ":3": 21}
			now := time.Now().UTC()
			plan, _, err := SelectStockLane(view, obs, definitions, now)
			var review LaneReview
			got, _, reviewErr := SelectReviewedLane(view, obs, definitions, now, &review)
			if reviewErr != nil || !reflect.DeepEqual(got, plan) {
				t.Fatalf("observation changed plan %v", reviewErr)
			}
			events := review.Events(view, obs, definitions, map[string]int64{scRepoA: 11}, got, now)
			if len(events) != len(tc.jobs) {
				t.Fatalf("missing decisions %+v", events)
			}
			ranked, selected := 0, 0
			for _, e := range events {
				for _, c := range e.Decision.Candidates {
					if c.Rank != nil {
						ranked++
					}
					if c.Selected {
						selected++
					}
					if tc.busy && c.Server == "host-a" && len(c.Reasons) == 0 {
						t.Fatal("unexplained withheld host")
					}
				}
			}
			if selected != tc.want || ranked == 0 {
				t.Fatalf("selected %d, ranked %d", selected, ranked)
			}
			dir := t.TempDir()
			if e := os.Chmod(dir, 0700); e != nil {
				t.Fatal(e)
			}
			if e := observations.Init(dir, "fixture", 7, 100); e != nil {
				t.Fatal(e)
			}
			a, e := observations.Open(dir, "fixture", true)
			if e != nil {
				t.Fatal(e)
			}
			defer a.Close()
			if n, e := a.Import(ctx, events); e != nil || n != len(events) {
				t.Fatal(n, e)
			}
			if err != nil || len(plan.Assignments) != tc.want {
				t.Fatalf("assignments %+v, want %d, err %v", plan.Assignments, tc.want, err)
			}
			seen := map[string]bool{"host-a": tc.busy}
			for _, a := range plan.Assignments {
				if seen[a.Host] {
					t.Fatalf("selected occupied physical host %+v", plan.Assignments)
				}
				seen[a.Host] = true
			}
		})
	}
}

func TestPendingBirthPoolsRankRealJobsWithoutGrantDomains(t *testing.T) {
	ctx := t.Context()
	const group = "88888888-8888-4888-8888-888888888888"
	pools := []scPool{{scPoolA, scRepoA, false}, {scPoolB, scRepoB, false}}
	stock, trust, source := scStock(t, pools, []string{scPoolA, scPoolB}, nil)
	limit := admission.Resources{CPU: 4000, RAM: 4096, Disk: 16384, Runners: 2}
	store, _ := sizedSharedCapacityStore(t, stock, trust, pools, nil, map[string]admission.Resources{"host-a": limit, "host-b": limit}, nil)
	config, err := store.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	config.Groups = []admission.ServerGroup{{ID: group, Name: "First runners", Hosts: []string{"host-a", "host-b"}, Repositories: []string{scRepoA, scRepoB}, Pools: []string{}, Limit: admission.Resources{CPU: 4000, RAM: 4096, Disk: 16384, Runners: 1}}}
	if err := store.ReplaceBrokerPolicy(ctx, config); err != nil {
		t.Fatal(err)
	}
	view := tier1writer.PlanningStateResponse{Generation: 1, LaneRoutes: map[string]tier1writer.LanePlanningRoute{}}
	view.State, view.Charges, _, err = store.ReadNewLanePlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	physical := view.State.PoolProfiles
	bindings := view.State.HostBindings
	view.State.PoolProfiles = map[string]admission.BrokerPoolProfile{}
	view.State.HostBindings = map[string]admission.HostBinding{}
	view.State.NativeDomains = nil
	view.State.PendingBirthPools = map[string]admission.PendingBirthPool{}
	for i, pool := range []string{scPoolA, scPoolB} {
		p := physical[pool]
		host := []string{"host-a", "host-b"}[i]
		view.State.PendingBirthPools[pool] = admission.PendingBirthPool{Host: host, Repository: p.Repository, Controller: p.Authority.Controller, SourceIdentity: p.SourceIdentity, PoolFingerprint: p.PoolFingerprint, SizeProfile: p.SizeProfile, Resources: p.Resources}
		view.LaneRoutes[pool] = tier1writer.LanePlanningRoute{Host: host, Group: group, Workflows: []int64{21}}
	}
	obs, err := source.Observe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	opt := capacitybroker.Options{Now: time.Now().UTC(), MaxAge: time.Minute, MaxAssignments: 8}
	defs := map[string]int64{scRepoA + ":1": 21, scRepoB + ":2": 21}
	plan, _, err := SelectStockLane(view, obs, defs, opt.Now)
	if err != nil || len(plan.Assignments) != 1 || plan.Assignments[0].Pool != scPoolA {
		t.Fatalf("first eligible lane: %+v %v", plan, err)
	}
	// A service quota cannot qualify an Incus route. The other repository
	// can borrow the shared slot while the first is not covered.
	old := view.State.Config.Hosts["host-a"]
	constrained := old
	constrained.FairUse = &admission.FairUse{Mode: "enforce", Windows: []pressurepolicy.CPUWindow{{Minutes: 180, Limit: 5000}}}
	view.State.Config.Hosts["host-a"] = constrained
	report := &pressurepolicy.RuntimeReport{Boundary: 111, Applied: 1000, Ceiling: 2000, Policy: constrained.FairUse.Digest()}
	view.State.FairUse = map[string]admission.FairStatus{"host-a": {Runtime: report}}
	for _, tc := range []struct{ pin, want string }{{"", scPoolB}, {scPoolB, scPoolB}, {scPoolA, scPoolA}} {
		if tc.pin != "" {
			report.DIR = []pressurepolicy.DIRSlice{{Name: "garmdira.slice", Inode: 111, Pools: []string{tc.pin}}}
		}
		pick, _, e := SelectStockLane(view, obs, defs, opt.Now)
		if e != nil || len(pick.Assignments) != 1 || pick.Assignments[0].Pool != tc.want {
			t.Fatalf("quota route %q: %+v %v", tc.pin, pick.Assignments, e)
		}
	}
	view.State.Config.Hosts["host-a"] = old
	view.State.FairUse = nil
	_, batch, err := enrolledCycle(view.State, view.Charges, obs, obs.SourceIdentity(), opt, time.Minute)
	if err != nil || len(batch.Grants) != 0 {
		t.Fatalf("unborn route produced a stock grant %+v %v", batch, err)
	}
	// Once A is promoted, its captured domain alone may issue. B's recipe
	// continues to carry no host binding, domain sequence or execution grant.
	view.State.HostBindings = bindings
	view.State.PoolProfiles[scPoolA] = physical[scPoolA]
	delete(view.State.PendingBirthPools, scPoolA)
	_, batch, err = enrolledCycle(view.State, view.Charges, obs, obs.SourceIdentity(), opt, time.Minute)
	if err != nil || len(batch.Grants) != 1 || batch.Grants[0].Authority.PoolID != scPoolA {
		t.Fatalf("promoted grant %+v %v", batch, err)
	}
}

func TestExclusiveJobCannotCoverSecondJobDuringRegistration(t *testing.T) {
	s, p, d, opt := fixture()
	p.Repositories[0].Pools[0].MaxRunners = 1
	s.Charges = []capacitybroker.Charge{{ID: "original", Host: "host", Pool: pool, Resources: s.Pools[pool].Size}}
	d.Supply[0].Idle = 1
	plan, err := stockPlanWithClaims(s, p, d, opt, false, false, map[string]bool{pool: true})
	if err != nil || len(plan.RemainingJobs) != 1 || len(plan.Assignments) != 0 || len(plan.CoveredByIdle) != 0 {
		t.Fatal("reused original", plan, err)
	}
	normal, err := Stock(s, p, d, opt)
	if err != nil || normal.CoveredByIdle[repo+":1"] != pool {
		t.Fatal("unbound spare not matched", normal, err)
	}
}

func TestSingleLaneGrantFollowsAttachedJobAcrossCompetingQueues(t *testing.T) {
	view := tier1writer.PlanningStateResponse{ReadyDirJobs: map[string]int64{"awaiting": 0, "attached": 92}}
	candidates := []string{"awaiting", "attached", "stock"}
	obs := garmapi.DemandObservation{Jobs: []garmapi.QueuedJob{
		{WorkflowJobID: 93, CandidatePoolIDs: candidates},
		{WorkflowJobID: 92, CandidatePoolIDs: candidates},
		{WorkflowJobID: 92, Locked: true, CandidatePoolIDs: candidates},
	}}
	got := activeGrantDemand(view, obs)
	for i, want := range [][]string{{"stock"}, {"attached", "stock"}, {"stock"}} {
		if !reflect.DeepEqual(got.Jobs[i].CandidatePoolIDs, want) || !reflect.DeepEqual(obs.Jobs[i].CandidatePoolIDs, []string{"awaiting", "attached", "stock"}) {
			t.Fatal(i, got, obs)
		}
	}
}
