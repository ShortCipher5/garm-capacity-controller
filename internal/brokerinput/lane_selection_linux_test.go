package brokerinput

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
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
