//go:build linux

package tier1writer_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Lose the controller immediately before it would send an already planned
// grant. No transport call or mock approval is substituted for its restart.
func interceptGrant(t *testing.T, x *tier1writer.UnattendedFixture) admission.BrokerGrantBatch {
	t.Helper()
	svc, err := brokerinput.NewActiveService(x.Allocator, x.Demand, capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 100}, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	plans := make(chan admission.BrokerGrantBatch, 1)
	if err := svc.AttachGrantIssuer(func(ctx context.Context, _ uint64, b admission.BrokerGrantBatch) (brokerinput.GrantCycleResult, error) {
		plans <- b
		<-ctx.Done()
		return brokerinput.GrantCycleResult{}, ctx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); _ = svc.Run(ctx) }()
	defer func() { cancel(); <-done }()
	select {
	case batch := <-plans:
		return batch
	case <-ctx.Done():
		t.Fatalf("no dispatch plan: %+v", svc.Snapshot())
	}
	return admission.BrokerGrantBatch{}
}

func TestThreeWaitingJobsRestartBeforeGrantDispatch(t *testing.T) {
	ctx := t.Context()
	x := tier1writer.NewBirthOnlyRolloutFixture(t, func(c, g, h string) string {
		return (laneprovision.LaneKey{Controller: c, GroupID: g, Host: h, Epoch: 1}).AllocationID()
	})
	roots := []string{t.TempDir(), t.TempDir()}
	var ds [2]unattendedDaemon
	open := func() {
		for i, h := range x.Hosts {
			ds[i] = openUnattendedDaemon(t, x, h, roots[i])
		}
	}
	open()
	for _, d := range ds {
		if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	refresh := func() {
		t.Helper()
		if err := expansionReconciler(t, x).Refresh(ctx); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	x.Queue(0, 91)
	a := ds[0].drive(t).Ready
	if a == nil {
		t.Fatal("first original missing")
	}
	issueQueuedLaneGrant(t, x)
	_, finishA := x.StartJob(0, 91, "runner-original", 123)
	finishA(true)
	x.Queue(0, 0)
	ds[0].drive(t)
	if st, err := ds[0].p.LaneStatus(*a); err != nil || !st.Sealed {
		t.Fatal("A1 missing seal", err)
	}
	refresh()
	x.QueueBoth(93, 92)
	assertHeld := func() {
		t.Helper()
		r := ds[0].drive(t)
		if r.Ready != nil || len(r.Exhausted) != 0 || r.Holds[a.Host] != laneprovision.SuccessorAdmissionRequired {
			t.Fatalf("A2 unexpectedly advanced: %+v", r)
		}
	}
	assertHeld()
	b := ds[1].drive(t).Ready
	if b == nil {
		t.Fatal("eligible B1 starved by A2")
	}
	x.QueueLateCompetitor(1, 94)
	check := func(state string) {
		t.Helper()
		rows, err := x.Server.Store().ReadDirLaneReservations(ctx, x.Group)
		if err != nil || len(rows) != 2 || rows[0].State != "released" || rows[1].State != state || rows[1].WorkflowJobID != 92 || rows[1].RequestKey != b.AllocationID() || rows[1].Host != b.Host {
			t.Fatalf("B1 lost or displaced: %+v %v", rows, err)
		}
	}
	check("reserved")
	jobs, err := x.Demand.Observe(ctx)
	if err != nil || len(jobs.Jobs) != 3 {
		t.Fatalf("three stock jobs required: %d %v", len(jobs.Jobs), err)
	}
	before, err := x.Allocator.ReadPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	historical := map[string]bool{}
	for _, g := range before.State.Grants {
		historical[g.ID] = true
	}
	plan := interceptGrant(t, x)
	if len(plan.Grants) != 1 || plan.Grants[0].Authority.PoolID != x.Hosts[1].Spec.GARMPoolID {
		t.Fatal("wrong grant plan")
	}
	// Restart within the original snapshot's lifetime. Only refresh after
	// release because this adapter uses a legacy staged layout, not the
	// installed capsule layout required by the physical inventory reader.
	x.Restart()
	open()
	check("reserved")
	v, err := x.Allocator.ReadPlanningState(ctx)
	if err != nil || v.ReadyDirJobs[x.Hosts[1].Spec.GARMPoolID] != 92 || len(v.State.Grants) != len(historical) {
		t.Fatalf("restart lost attached job or dispatched a grant: %+v %v", v.ReadyDirJobs, err)
	}
	for _, g := range v.State.Grants {
		if !historical[g.ID] {
			t.Fatal("unexpected new grant before dispatch")
		}
	}
	issueQueuedLaneGrant(t, x)
	_, finishB := x.StartJob(1, 92, "runner-successor", 456)
	check("consumed")
	finishB(false)
	check("consumed")
	if x.PhysicalStarts(1) != 1 {
		t.Fatal("duplicate launch")
	}
	finishB(true)
	check("released")
	x.Restart()
	open()
	refresh()
	x.QueueBoth(93, 94)
	r := ds[1].drive(t)
	if r.Ready != nil || r.Holds[b.Host] != laneprovision.SuccessorAdmissionRequired {
		t.Fatalf("B2 must await independent approval: %+v", r)
	}
	// A queued successor can roll lane.json forward on the seal poll.
	next := *b
	next.Epoch++
	if digest, err := ds[1].p.PriorAllocationDigest(next); err != nil || digest == "" || digest != x.Hosts[1].ActiveAllocation().Digest() {
		t.Fatal("B1 original missing from sealed history", err)
	}
	state, err := x.Server.Store().ReadBrokerGrantState(ctx)
	if err != nil || state.Allocated.Global != (admission.Resources{}) {
		t.Fatalf("unbalanced release: %+v %v", state.Allocated.Global, err)
	}
}
