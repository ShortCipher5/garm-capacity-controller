//go:build linux

package tier1writer_test

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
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

// Exercise the installed challenge and pinned mTLS protocol. Only the
// physical census behind the handler is supplied by the disposable host.
func capsuleInventory(t *testing.T, x *tier1writer.UnattendedFixture, damage string) *tier1writer.GuardedDirInventoryReconciler {
	t.Helper()
	r := expansionReconciler(t, x)
	act, _, err := x.Server.Store().LookupTier1Activation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, birth := range act.Spec.BirthScopes {
		pin := birth.Scope
		read := r.Hosts[pin.Host]
		var handler http.Handler
		ts, trust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { handler.ServeHTTP(w, req) }))
		handler, err = dirinventory.Handler(nativeidentity.Fingerprint(trust.Certificates[0].Certificate[0]), func(ctx context.Context) (dirinventory.Observation, error) {
			o, err := read(ctx)
			if err != nil {
				return o, err
			}
			for _, h := range x.Hosts {
				if h.Spec.Host != pin.Host {
					continue
				}
				if a := h.ActiveAllocation(); a != nil && h.Retired() {
					g := dirinventory.Generation{Allocation: *a, State: "retired", Instances: []dirinventory.Instance{}, Operations: []dirinventory.Operation{}}
					if original, claim, id, pending := h.PendingWithdrawal(); pending {
						g.State, g.OriginalSHA256, g.DeleteClaim, g.DeleteID = "withdrawn", original, claim, id
					}
					o.Generations = []dirinventory.Generation{g}
				}
			}
			if pin.Host == x.Hosts[1].Spec.Host && len(o.Generations) == 1 {
				switch damage {
				case "missing":
					o.Generations = []dirinventory.Generation{}
				case "legacy":
					o.Generations[0].Allocation.StorageLayout = ""
				case "changed":
					o.Generations[0].Allocation.DiskSequence++
				case "foreign guest":
					o.Generations[0].Instances = []dirinventory.Instance{{Name: "unexpected", ResourceID: "12345678-1234-4234-9234-123456789012"}}
				}
			}
			return o, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		client, err := dirinventory.NewClient(dirinventory.ClientConfig{Endpoint: ts.URL, ServerSPKI: nativeidentity.Fingerprint(ts.Certificate().RawSubjectPublicKeyInfo), Host: pin.Host, HostIdentitySHA256: pin.HostIdentitySHA256}, trust)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		r.Hosts[pin.Host] = client.Inventory
	}
	return r
}

func openCapsulePair(t *testing.T, prospective bool) (*tier1writer.UnattendedFixture, *[2]unattendedDaemon, func(), func()) {
	ctx := t.Context()
	x := tier1writer.NewCapsuleBirthFixture(t, func(c, g, h string) string {
		return (laneprovision.LaneKey{Controller: c, GroupID: g, Host: h, Epoch: 1}).AllocationID()
	}, prospective)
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
		if err := capsuleInventory(t, x, "").Refresh(ctx); err != nil {
			t.Fatal(err)
		}
	}
	return x, &ds, open, refresh
}

func TestThreeWaitingJobsRestartBeforeGrantDispatch(t *testing.T) {
	ctx := t.Context()
	x, ds, open, refresh := openCapsulePair(t, true)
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
	saved, err := ds[1].p.LaneStatus(*b)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := x.Server.Store().Snapshot(ctx)
	if err != nil || snap.Config.MaxObservationAge != 15*time.Second {
		t.Fatal("unexpected expiry configuration", err)
	}
	time.Sleep(time.Until(snap.Config.Hosts[b.Host].ObservedAt.Add(snap.Config.MaxObservationAge)) + 10*time.Millisecond)
	x.Restart()
	open()
	if stale, err := x.Server.Store().Snapshot(ctx); err != nil || stale.Ready {
		t.Fatal("expired observation usable after restart", err)
	}
	check("reserved")
	for _, damage := range []string{"missing", "changed"} {
		if err := capsuleInventory(t, x, damage).Refresh(ctx); !errors.Is(err, admission.ErrReconciliation) {
			t.Fatalf("attached generation %s accepted: %v", damage, err)
		}
		check("reserved")
	}
	recoverCapsuleInventory(t, x, b.Host)
	if restored, err := ds[1].p.LaneStatus(*b); err != nil || !maps.Equal(saved.Attempts, restored.Attempts) || restored.Key != *b {
		t.Fatal("journal lost during expiry", err)
	}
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
	x.Restart()
	open()
	for _, damage := range []string{"missing", "legacy", "changed", "foreign guest"} {
		if err := capsuleInventory(t, x, damage).Refresh(ctx); !errors.Is(err, admission.ErrReconciliation) {
			t.Fatal("invalid inventory accepted", damage, err)
		}
		if s, err := x.Server.Store().Snapshot(ctx); err != nil || s.Ready || s.Allocated.Global.Runners != 1 {
			t.Fatal("lost grant on inventory hold", damage, err)
		}
	}
	refresh()
	_, finishB := x.StartJob(1, 92, "runner-successor", 456)
	check("consumed")
	x.Restart()
	open()
	refresh()
	finishB(false)
	check("consumed")
	if x.PhysicalStarts(1) != 1 {
		t.Fatal("duplicate launch")
	}
	x.Restart()
	open()
	refresh()
	check("consumed")
	if state, err := x.Server.Store().ReadBrokerGrantState(ctx); err != nil || state.Allocated.Global.Runners != 1 {
		t.Fatal("withdrawal lost charge", err)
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

// Standing authority is supplied once at fixture construction. No policy
// changes, journal edits, substitute runners or service restarts between jobs.
func TestCapsuleStandingTurnover(t *testing.T) {
	x, ds, open, refresh := openCapsulePair(t, false)
	ctx := t.Context()
	original := map[int64]string{}
	for i, idx := range []int{0, 1, 0} {
		job := int64(91 + i)
		if i == 2 {
			// Restart both authorities at zero, reconcile an idle observation,
			// then admit fresh work without replacing any commissioning marker.
			x.Restart()
			open()
			refresh()
			idle, err := x.Server.Store().ReadBrokerGrantState(ctx)
			if err != nil || !idle.Ready || len(idle.ReadyDirCharges) > 0 || idle.Allocated.Global != (admission.Resources{}) {
				t.Fatal("idle recovery", idle.Ready, idle.Allocated.Global, err)
			}
			// Consumed grants are retained as audit evidence after physical release.
			for _, g := range idle.Grants {
				if g.State != "consumed" || g.RequestKey == "" {
					t.Fatal("unexpected idle grant", g.State)
				}
				if !idle.Released[g.RequestKey] {
					t.Fatal("grant missing verified release")
				}
			}
			// Lane allocation IDs and consumed stock request keys are distinct.
			lanes, err := x.Server.Store().ReadDirLaneReservations(ctx, x.Group)
			if err != nil || len(lanes) != 2 || len(idle.Grants) != 2 {
				t.Fatal("idle history", len(lanes), len(idle.Grants), err)
			}
			for _, lane := range lanes {
				if lane.State != "released" || lane.RequestKey == "" || original[lane.WorkflowJobID] != lane.RequestKey {
					t.Fatal("lane release lost", lane.State)
				}
			}
			if demand, err := x.Demand.Observe(ctx); err != nil || len(demand.Jobs) != 0 {
				t.Fatal("phantom demand", err)
			}
		}
		x.Queue(idx, job)
		refresh()
		key := ds[idx].drive(t).Ready
		if key == nil || key.Epoch != uint64(1+i/2) {
			t.Fatalf("job %d failed to attach at expected epoch", job)
		}
		refresh()
		issueQueuedLaneGrant(t, x)
		refresh()
		_, finish := x.StartJob(idx, job, []string{"runner-original", "runner-successor", "runner-third"}[i], []int64{123, 456, 789}[i])
		refresh()
		h := x.Hosts[idx]
		if x.PhysicalStarts(idx) != 1 || h.RunningOriginal() == nil || h.RunningOriginal().PreStart.Allocation.RequestKey != key.AllocationID() {
			t.Fatal("original mismatch", job)
		}
		finish(false)
		refresh()
		finish(true)
		refresh()
		x.Queue(idx, 0)
		ds[idx].drive(t)
		state, err := ds[idx].p.LaneStatus(*key)
		if err != nil || !state.Sealed {
			t.Fatal("seal", job, err)
		}
		row, err := x.Server.Store().LookupDirLaneReservation(ctx, key.AllocationID())
		if err != nil || row.WorkflowJobID != job || row.State != "released" || row.Host != h.Spec.Host {
			t.Fatal("release", job, err)
		}
		ledger, err := x.Server.Store().ReadBrokerGrantState(ctx)
		if err != nil || ledger.Allocated.Global != (admission.Resources{}) {
			t.Fatal("outstanding charge", job, err)
		}
		original[job] = key.AllocationID()
		t.Logf("job %d released and sealed on %s epoch %d", job, key.Host, key.Epoch)
	}
}

// Use the writer's actual startup and periodic reconciliation loop. Its
// first collection loses one host. A new barrier and complete collection
// must restore readiness without another writer restart or a manual refresh.
func recoverCapsuleInventory(t *testing.T, x *tier1writer.UnattendedFixture, host string) {
	t.Helper()
	r := capsuleInventory(t, x, "")
	read := r.Hosts[host]
	var reads atomic.Int32
	r.Hosts[host] = func(ctx context.Context) (dirinventory.Observation, error) {
		if reads.Add(1) == 1 {
			return dirinventory.Observation{}, dirinventory.ErrIncomplete
		}
		return read(ctx)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	stop, err := r.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatalf("automatic recovery failed after %d observations", reads.Load())
		case <-tick.C:
			snapshot, err := r.Store.Snapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if snapshot.Ready {
				if reads.Load() < 2 || snapshot.Config.Hosts[host].ObservedAt.IsZero() {
					t.Fatal("incomplete read enabled admission")
				}
				return
			}
		}
	}
}
