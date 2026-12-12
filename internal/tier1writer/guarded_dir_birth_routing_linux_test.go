//go:build linux

package tier1writer_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/lanebirth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type interruptPromotedFence struct {
	tier1writer.GuardedDirGenerationFence
	fixture          *tier1writer.UnattendedFixture
	dropped          atomic.Bool
	refuseEnrollment atomic.Bool
}

func (f *interruptPromotedFence) WithCurrent(ctx context.Context, a nativeidentity.DirAllocation, run func(context.Context) error) error {
	if f.refuseEnrollment.CompareAndSwap(true, false) {
		return errors.New("first enrollment hold unavailable")
	}
	return f.GuardedDirGenerationFence.WithCurrent(ctx, a, run)
}

type recordFirstBirthAttach struct {
	*tier1writer.Client
	original tier1writer.GuardedDirLaneAttachRequest
}

func (c *recordFirstBirthAttach) AttachGuardedDirLane(ctx context.Context, req tier1writer.GuardedDirLaneAttachRequest) (tier1writer.MutationReceipt, error) {
	c.original = req
	return c.Client.AttachGuardedDirLane(ctx, req)
}

func (f *interruptPromotedFence) VerifyCurrent(ctx context.Context, a nativeidentity.DirAllocation) error {
	if err := f.GuardedDirGenerationFence.VerifyCurrent(ctx, a); err != nil {
		return err
	}
	act, _, err := f.fixture.Server.Store().LookupTier1Activation(ctx)
	if err != nil {
		return err
	}
	if _, pending := act.Spec.PendingBirthScope(a.GARMPoolID); !pending && f.dropped.CompareAndSwap(false, true) {
		return errors.New("fixture lost independent fence after committed promotion")
	}
	return nil
}

func TestFirstBirthWriterChecksActualParentWorkflowAndReplays(t *testing.T) {
	ctx := t.Context()
	x := tier1writer.NewBirthUnattendedFixture(t, func(c, g, h string) string {
		return (laneprovision.LaneKey{Controller: c, GroupID: g, Host: h, Epoch: 1}).AllocationID()
	})
	h := x.Hosts[0]
	x.Queue(0, 91)
	plan, err := h.Client.ReadPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key := laneprovision.LaneKey{Controller: x.Controller, GroupID: x.Group, Host: h.Spec.Host, Epoch: 1}
	req := tier1writer.GuardedDirLaneReserveRequest{
		PlanningSequence: plan.State.Sequence, PlanUntil: time.Now().UTC().Add(time.Minute), BackingBytes: h.Spec.AllocatedBytes,
		MutationHeader: tier1writer.MutationHeader{Generation: plan.Generation, OperationID: tier1writer.DeterministicOperationID("first-birth-parent", key.AllocationID())},
		Reservation: admission.DirLaneReservation{LaneID: key.ReservationID(), Controller: key.Controller, GroupID: key.GroupID, Host: key.Host, Epoch: 1,
			RepositoryNumericID: h.Numeric, WorkflowDefinitionID: h.Workflow, WorkflowJobID: 91, Pool: h.Spec.GARMPoolID, RequestKey: key.AllocationID()},
	}
	// Use the enrolled peer directly. Its submitted row and the GARM queue
	// remain identical while only GitHub's independent parent run changes.
	other := x.Hosts[1]
	for _, run := range [][2]int64{{other.Numeric, h.Workflow}, {h.Numeric, other.Workflow}} {
		x.SetQueuedRunMetadata(0, 91, run[0], run[1])
		if _, err := h.Client.ReserveDirLane(ctx, req); err == nil {
			t.Fatal("writer accepted a queued GARM job for an incorrect GitHub repository or workflow")
		}
		s, err := x.Server.Store().ReadBrokerGrantState(ctx)
		rows, readErr := x.Server.Store().ReadDirLaneReservations(ctx, x.Group)
		if err != nil || readErr != nil || len(rows) != 0 || len(s.Grants) != 0 || s.Allocated.Global.Runners != 0 || h.AllocationCount() != 0 {
			t.Fatalf("unverified workflow acquired capacity %+v %+v %v %v", rows, s.Allocated, err, readErr)
		}
	}
	x.SetQueuedRunMetadata(0, 91, h.Numeric, h.Workflow)
	x.Server.SetDirLaneSuspended(h.Spec.GARMPoolID, true)
	blocked, err := h.Client.ReadPlanningState(ctx)
	if err != nil || !blocked.SuspendedDirPools[h.Spec.GARMPoolID] || blocked.LaneRoutes[h.Spec.GARMPoolID].Host != "" || blocked.LaneRoutes[other.Spec.GARMPoolID].Host != other.Spec.Host {
		t.Fatalf("incorrect planning suspension %+v %v", blocked.LaneRoutes, err)
	}
	if _, err := h.Client.ReserveDirLane(ctx, req); err == nil {
		t.Fatal("stale plan grew suspended pool")
	}
	x.Server.SetDirLaneSuspended(h.Spec.GARMPoolID, false)
	first, err := h.Client.ReserveDirLane(ctx, req)
	if err != nil || first.Replayed || first.Reservation.WorkflowJobID != 91 {
		t.Fatalf("corrected original did not reserve %+v %v", first, err)
	}
	x.Server.SetDirLaneSuspended(h.Spec.GARMPoolID, true)
	if got, err := h.Client.ReserveDirLane(ctx, req); err != nil || !got.Replayed || got.Reservation != first.Reservation {
		t.Fatalf("suspension lost original receipt: %+v %v", got, err)
	}
	// Exercise the host platform with the actual provisioner certificate
	// and writer client. Only the physical storage effect is simulated.
	if _, err := x.Allocator.ReadDirLaneAuthority(ctx); err == nil {
		t.Fatal("allocator read lane-only authority")
	}
	if _, err := h.Client.InstalledStatus(ctx); err == nil {
		t.Fatal("birth certificate read operator status")
	}
	platform := lanebirth.Platform{Writer: h.Client, Fence: h, RepositoryNumericID: h.Numeric,
		Spec: dircustody.HostGenerationSpec{Storage: h.Spec},
		Prepare: func(ctx context.Context, spec dircustody.HostGenerationSpec) (dircustody.AllocationResult, error) {
			if a := h.ActiveAllocation(); a != nil && a.ID == spec.Storage.AllocationID {
				return dircustody.AllocationResult{Allocation: *a}, nil
			}
			return h.Allocate(ctx, spec.Storage)
		},
	}
	initial, err := platform.Birth(ctx, key.AllocationID())
	if err != nil || h.AllocationCount() != 1 {
		t.Fatalf("provisioner failed first birth: %v", err)
	}
	x.SetQueuedRunMetadata(0, 91, other.Numeric, other.Workflow)
	x.Restart()
	platform.Writer = h.Client
	recovered, err := platform.Birth(ctx, key.AllocationID())
	if err != nil || recovered.Allocation != initial.Allocation || h.AllocationCount() != 1 {
		t.Fatalf("lost exact first generation after restart: %v", err)
	}
	replayed, err := h.Client.ReserveDirLane(ctx, req)
	if err != nil || !replayed.Replayed || replayed.Reservation != first.Reservation || replayed.AuditSequence != first.AuditSequence {
		t.Fatalf("lost original receipt after workflow change %+v %v", replayed, err)
	}
}

func TestFirstBirthIncompleteAttachmentRetainsOriginalAcrossRestarts(t *testing.T) {
	ctx := t.Context()
	x := tier1writer.NewBirthUnattendedFixture(t, func(c, g, h string) string {
		return (laneprovision.LaneKey{Controller: c, GroupID: g, Host: h, Epoch: 1}).AllocationID()
	})
	h := x.Hosts[0]
	fence := &interruptPromotedFence{GuardedDirGenerationFence: h.Template.Fence, fixture: x}
	h.Template.Fence = fence
	x.Restart()
	if _, err := h.Client.InstalledStatus(ctx); err == nil {
		t.Fatal("birth certificate read native operator status")
	}
	root := t.TempDir()
	transport := &recordFirstBirthAttach{Client: h.Client}
	d := openUnattendedDaemon(t, x, h, root, transport)
	if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	x.Queue(0, 91)
	want := h.Template.Route.ExclusionPolicySHA256
	h.SetCustodyPolicy(want, strings.Repeat("e", 64))
	if r := d.drive(t); r.Ready != nil || h.AllocationCount() != 1 {
		t.Fatalf("unverified first custody accepted or wrong storage count %+v", r)
	}
	pool := h.Spec.GARMPoolID
	act, _, err := x.Server.Store().LookupTier1Activation(ctx)
	if _, pending := act.Spec.PendingBirthScope(pool); err != nil || !pending || fence.dropped.Load() {
		t.Fatalf("invalid custody promoted pool %v", err)
	}
	rows, err := x.Server.Store().ReadDirLaneReservations(ctx, x.Group)
	if err != nil || len(rows) != 1 || rows[0].State != "reserved" || rows[0].WorkflowJobID != 91 {
		t.Fatalf("lost original birth charge %+v %v", rows, err)
	}
	original, err := x.Server.Store().LookupDirLaneReservation(ctx, rows[0].RequestKey)
	if err != nil || original.FrozenDiskMiB <= 0 {
		t.Fatalf("original held storage missing %+v %v", original, err)
	}
	if _, err := x.Hosts[1].Client.ReadDirLaneStatus(ctx, tier1writer.GuardedDirLaneStatusRequest{Generation: original.Generation, RequestKey: original.RequestKey}); err == nil {
		t.Fatal("another birth peer read the original row")
	}
	h.SetCustodyPolicy(want, want)
	fence.refuseEnrollment.Store(true)
	if r := d.drive(t); r.Ready != nil || fence.refuseEnrollment.Load() {
		t.Fatalf("missing physical enrollment hold was ignored %+v", r)
	}
	act, _, err = x.Server.Store().LookupTier1Activation(ctx)
	if _, pending := act.Spec.PendingBirthScope(pool); err != nil || !pending || fence.dropped.Load() {
		t.Fatalf("missing physical hold promoted pool %v", err)
	}
	if r := d.drive(t); r.Ready != nil || !fence.dropped.Load() {
		t.Fatalf("post-promotion interrupted attachment %+v", r)
	}
	assertHeld := func() {
		t.Helper()
		s, err := x.Server.Store().ReadBrokerGrantState(ctx)
		routes, e := x.Server.Store().LiveDirLaneRoutes(ctx, h.Spec.Host)
		act, _, ae := x.Server.Store().LookupTier1Activation(ctx)
		_, pending := act.Spec.PendingBirthScope(pool)
		if err != nil || e != nil || ae != nil || pending || s.PoolProfiles[pool].Sequence <= 0 || len(s.Grants) != 0 || s.Allocated.Pools[pool].Runners != 1 || len(routes) != 0 || len(x.Server.GuardedDirRoutes()) != 0 || h.AllocationCount() != 1 || x.PhysicalStarts(0) != 0 {
			t.Fatalf("partial promotion did not preserve the original hold and closed dispatch: state %+v routes %+v %v %v %v", s.Allocated, routes, err, e, ae)
		}
		row, err := h.Client.ReadDirLaneStatus(ctx, tier1writer.GuardedDirLaneStatusRequest{Generation: original.Generation, RequestKey: original.RequestKey})
		if err != nil || row != original {
			t.Fatalf("original birth peer cannot recover its exact row: %+v %v", row, err)
		}
		p := s.PoolProfiles[pool]
		if len(p.Domains) != 1 || p.Domains[0].Host != h.Spec.Host || p.Domains[0].HostBindingSequence <= 0 {
			t.Fatalf("promoted original lacks exact pool domain %+v", p.Domains)
		}
		batch := admission.BrokerGrantBatch{
			ID:               tier1writer.DeterministicOperationID("first-birth-grant", original.RequestKey),
			ExpectedSequence: s.Sequence, PolicyRevision: s.Policy.Revision,
			Grants: []admission.BrokerGrantSpec{{Authority: p.Authority, Host: h.Spec.Host,
				HostBindingSequence: p.Domains[0].HostBindingSequence, Resources: p.Resources,
				Execution: p.Execution, ExpiresAt: time.Now().UTC().Add(time.Minute)}},
		}
		request := tier1writer.GuardedDirGrantRequest{
			MutationHeader: tier1writer.MutationHeader{Generation: original.Generation, OperationID: batch.ID},
			Batch:          batch,
		}
		if _, err := x.Allocator.IssueGuardedDirGrant(ctx, request); err == nil {
			t.Fatal("allocator granted the partially promoted host before enrollment")
		}
	}
	assertHeld()
	if err := x.ProbeOriginalStockCreate(0); err == nil || x.PhysicalStarts(0) != 0 {
		t.Fatalf("premature CREATE accepted %v", err)
	}
	x.Restart()
	assertHeld()
	changed := transport.original
	changed.Route.ExclusionPolicySHA256 = strings.Repeat("b", 64)
	h.SetCustodyPolicy(changed.Route.ExclusionPolicySHA256, changed.Route.ExclusionPolicySHA256)
	if changed.Route.ExclusionPolicySHA256 == want || !changed.Route.ValidDeployed() {
		t.Fatal("fixture needs a different valid measured exclusion policy")
	}
	if _, err := h.Client.AttachGuardedDirLane(ctx, changed); err == nil {
		t.Fatal("writer accepted a different independently attested route for the previously promoted original")
	}
	assertHeld()
	h.SetCustodyPolicy(want, want)
	lost := &loseCommittedAttach{Client: h.Client}
	d = openUnattendedDaemon(t, x, h, root, lost)
	if r := d.drive(t); r.Ready != nil || !lost.dropped || len(x.Server.GuardedDirRoutes()) != 1 {
		t.Fatalf("expected lost committed attachment %+v", r)
	}
	first := x.Server.GuardedDirRoutes()[0]
	x.Restart()
	d = openUnattendedDaemon(t, x, h, root)
	if r := d.drive(t); r.Ready == nil || r.Ready.Epoch != 1 || h.AllocationCount() != 1 {
		t.Fatalf("journal did not recover its original attachment %+v", r)
	}
	if routes := x.Server.GuardedDirRoutes(); len(routes) != 1 || routes[0] != first || routes[0].Allocation.RequestKey != original.RequestKey {
		t.Fatalf("restored a different original %+v", routes)
	}
	issueQueuedLaneGrant(t, x)
	_, retire := x.StartJob(0, 91, "runner-original", 123)
	retire(true)
	s, err := x.Server.Store().ReadBrokerGrantState(ctx)
	if err != nil || s.Allocated.Global.Runners != 0 {
		t.Fatalf("positive retirement failed to release original %+v %v", s.Allocated, err)
	}
}
