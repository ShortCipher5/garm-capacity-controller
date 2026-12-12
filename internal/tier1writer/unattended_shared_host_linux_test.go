//go:build linux

package tier1writer_test

import (
	"crypto/ed25519"
	"os"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestUnattendedSharedHostSelectsExactRepositoryAndPool(t *testing.T) {
	ctx := t.Context()
	x := tier1writer.NewSharedHostUnattendedFixture(t, admission.Profile{Name: "large", CPUMillis: 2000, RAMMiB: 2048, DiskMiB: 8192})
	roots := []string{t.TempDir(), t.TempDir()}
	daemons := make([]unattendedDaemon, len(roots))
	reopen := func() {
		for i, h := range x.Hosts {
			daemons[i] = openUnattendedDaemon(t, x, h, roots[i])
		}
	}
	reopen()
	for _, d := range daemons {
		if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	foreign := x.Hosts[1]
	mut := tier1writer.MutationHeader{OperationID: strings.Repeat("3", 64), Generation: 1}
	confused := admission.DirLaneReservation{LaneID: strings.Repeat("4", 64), Controller: x.Controller, GroupID: x.Group, Host: foreign.Spec.Host,
		Pool: foreign.Spec.GARMPoolID, Epoch: 1, RequestKey: strings.Repeat("5", 64), RepositoryNumericID: x.Hosts[0].Numeric, WorkflowDefinitionID: x.Hosts[0].Workflow, WorkflowJobID: 90}
	if _, err := foreign.Client.ReserveDirLane(ctx, tier1writer.GuardedDirLaneReserveRequest{MutationHeader: mut, Reservation: confused}); err == nil {
		t.Fatal("another repository's workflow borrowed this pool template")
	}
	for i, h := range x.Hosts {
		if h.Spec.Host != x.Hosts[0].Spec.Host {
			t.Fatal("fixture used a different physical host")
		}
		job := int64(91 + i)
		x.Queue(i, job)
		if r := daemons[1-i].drive(t); r.Ready != nil {
			t.Fatal("foreign pool claimed queued work", r)
		}
		r := daemons[i].drive(t)
		if r.Ready == nil || r.Ready.Host != h.Spec.Host || r.Ready.Pool != h.Spec.GARMPoolID {
			t.Fatalf("pool-scoped lane unavailable: %+v", r)
		}
		x.Restart()
		reopen()
		report, err := x.Allocator.InstalledStatus(ctx)
		if err != nil || !report.LaneReplenishmentReady {
			t.Fatalf("restore lost pool-scoped custody: %+v %v", report, err)
		}
		rows, err := x.Server.Store().ReadDirLaneReservations(ctx, x.Group)
		if err != nil || len(rows) != i+1 || rows[i].Pool != h.Spec.GARMPoolID || rows[i].RepositoryNumericID != h.Numeric {
			t.Fatal(rows, err)
		}
		routes := x.Server.GuardedDirRoutes()
		other := x.Hosts[1-i].Template
		var original nativeidentity.DirAllocation
		for _, route := range routes {
			if route.Allocation.RequestKey != rows[i].RequestKey {
				continue
			}
			original = route.Allocation
			_, err = h.Client.AttachGuardedDirLane(ctx, tier1writer.GuardedDirLaneAttachRequest{MutationHeader: mut, RequestKey: rows[i].RequestKey,
				Route: route, OwnerEndpoint: other.OwnerEndpoint, LeaseEndpoint: other.LaneLeaseEndpoint, LeaseServerKeySHA256: other.LaneLeaseServerKeySHA256, SupersedesAllocationSHA256: route.PreviousAllocationSHA})
			if err == nil {
				t.Fatal("writer attached another pool's custody endpoint")
			}
		}
		issueQueuedLaneGrant(t, x)
		state, err := x.Server.Store().ReadBrokerGrantState(ctx)
		want := []admission.Resources{{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}, {CPU: 2000, RAM: 2048, Disk: 8192, Runners: 1}}[i]
		if err != nil || state.Allocated.Global != want {
			t.Fatal("incorrect size-profile charge", state.Allocated.Global, err)
		}
		name := []string{"runner-original", "runner-successor"}[i]
		id := []int64{123, 456}[i]
		_, retire := x.StartJob(i, job, name, id)
		if x.PhysicalStarts(i) != 1 {
			t.Fatal("selected host did not start the runner")
		}
		query := tier1writer.GuardedDirLaneTerminalRequest{Generation: 1, Allocation: original.Digest()}
		if _, err := h.Client.ReadDirLaneTerminal(ctx, query); err == nil {
			t.Fatal("signed release before physical retirement")
		}
		retire(true)
		proof, err := h.Client.ReadDirLaneTerminal(ctx, query)
		if err != nil || !proof.Verify(rows[i].Epoch, original, h.Template.CreateSigner.Public().(ed25519.PublicKey)) {
			t.Fatalf("original release unavailable: %+v %v", proof, err)
		}
		if again, err := h.Client.ReadDirLaneTerminal(ctx, query); err != nil || again != proof {
			t.Fatal("failed exact signed release replay", err)
		}
		query.Generation++
		if _, err := h.Client.ReadDirLaneTerminal(ctx, query); err == nil {
			t.Fatal("stale generation read signed release")
		}
		x.Queue(i, 0)
		daemons[i].drive(t)
	}
	rows, err := x.Server.Store().ReadDirLaneReservations(ctx, x.Group)
	if err != nil || len(rows) != 2 || rows[0].RequestKey == rows[1].RequestKey || rows[0].State != "released" || rows[1].State != "released" {
		t.Fatal(rows, err)
	}
}

func TestCommissionedInactivePoolJoinsWithoutInterruptingRunningJob(t *testing.T) {
	ctx := t.Context()
	x := tier1writer.NewUnattendedFixture(t)
	s := x.Server.Store()
	act, auth, err := s.LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	env := func(id string) admission.Tier1WriterEnvelope {
		return admission.Tier1WriterEnvelope{Role: admission.Tier1RoleOperator, CallerFingerprint: act.Spec.OperatorClientLeaf, Generation: auth.Generation, OperationID: strings.Repeat(id, 64)}
	}
	p, err := s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	target := x.Hosts[1].Spec
	for i := range p.Repositories {
		r := &p.Repositories[i]
		if r.ID == target.RepositoryID {
			r.MaxRunners = 0
			for j := range r.Pools {
				r.Pools[j].MaxRunners = 0
				r.Pools[j].WarmIdle = 0
			}
		}
	}
	if _, _, err := s.ReplaceActiveBrokerPolicy(ctx, env("1"), p); err != nil {
		t.Fatal(err)
	}
	ds := []unattendedDaemon{}
	for _, h := range x.Hosts {
		d := openUnattendedDaemon(t, x, h, t.TempDir())
		if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
			t.Fatal(err)
		}
		ds = append(ds, d)
	}
	x.Queue(0, 91)
	if r := ds[0].drive(t); r.Ready == nil {
		t.Fatal(r)
	}
	issueQueuedLaneGrant(t, x)
	_, finishA := x.StartJob(0, 91, "runner-original", 123)
	before, err := s.ReadBrokerGrantState(ctx)
	if err != nil || before.Allocated.Global.Runners != 1 {
		t.Fatal(before.Allocated, err)
	}
	read, err := s.ReadFleetScopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var change admission.FleetScopeChange
	for _, row := range read.Scopes {
		if row.PoolID == target.GARMPoolID {
			if row.Status != "ready_to_enable" {
				t.Fatal(row)
			}
			change = admission.FleetScopeChange{Host: row.Host, RepositoryID: row.RepositoryID, PoolID: row.PoolID, GroupID: row.GroupID, Revision: read.Revision, Review: row.Review, MaxRunners: 1, Reason: "add verified second repository to available pool capacity"}
		}
	}
	seq, _, err := s.EnableCommissionedPool(ctx, env("2"), change)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := s.ReadFleetPolicyReceipt(ctx, auth.Generation, act.Spec.OperatorClientLeaf, env("2").OperationID)
	if err != nil || receipt.AuditSequence != seq {
		t.Fatal(receipt, err)
	}
	after, err := s.ReadBrokerGrantState(ctx)
	if err != nil || before.Allocated.Global != after.Allocated.Global || x.PhysicalStarts(0) != 1 {
		t.Fatal(after.Allocated, err)
	}
	x.Queue(1, 92)
	if r := ds[1].drive(t); r.Ready != nil {
		t.Fatal("new pool preempted the running job", r)
	}
	finishA(true)
	x.Queue(1, 92)
	ds[0].drive(t)
	if r := ds[1].drive(t); r.Ready == nil {
		t.Fatal("could not use newly admitted commissioned pool", r)
	}
	issueQueuedLaneGrant(t, x)
	_, finishB := x.StartJob(1, 92, "runner-successor", 456)
	finishB(true)
	if x.PhysicalStarts(0) != 1 || x.PhysicalStarts(1) != 1 {
		t.Fatal("wrong underlying starts")
	}
}
