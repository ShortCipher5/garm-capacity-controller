//go:build linux

package tier1writer_test

import (
	"os"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestFirstBirthPendingChargeBlocksOtherHostBeforeAnyPhysicalPromotion(t *testing.T) {
	ctx := t.Context()
	x := tier1writer.NewBirthUnattendedFixture(t, func(controller, group, host string) string {
		return (laneprovision.LaneKey{Controller: controller, GroupID: group, Host: host, Epoch: 1}).AllocationID()
	})
	roots := []string{t.TempDir(), t.TempDir()}
	hold := &loseCommittedReserve{Client: x.Hosts[0].Client}
	a := openUnattendedDaemon(t, x, x.Hosts[0], roots[0], hold)
	b := openUnattendedDaemon(t, x, x.Hosts[1], roots[1])
	for _, d := range []unattendedDaemon{a, b} {
		if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	x.QueueBoth(91, 92)
	if r := a.drive(t); r.Ready != nil || !hold.dropped {
		t.Fatalf("first claim did not commit before lost acknowledgement %+v", r)
	}
	check := func() {
		t.Helper()
		state, err := x.Allocator.ReadPlanningState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		s := state.State
		if len(s.PoolProfiles) != 0 || len(s.NativeDomains) != 0 || len(s.HostBindings) != 0 || len(s.PendingBirthPools) != 2 || len(s.Grants) != 0 {
			t.Fatalf("unborn route gained native or stock authority: profiles=%d domains=%d bindings=%d pending=%d grants=%d", len(s.PoolProfiles), len(s.NativeDomains), len(s.HostBindings), len(s.PendingBirthPools), len(s.Grants))
		}
		p := x.Hosts[0].Spec.GARMPoolID
		want := s.PendingBirthPools[p].Resources
		if want.Runners != 1 || s.Allocated.Global != want || s.Allocated.Pools[p] != want || s.Allocated.Hosts[x.Hosts[0].Spec.Host] != want || len(state.Charges) != 1 {
			t.Fatalf("pre-grant charge %+v, want %+v", s.Allocated, want)
		}
		if x.Hosts[0].AllocationCount() != 0 || x.Hosts[1].AllocationCount() != 0 {
			t.Fatal("storage allocated before receipt recovery")
		}
	}
	check()
	x.Restart()
	b = openUnattendedDaemon(t, x, x.Hosts[1], roots[1])
	x.Queue(1, 92)
	if r := b.drive(t); r.Ready != nil {
		t.Fatalf("competitor bypassed first charge %+v", r)
	}
	check()
	rows, err := x.Server.Store().ReadDirLaneReservations(ctx, x.Group)
	if err != nil || len(rows) != 1 || rows[0].WorkflowJobID != 91 || rows[0].State != "reserved" {
		t.Fatalf("pending claims %+v %v", rows, err)
	}
	snapshot, err := x.Server.Store().ReadSnapshot(ctx)
	if err != nil || snapshot.FleetSummary == nil || snapshot.FleetSummary.Waits == nil || len(*snapshot.FleetSummary.Waits) == 0 || (*snapshot.FleetSummary.Waits)[0].JobID != "92" {
		t.Fatalf("missing canonical competing wait %+v %v", snapshot.FleetSummary, err)
	}
}
