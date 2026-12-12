//go:build linux

package tier1writer_test

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"os"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Both independently registered repo pools have live stock eligibility. A
// physical drain must send demand to the other commissioned machine while its
// first pending reservation alone consumes the only group slot.
func TestFirstCommissionedFourPoolOverflow(t *testing.T) {
	for repo := 0; repo < 2; repo++ {
		t.Run([]string{"repo-a", "repo-b"}[repo], func(t *testing.T) {
			ctx := t.Context()
			x := tier1writer.NewFourRouteBirthFixture(t, func(controller, group, host, pool string) string {
				return (laneprovision.LaneKey{Controller: controller, GroupID: group, Host: host, Pool: pool, Epoch: 1}).AllocationID()
			})
			primary, target := x.Hosts[repo], x.Hosts[repo+2]
			if target.Spec.RepositoryID != primary.Spec.RepositoryID || primary.Spec.Host == target.Spec.Host {
				t.Fatal("invalid overflow fixture")
			}
			if err := x.Server.Store().SetHostMode(ctx, primary.Spec.Host, "draining"); err != nil {
				t.Fatal(err)
			}
			barrier, err := x.Server.Store().BeginReconciliation(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var inventory admission.InventorySnapshot
			for _, h := range x.Hosts[:2] {
				inventory.Hosts = append(inventory.Hosts, admission.HostObservation{Host: h.Spec.Host, Healthy: true, ObservedAt: time.Now().UTC(), GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true})
			}
			if err := x.Server.Store().CompleteReconciliation(ctx, barrier, inventory); err != nil {
				t.Fatal(err)
			}
			x.Queue(repo, 91+int64(repo))
			setup := func(h *tier1writer.UnattendedHost, opt ...laneprovision.WriterLaneAPI) unattendedDaemon {
				d := openUnattendedDaemon(t, x, h, t.TempDir(), opt...)
				if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
					t.Fatal(err)
				}
				return d
			}
			if got := setup(primary).drive(t); got.Ready != nil {
				t.Fatal("draining physical host accepted demand", got)
			}
			lost := &loseCommittedReserve{Client: target.Client}
			if got := setup(target, lost).drive(t); got.Ready != nil || !lost.dropped {
				t.Fatalf("other commissioned pool did not win: %+v", got)
			}
			state, err := x.Allocator.ReadPlanningState(ctx)
			if err != nil {
				t.Fatal(err)
			}
			s := state.State
			if len(s.PendingBirthPools) != 4 || len(s.NativeDomains) != 0 || len(s.HostBindings) != 0 || len(s.Grants) != 0 || s.Allocated.Global.Runners != 1 || s.Allocated.Hosts[target.Spec.Host].Runners != 1 || s.Allocated.Pools[target.Spec.GARMPoolID].Runners != 1 {
				t.Fatalf("incorrect initial route accounting %+v", s.Allocated)
			}
			x.Queue(1-repo, 99)
			for _, h := range x.Hosts {
				if h != target {
					if got := setup(h).drive(t); got.Ready != nil {
						t.Fatal("pending original allowed a second physical claim", got)
					}
				}
			}
			rows, err := x.Server.Store().ReadDirLaneReservations(ctx, x.Group)
			if err != nil || len(rows) != 1 || rows[0].Pool != target.Spec.GARMPoolID {
				t.Fatalf("unexpected slot ownership %v %+v", err, rows)
			}
		})
	}
}
