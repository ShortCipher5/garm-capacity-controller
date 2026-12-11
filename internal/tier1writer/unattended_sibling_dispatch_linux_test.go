//go:build linux

package tier1writer_test

import (
	"os"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Two distinct repository pools use the same physical server in succession.
// The second first-generation daemon, credentials and journal belong only to
// its own pool. Its original does not inherit the first pool's owner binding.
func TestFirstCommissionedSiblingPoolDispatchesAndRetiresOnOriginalHost(t *testing.T) {
	ctx := t.Context()
	x := tier1writer.NewFourRouteBirthFixture(t, func(controller, group, host, pool string) string {
		return (laneprovision.LaneKey{Controller: controller, GroupID: group, Host: host, Pool: pool, Epoch: 1}).AllocationID()
	})
	originalHost := x.Hosts[0].Spec.Host
	sibling := x.Hosts[3]
	if originalHost != sibling.Spec.Host || x.Hosts[0].Spec.RepositoryID == sibling.Spec.RepositoryID || x.Hosts[0].Spec.NativeServerKey == sibling.Spec.NativeServerKey {
		t.Fatal("expected distinct native originals for two repositories on one physical server")
	}
	// Keep this run reproducible through the ordinary operator policy. The
	// alternate host remains commissioned, with its two pools capped at zero.
	store := x.Server.Store()
	act, auth, err := store.LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := store.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := range policy.Repositories {
		for j := range policy.Repositories[i].Pools {
			p := &policy.Repositories[i].Pools[j]
			if p.ID != x.Hosts[0].Spec.GARMPoolID && p.ID != sibling.Spec.GARMPoolID {
				p.MaxRunners = 0
			}
		}
	}
	change := admission.Tier1WriterEnvelope{Generation: auth.Generation, Role: admission.Tier1RoleOperator, CallerFingerprint: act.Spec.OperatorClientLeaf, OperationID: tier1writer.DeterministicOperationID("same-physical-host-test", originalHost)}
	if _, _, err = store.ReplaceActiveBrokerPolicy(ctx, change, policy); err != nil {
		t.Fatal(err)
	}

	var priorKey string
	for i, tc := range []struct {
		repo, route int
		job, runner int64
		name        string
	}{{0, 0, 91, 123, "runner-original"}, {1, 3, 92, 746, "runner-second-pool"}} {
		h := x.Hosts[tc.route]
		journal := t.TempDir()
		d := openUnattendedDaemon(t, x, h, journal)
		if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
			t.Fatal(err)
		}
		x.Queue(tc.repo, tc.job)
		if report := d.drive(t); report.Ready == nil || report.Ready.Host != originalHost {
			t.Fatalf("pool %s was not replenished: %+v", h.Spec.GARMPoolID, report)
		}
		if i == 1 {
			// Recovery must resolve the sibling's actual route and owner.
			x.Restart()
			d = openUnattendedDaemon(t, x, h, journal)
		}
		issueQueuedLaneGrant(t, x)
		_, retire := x.StartJob(tc.route, tc.job, tc.name, tc.runner)
		if x.PhysicalStarts(tc.route) != 1 {
			t.Fatalf("pool %s CREATEs %d", h.Spec.GARMPoolID, x.PhysicalStarts(tc.route))
		}
		retire(false)
		held, err := x.Server.Store().ReadBrokerGrantState(ctx)
		if err != nil || held.Allocated.Hosts[originalHost].Runners != 1 || held.Allocated.Pools[h.Spec.GARMPoolID].Runners != 1 {
			t.Fatalf("held original lost physical or pool charge: %+v %v", held.Allocated, err)
		}
		first := retire(true)
		if again := retire(true); again.Receipt != first.Receipt || first.Receipt.Request.Key == priorKey {
			t.Fatal("release did not replay the exact stock command")
		}
		priorKey = first.Receipt.Request.Key
		x.Queue(tc.repo, 0)
		d.drive(t)
	}
	final, err := x.Server.Store().ReadSnapshot(ctx)
	if err != nil || final.Allocated.Global != (admission.Resources{}) || final.FleetSummary == nil || final.FleetSummary.RecentLanes == nil || len(*final.FleetSummary.RecentLanes) != 2 {
		t.Fatalf("missing final two releases or nonzero charge: %+v %v", final.Allocated, err)
	}
	seen := map[string]bool{}
	for _, row := range *final.FleetSummary.RecentLanes {
		if row.Release == nil || row.State != "released" || seen[row.Release.Original] {
			t.Fatal("missing or duplicate physical original", row)
		}
		seen[row.Release.Original] = true
	}
}
