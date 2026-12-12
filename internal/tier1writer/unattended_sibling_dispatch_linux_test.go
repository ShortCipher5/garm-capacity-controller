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
	originalHost := restrictToSiblingPools(t, x)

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

func TestConcurrentCommissionedPoolsPreserveSiblingCharges(t *testing.T) {
	ctx := t.Context()
	x := tier1writer.NewConcurrentBirthFixture(t, func(controller, group, host, pool string) string {
		return (laneprovision.LaneKey{Controller: controller, GroupID: group, Host: host, Pool: pool, Epoch: 1}).AllocationID()
	})
	originalHost := restrictToSiblingPools(t, x)
	sibling := x.Hosts[3]

	var daemons []unattendedDaemon
	roots := []string{t.TempDir(), t.TempDir()}
	for i, h := range []*tier1writer.UnattendedHost{x.Hosts[0], sibling} {
		d := openUnattendedDaemon(t, x, h, roots[i])
		if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
			t.Fatal(err)
		}
		daemons = append(daemons, d)
	}
	x.QueueBoth(91, 92)
	type outcome struct {
		report laneprovision.DriveReport
		err    error
	}
	start := make(chan struct{})
	results := make(chan outcome, len(daemons))
	for _, d := range daemons {
		go func() {
			<-start
			report, err := d.p.DriveDemand(ctx, d.cfg, d.source)
			results <- outcome{report, err}
		}()
	}
	close(start)
	for range daemons {
		got := <-results
		if got.err != nil || got.report.Ready == nil {
			t.Errorf("sibling reservation: %+v %v", got.report, got.err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	both := admission.Resources{CPU: 4000, RAM: 5120, Disk: 12288, Runners: 2}
	check := func(want admission.Resources) {
		t.Helper()
		state, e := x.Server.Store().ReadBrokerGrantState(ctx)
		if e != nil || state.Allocated.Global != want || state.Allocated.Hosts[originalHost] != want {
			t.Fatalf("want %+v, got %+v, %v", want, state.Allocated, e)
		}
	}
	check(both)
	checkConcurrentBrowser(t, x, "reserved")
	x.Restart()
	daemons[0] = openUnattendedDaemon(t, x, x.Hosts[0], roots[0])
	check(both)
	// Both jobs stay queued while the allocator replans against the first grant.
	x.QueueBoth(91, 92)
	issueQueuedLaneGrant(t, x)
	check(both)
	issueQueuedLaneGrant(t, x)
	check(both)
	_, retireB := x.StartJob(3, 92, "runner-second-pool", 746)
	_, retireA := x.StartJob(0, 91, "runner-original", 123)
	check(both)
	snapshot, err := x.Server.Store().ReadSnapshot(ctx)
	if err != nil || snapshot.FleetSummary == nil || snapshot.FleetSummary.LiveSizes == nil {
		t.Fatalf("missing size accounting: %v", err)
	}
	sizes := *snapshot.FleetSummary.LiveSizes
	if len(sizes) != 2 || sizes[0].Size.CPU != 1000 || sizes[1].Size.CPU != 3000 || sizes[0].Consumed != 1 || sizes[1].Consumed != 1 {
		t.Fatalf("size counts: %+v", sizes)
	}
	retireB(false)
	x.Queue(0, 93)
	r := daemons[0].drive(t)
	if r.Ready != nil {
		t.Fatal("overcommitted sibling", r)
	}
	snapshot, err = x.Server.Store().ReadSnapshot(ctx)
	if err != nil || snapshot.FleetSummary == nil || snapshot.FleetSummary.Waits == nil || len(*snapshot.FleetSummary.Waits) != 1 {
		items, qe := daemons[0].source.Queued(ctx)
		t.Fatalf("missing placement decision %v %+v report=%+v queue=%+v err=%v", err, snapshot.FleetSummary, r, items, qe)
	}
	wait := (*snapshot.FleetSummary.Waits)[0]
	if wait.JobID != "93" || wait.Reason != "global_cpu" {
		t.Fatalf("wrong refusal: %+v", wait)
	}
	check(both)
	checkConcurrentBrowser(t, x, "waiting")
	retireA(true)
	check(admission.Resources{CPU: 3000, RAM: 4096, Disk: 8192, Runners: 1})
	x.Queue(0, 93)
	if got := daemons[0].drive(t); got.Ready == nil || got.Ready.Epoch != 2 {
		t.Fatalf("successor after retirement: %+v", got)
	}
	check(both)
	issueQueuedLaneGrant(t, x)
	_, retireC := x.StartJob(0, 93, "runner-third", 789)
	check(both)
	retireB(true)
	check(admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1})
	retireC(true)
	check(admission.Resources{})
	checkConcurrentBrowser(t, x, "released")
}

func restrictToSiblingPools(t *testing.T, x *tier1writer.UnattendedFixture) string {
	t.Helper()
	ctx := t.Context()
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
	return originalHost
}

// A lost reserve reply leaves A charged without a physical route. Both jobs
// remain queued. Only B has a route eligible for grant transfer.
func TestConcurrentGrantSkipsUnattachedOriginal(t *testing.T) {
	ctx := t.Context()
	x := tier1writer.NewConcurrentBirthFixture(t, func(controller, group, host, pool string) string {
		return (laneprovision.LaneKey{Controller: controller, GroupID: group, Host: host, Pool: pool, Epoch: 1}).AllocationID()
	})
	host := restrictToSiblingPools(t, x)
	a, b := x.Hosts[0], x.Hosts[3]
	root := t.TempDir()
	lost := &loseCommittedReserve{Client: a.Client}
	first := openUnattendedDaemon(t, x, a, root, lost)
	second := openUnattendedDaemon(t, x, b, t.TempDir())
	for _, d := range []unattendedDaemon{first, second} {
		if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	x.QueueBoth(91, 92)
	if got := first.drive(t); got.Ready != nil || !lost.dropped || a.AllocationCount() != 0 {
		t.Fatalf("lost reservation: %+v", got)
	}
	if got := second.drive(t); got.Ready == nil {
		t.Fatalf("sibling refused: %+v", got)
	}
	v, err := x.Allocator.ReadPlanningState(ctx)
	if err != nil || !v.ConcurrentDirPools || len(v.ReadyDirJobs) != 1 || v.ReadyDirJobs[b.Spec.GARMPoolID] != 92 ||
		v.State.Allocated.Hosts[host] != (admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}) {
		t.Fatalf("unattached claim lost or transferred: %+v %+v %v", v.ReadyDirJobs, v.State.Allocated, err)
	}
	issueQueuedLaneGrant(t, x)
	state, err := x.Server.Store().ReadBrokerGrantState(ctx)
	if err != nil || len(state.Grants) != 1 || state.Grants[0].Spec.Authority.PoolID != b.Spec.GARMPoolID || state.Allocated.Global.Runners != 2 {
		t.Fatalf("wrong grant or charge %+v %v", state.Allocated, err)
	}
	x.Restart()
	if got := openUnattendedDaemon(t, x, a, root).drive(t); got.Ready == nil || got.Ready.Epoch != 1 || a.AllocationCount() != 1 {
		t.Fatalf("lost ACK replay: %+v", got)
	}
	issueQueuedLaneGrant(t, x)
	state, err = x.Server.Store().ReadBrokerGrantState(ctx)
	if err != nil || len(state.Grants) != 2 || state.Allocated.Global.Runners != 2 || state.Allocated.Hosts[host].CPU != 4000 {
		t.Fatalf("double charge on replay %+v %v", state.Allocated, err)
	}
}
