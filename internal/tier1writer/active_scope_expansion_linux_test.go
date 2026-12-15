//go:build linux

package tier1writer_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestActiveFleetExpansionAddsThirdHostAndRepoAndDetachesDrainedScope(t *testing.T) {
	ctx := t.Context()
	x := tier1writer.NewExpandableBirthFixture(t, func(c, g, h string) string {
		return (laneprovision.LaneKey{Controller: c, GroupID: g, Host: h, Epoch: 1}).AllocationID()
	})
	store := x.Server.Store()
	operatorLeaf := x.OperatorLeaf()
	reconciler := expansionReconciler(t, x)
	if err := reconciler.Refresh(ctx); err != nil {
		t.Fatalf("initial two-host inventory: %v", err)
	}

	roots := []string{t.TempDir(), t.TempDir(), t.TempDir()}
	// Activate host-a and host-b through their real first-birth lifecycle so
	// the controller is already operational with retained history.
	for idx, spec := range []struct {
		job  int64
		name string
		id   int64
	}{{91, "runner-original", 123}, {92, "runner-successor", 456}} {
		h := x.Hosts[idx]
		d := openUnattendedDaemon(t, x, h, roots[idx])
		if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := reconciler.Refresh(ctx); err != nil {
			t.Fatalf("idx=%d refresh: %v", idx, err)
		}
		x.Queue(idx, spec.job)
		if report := d.drive(t); report.Ready == nil {
			t.Fatalf("initial host %d did not attach: %+v", idx, report)
		}
		issueQueuedLaneGrant(t, x)
		_, retire := x.StartJob(idx, spec.job, spec.name, spec.id)
		retire(true)
	}

	before, err := store.ReadSnapshot(ctx)
	if err != nil || len(before.Config.Hosts) != 2 || before.Allocated.Global != (admission.Resources{}) {
		t.Fatalf("expected two-host operational baseline: %+v %v", before.Config.Hosts, err)
	}

	// Enroll the third host and repository on the running controller.
	enrollment, hostObs, stockObs, policyC := x.ThirdHostEnrollment(t)
	if _, _, _, err := store.EnrollActiveScope(ctx, admission.Tier1WriterEnvelope{Generation: 1, OperationID: tier1writer.DeterministicOperationID("enroll-c-bad", "c"), Role: admission.Tier1RoleOperator, CallerFingerprint: operatorLeaf}, enrollment, hostObs, stockObs, policyC); !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("unreviewed enrollment accepted: %v", err)
	}
	review, err := store.ReviewActiveScopeEnrollment(ctx, enrollment)
	if err != nil || !review.Impact.NewHost || !review.Impact.NewRepository || !review.Impact.ReadinessReset {
		t.Fatalf("enrollment review: %+v %v", review, err)
	}
	enrollment.Review = review.Review
	env := admission.Tier1WriterEnvelope{Generation: 1, OperationID: tier1writer.DeterministicOperationID("enroll-c", "host-c"), Role: admission.Tier1RoleOperator, CallerFingerprint: operatorLeaf}
	receipt, replay, seq, err := store.EnrollActiveScope(ctx, env, enrollment, hostObs, stockObs, policyC)
	if err != nil || replay || receipt.BirthReceipt == "" {
		t.Fatalf("enroll third scope: %+v replay=%t err=%v", receipt, replay, err)
	}
	replayed, again, seq2, err := store.EnrollActiveScope(ctx, env, enrollment, hostObs, stockObs, policyC)
	if err != nil || !again || seq2 != seq || replayed != receipt {
		t.Fatalf("enrollment replay mismatch: %+v %+v %v", receipt, replayed, err)
	}
	if _, err := store.ReadFleetPolicyReceipt(ctx, 1, operatorLeaf, env.OperationID); err != nil {
		t.Fatalf("lost enrollment acknowledgement not recoverable: %v", err)
	}
	afterEnroll, err := store.ReadSnapshot(ctx)
	if err != nil || afterEnroll.Ready || len(afterEnroll.Config.Hosts) != 3 {
		t.Fatalf("scope enrollment must close readiness until fresh inventory: ready=%t hosts=%d err=%v", afterEnroll.Ready, len(afterEnroll.Config.Hosts), err)
	}

	// Recover the original acknowledgement after a restart, without an enrollment replay.
	x.Restart()
	store = x.Server.Store()
	reconciler.Store = store
	recovered, err := store.ReadFleetPolicyReceipt(ctx, 1, operatorLeaf, env.OperationID)
	if err != nil || recovered.Kind != "enroll_active_scope" || recovered.AuditSequence != seq || recovered.OperationID != env.OperationID {
		t.Fatalf("lost enrollment receipt across restart: %+v %v", recovered, err)
	}

	// Reconcile all three hosts, enable the new host and pool, and expand scaling groups.
	if err := reconciler.Refresh(ctx); err != nil {
		t.Fatalf("three-host inventory: %v", err)
	}
	snapAfterEnroll, err := store.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.MutateActiveHost(ctx, admission.Tier1WriterEnvelope{Generation: 1, OperationID: tier1writer.DeterministicOperationID("enable-host-c", "host-c"), Role: admission.Tier1RoleOperator, CallerFingerprint: operatorLeaf}, admission.PolicyChange{
		Revision: admission.PolicyRevision(snapAfterEnroll.Config), Action: "host_mode", Target: "host-c", Mode: "enabled", Reason: "enable verified third host",
	}); err != nil {
		t.Fatalf("enable third host: %v", err)
	}
	if err := reconciler.Refresh(ctx); err != nil {
		t.Fatalf("post-enable inventory: %v", err)
	}
	scopes, err := store.ReadFleetScopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rowC := scopes.Scopes[slices.IndexFunc(scopes.Scopes, func(r admission.FleetScopeRow) bool { return r.PoolID == enrollment.PoolID })]
	if rowC.Status != "ready_to_enable_first_birth" {
		t.Fatalf("unexpected third scope status: %+v", rowC)
	}
	if _, _, err := store.EnableCommissionedPool(ctx, admission.Tier1WriterEnvelope{Generation: 1, OperationID: tier1writer.DeterministicOperationID("enable", rowC.PoolID), Role: admission.Tier1RoleOperator, CallerFingerprint: operatorLeaf}, admission.FleetScopeChange{
		Host: rowC.Host, GroupID: rowC.GroupID, RepositoryID: rowC.RepositoryID, PoolID: rowC.PoolID, Revision: scopes.Revision, MaxRunners: 1, Review: rowC.Review, Reason: "enable third repository pool",
	}); err != nil {
		t.Fatal(err)
	}
	policy, err := store.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	policy.Groups[0].Limit = admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 2}
	policy.Groups = append(policy.Groups, admission.ServerGroup{
		ID: "99999999-9999-4999-8999-999999999999", ParentID: x.Group, Name: "Third host scaling group",
		Hosts: []string{"host-c"}, Repositories: []string{}, Pools: []string{enrollment.PoolID},
		Limit: admission.Resources{CPU: 2000, RAM: 4096, Disk: 8192, Runners: 1},
	})
	if _, _, err := store.ReplaceActiveBrokerPolicy(ctx, admission.Tier1WriterEnvelope{Generation: 1, OperationID: tier1writer.DeterministicOperationID("expand-groups", "c"), Role: admission.Tier1RoleOperator, CallerFingerprint: operatorLeaf}, policy); err != nil {
		t.Fatalf("expand scaling groups: %v", err)
	}
	if err := reconciler.Refresh(ctx); err != nil {
		t.Fatalf("post-group-expansion inventory: %v", err)
	}
	x.RegisterExpandedHost(2)

	// Process eligible work on the new host while an original host runs a job.
	daemonC := openUnattendedDaemon(t, x, x.Hosts[2], roots[2])
	if err := os.WriteFile(daemonC.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	x.QueueBoth(0, 0, 95)
	if report := daemonC.drive(t); report.Ready == nil {
		t.Fatalf("third host did not attach after expansion: %+v", report)
	}
	issueQueuedLaneGrant(t, x)
	_, retireC := x.StartJob(2, 95, "runner-third-c", 792)

	// Busy scope detachment must be refused while the third host is charged.
	busyPolicy, err := store.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	detach := admission.ActiveScopeDetachment{Host: "host-c", GroupID: x.Group, RepositoryID: enrollment.RepositoryID, PoolID: enrollment.PoolID, Revision: busyPolicy.Revision}
	busyReview, err := store.ReviewActiveScopeDetachment(ctx, detach)
	if err != nil || len(busyReview.Blockers) == 0 || busyReview.Impact.ChargedRunners != 1 {
		t.Fatalf("busy detachment preview must report blockers: %+v %v", busyReview, err)
	}
	detach.Review = busyReview.Review
	detach.Reason = "attempt busy detach"
	if _, _, _, err := store.DetachActiveScope(ctx, admission.Tier1WriterEnvelope{Generation: 1, OperationID: tier1writer.DeterministicOperationID("detach-busy", "c"), Role: admission.Tier1RoleOperator, CallerFingerprint: operatorLeaf}, detach); !errors.Is(err, admission.ErrActiveScopeBlocked) {
		t.Fatalf("busy detachment committed: %v", err)
	}

	// Existing hosts continue serving jobs after the expansion.
	daemonA := openUnattendedDaemon(t, x, x.Hosts[0], roots[0])
	if err := os.WriteFile(daemonA.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	x.Queue(0, 96)
	if report := daemonA.drive(t); report.Ready == nil {
		t.Fatalf("existing host stopped scaling after expansion: %+v", report)
	}
	issueQueuedLaneGrant(t, x)
	_, retireA := x.StartJob(0, 96, "runner-third", 789)
	retireA(true)
	retireC(true)

	// Drain and detach the third scope while preserving all historical records.
	if _, _, err := store.MutateActiveRepository(ctx, admission.Tier1WriterEnvelope{Generation: 1, OperationID: tier1writer.DeterministicOperationID("pause-c", "repo-c"), Role: admission.Tier1RoleOperator, CallerFingerprint: operatorLeaf}, admission.ActiveRepositoryChange{
		Action: "pause", Revision: busyPolicy.Revision, RepositoryID: enrollment.RepositoryID, Reason: "drain third repository",
	}); err != nil {
		t.Fatalf("pause third repository: %v", err)
	}
	snapBeforeDisable, err := store.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	paused, err := store.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	detach.Revision = paused.Revision
	if err := reconciler.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	enabledReview, err := store.ReviewActiveScopeDetachment(ctx, detach)
	if err != nil || !slices.ContainsFunc(enabledReview.Blockers, func(reason string) bool { return strings.Contains(reason, "Pause or drain the server") }) {
		t.Fatalf("enabled last host must block detachment: %+v %v", enabledReview, err)
	}
	detach.Review = enabledReview.Review
	if _, _, _, err := store.DetachActiveScope(ctx, admission.Tier1WriterEnvelope{Generation: 1, OperationID: tier1writer.DeterministicOperationID("detach-enabled", "c"), Role: admission.Tier1RoleOperator, CallerFingerprint: operatorLeaf}, detach); !errors.Is(err, admission.ErrActiveScopeBlocked) {
		t.Fatalf("enabled last host detached: %v", err)
	}
	if _, _, err := store.MutateActiveHost(ctx, admission.Tier1WriterEnvelope{Generation: 1, OperationID: tier1writer.DeterministicOperationID("disable-c", "host-c"), Role: admission.Tier1RoleOperator, CallerFingerprint: operatorLeaf}, admission.PolicyChange{
		Revision: admission.PolicyRevision(snapBeforeDisable.Config), Action: "host_mode", Target: "host-c", Mode: "disabled", Reason: "drain third host",
	}); err != nil {
		t.Fatalf("disable third host: %v", err)
	}
	if err := reconciler.Refresh(ctx); err != nil {
		t.Fatalf("post-drain inventory: %v", err)
	}
	drainedPolicy, err := store.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	detach.Revision = drainedPolicy.Revision
	detach.Reason = "remove drained third host and repository"
	detachReview, err := store.ReviewActiveScopeDetachment(ctx, detach)
	if err != nil || len(detachReview.Blockers) != 0 || !detachReview.Impact.HostRemoved || !detachReview.Impact.RepositoryGone {
		t.Fatalf("drained detachment review: %+v %v", detachReview, err)
	}
	detach.Review = detachReview.Review
	detachEnv := admission.Tier1WriterEnvelope{Generation: 1, OperationID: tier1writer.DeterministicOperationID("detach-c", "host-c"), Role: admission.Tier1RoleOperator, CallerFingerprint: operatorLeaf}
	stale := detach
	stale.Review = enabledReview.Review
	if _, _, _, err := store.DetachActiveScope(ctx, detachEnv, stale); !errors.Is(err, admission.ErrActiveScopeConflict) {
		t.Fatalf("stale host-mode review committed: %v", err)
	}
	detachReceipt, replay, _, err := store.DetachActiveScope(ctx, detachEnv, detach)
	if err != nil || replay || detachReceipt.Action != "detach" {
		t.Fatalf("detach drained scope: %+v replay=%t err=%v", detachReceipt, replay, err)
	}
	if _, err := store.ReadFleetPolicyReceipt(ctx, 1, operatorLeaf, detachEnv.OperationID); err != nil {
		t.Fatalf("detachment receipt missing: %v", err)
	}

	finalSnap, err := store.ReadSnapshot(ctx)
	if err != nil || len(finalSnap.Config.Hosts) != 2 || finalSnap.Allocated.Global != (admission.Resources{}) {
		t.Fatalf("unexpected post-detach snapshot: hosts=%d alloc=%+v err=%v", len(finalSnap.Config.Hosts), finalSnap.Allocated.Global, err)
	}
	finalPolicy, err := store.BrokerPolicy(ctx)
	if err != nil || len(finalPolicy.Repositories) != 2 || len(finalPolicy.Groups) != 1 {
		t.Fatalf("detached repository/group still active: %+v %v", finalPolicy, err)
	}
	act, _, err := store.LookupTier1Activation(ctx)
	if err != nil || !act.Spec.IsPoolDetached(enrollment.PoolID) || act.Spec.AuthorizesLanePeer("host-c", enrollment.PoolID, x.Hosts[2].ClientLeaf()) {
		t.Fatalf("detached pool still authorizes placement: %v", err)
	}
	if _, err := store.CurrentBrokerPoolProfiles(ctx); err != nil {
		t.Fatalf("historical pool profiles lost: %v", err)
	}
	if err := reconciler.Refresh(ctx); err != nil {
		t.Fatalf("remaining fleet inventory after detach: %v", err)
	}
	finalSnap, err = store.ReadSnapshot(ctx)
	if err != nil || !finalSnap.Ready || finalSnap.Allocated.Global != (admission.Resources{}) {
		t.Fatalf("remaining controller did not recover readiness: %+v %v", finalSnap, err)
	}

	x.Server.RemoveDirLaneTemplate(enrollment.Host, enrollment.PoolID)
	status, err := x.Allocator.InstalledStatus(ctx)
	if err != nil || !status.LaneReplenishmentReady {
		t.Fatalf("detached template blocked surviving lanes: %+v %v", status, err)
	}
	checkDetachedPlanning(t, store, enrollment.PoolID)

	// The two original repositories continue processing work after contraction.
	x.Queue(1, 97)
	daemonB := openUnattendedDaemon(t, x, x.Hosts[1], roots[1])
	if err := os.WriteFile(daemonB.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	if report := daemonB.drive(t); report.Ready == nil {
		t.Fatalf("remaining host failed to scale after contraction: %+v", report)
	}
	issueQueuedLaneGrant(t, x)
	_, retireB := x.StartJob(1, 97, "runner-b-after", 793)
	retireB(true)
	if snap, err := store.ReadSnapshot(ctx); err != nil || snap.Allocated.Global != (admission.Resources{}) || snap.GuardedInventoryHold != "" {
		t.Fatalf("final turnover did not settle cleanly: %+v %v", snap, err)
	}
}

func TestActiveFleetExpansionEnrollsSibling(t *testing.T) {
	t.Run("busy", func(t *testing.T) { testScopeExpansion(t, true, true) })
	t.Run("released", func(t *testing.T) { testScopeExpansion(t, false, true) })
}

func TestActiveFleetExpansionEnrollsThirdHostDuringJob(t *testing.T) {
	testScopeExpansion(t, true, false)
}

func testScopeExpansion(t *testing.T, busy, sibling bool) {
	ctx := t.Context()
	key := func(c, g, h string) string {
		return (laneprovision.LaneKey{Controller: c, GroupID: g, Host: h, Epoch: 1}).AllocationID()
	}
	var x *tier1writer.UnattendedFixture
	wantHosts := 3
	if sibling {
		wantHosts = 2
		x = tier1writer.NewExpandableSiblingFixture(t, key, func(c, g, h, p string) string {
			return (laneprovision.LaneKey{Controller: c, GroupID: g, Host: h, Pool: p, Epoch: 1}).AllocationID()
		})
	} else {
		x = tier1writer.NewExpandableBirthFixture(t, key)
	}
	store := x.Server.Store()
	d := openUnattendedDaemon(t, x, x.Hosts[0], t.TempDir())
	if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	x.Queue(0, 91)
	if report := d.drive(t); report.Ready == nil {
		t.Fatalf("initial allocation: %+v", report)
	}
	issueQueuedLaneGrant(t, x)
	_, finish := x.StartJob(0, 91, "runner-original", 123)
	before, err := store.ReadSnapshot(ctx)
	if err != nil || before.Allocated.Global.Runners != 1 {
		t.Fatalf("original runner missing: %+v %v", before.Allocated, err)
	}
	if !busy {
		finish(true)
		before, err = store.ReadSnapshot(ctx)
		if err != nil || before.Allocated.Global != (admission.Resources{}) {
			t.Fatalf("original did not retire: %+v %v", before.Allocated, err)
		}
	}
	in, host, stock, policy := x.ThirdHostEnrollment(t)
	preview, err := store.ReviewActiveScopeEnrollment(ctx, in)
	if err != nil || preview.Impact.NewHost == sibling || !preview.Impact.NewRepository {
		t.Fatalf("unexpected review: %+v %v", preview, err)
	}
	in.Review = preview.Review
	env := admission.Tier1WriterEnvelope{Generation: 1, OperationID: tier1writer.DeterministicOperationID("enroll-sibling", in.PoolID), Role: admission.Tier1RoleOperator, CallerFingerprint: x.OperatorLeaf()}
	if _, _, _, err := store.EnrollActiveScope(ctx, env, in, host, stock, policy); err != nil {
		t.Fatal(err)
	}
	after, err := store.ReadSnapshot(ctx)
	if err != nil || after.Ready || len(after.Config.Hosts) != wantHosts || len(after.Config.Pools) != 3 || after.Allocated.Global != before.Allocated.Global || after.Allocated.Pools[in.PoolID].Runners != 0 {
		t.Fatalf("enrollment stole or duplicated a charge: %+v %v", after.Allocated, err)
	}
	if busy {
		// This unattended fixture uses the non-capsule storage layout. A
		// production inventory cannot attest it. The original must keep its
		// exact identity and charge through both the hold and a restart.
		if err := expansionReconciler(t, x).Refresh(ctx); !errors.Is(err, admission.ErrReconciliation) {
			t.Fatalf("unsupported physical layout accepted: %v", err)
		}
		x.Restart()
		held, err := x.Server.Store().ReadSnapshot(ctx)
		if err != nil || held.Ready || held.Allocated.Global != before.Allocated.Global || x.PhysicalStarts(0) != 1 {
			t.Fatalf("uncertain original changed on restart: %+v %v", held.Allocated, err)
		}
		for key, original := range before.Reservations {
			if held.Reservations[key].Request != original.Request {
				t.Fatal("lost original reservation")
			}
		}
		return
	}
	reconciler := expansionReconciler(t, x)
	if err := reconciler.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	x.RegisterExpandedHost(2)
	if _, err := x.Hosts[2].Client.ReadPlanningState(ctx); err != nil {
		t.Fatalf("enrolled sibling could not read planning state: %v", err)
	}
	policyAfter, err := store.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	detach := admission.ActiveScopeDetachment{GroupID: in.GroupID, Host: in.Host, RepositoryID: in.RepositoryID, PoolID: in.PoolID, Revision: policyAfter.Revision, Reason: "remove only the unused sibling route"}
	reviewed, err := store.ReviewActiveScopeDetachment(ctx, detach)
	if err != nil || reviewed.Impact.HostRemoved || len(reviewed.Blockers) != 0 {
		t.Fatalf("unexpected sibling removal impact: %+v %v", reviewed, err)
	}
	detach.Review = reviewed.Review
	env.OperationID = tier1writer.DeterministicOperationID("detach-sibling", in.PoolID)
	if _, _, _, err := store.DetachActiveScope(ctx, env, detach); err != nil {
		t.Fatal(err)
	}
	if err := reconciler.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Hosts[2].Client.ReadPlanningState(ctx); err == nil {
		t.Fatal("detached birth peer retained planning access")
	}
	if _, err := x.Hosts[2].Client.ReadDirLaneAuthority(ctx); err == nil {
		t.Fatal("detached birth peer retained provisioning access")
	}
	if _, err := x.Hosts[0].Client.ReadDirLaneAuthority(ctx); err != nil {
		t.Fatalf("surviving sibling lost authority: %v", err)
	}
	checkDetachedPlanning(t, store, in.PoolID)
	scopes, err := store.ReadFleetScopes(ctx)
	if err != nil || len(scopes.Scopes) != 2 {
		t.Fatalf("surviving routes orphaned: %+v %v", scopes, err)
	}
}

func checkDetachedPlanning(t *testing.T, store *admission.SQLiteStore, pool string) {
	t.Helper()
	ctx := t.Context()
	check := func(name string, state admission.BrokerGrantState, err error) {
		t.Helper()
		if err != nil || !state.Ready || state.Allocated.Global != (admission.Resources{}) {
			t.Fatalf("%s unavailable after detachment: ready=%t allocated=%+v err=%v", name, state.Ready, state.Allocated.Global, err)
		}
		_, pending := state.PendingBirthPools[pool]
		_, bound := state.PoolHostBindings[pool]
		_, native := state.PoolNativeDomains[pool]
		if pending || bound || native || len(state.PoolHostBindings)+len(state.PendingBirthPools) != 2 {
			t.Fatalf("%s returned stale or missing routes after detachment", name)
		}
	}
	state, err := store.ReadBrokerGrantState(ctx)
	check("grants", state, err)
	state, _, _, err = store.ReadNewLanePlanningState(ctx)
	check("lane planning", state, err)
	state, _, _, err = store.ReadConcurrentDirGrantPlan(ctx, nil)
	check("concurrent grants", state, err)
}

func expansionReconciler(t *testing.T, x *tier1writer.UnattendedFixture) *tier1writer.GuardedDirInventoryReconciler {
	t.Helper()
	stockCfg := x.StockConfiguration()

	source, err := garmapi.NewManagedControllerInventory(stockCfg.Endpoint, stockCfg.ManagedServerKeyPin, x.Controller, stockCfg.TLS, []string{"stock"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(source.Close)

	hostReader := func(h *tier1writer.UnattendedHost) tier1writer.GuardedDirHostInventory {
		return func(ctx context.Context) (admission.GuardedDirInventoryHost, error) {
			act, _, err := x.Server.Store().LookupTier1Activation(ctx)
			if err != nil {
				return admission.GuardedDirInventoryHost{}, err
			}
			boot := ""
			identity := nativeidentity.Fingerprint([]byte(h.Spec.Host))
			for _, b := range act.Spec.BirthScopes {
				if b.Scope.Host == h.Spec.Host && !act.Spec.IsPoolDetached(b.Scope.PoolID) {
					boot = b.BootID
					identity = b.Scope.HostIdentitySHA256
					break
				}
			}
			generations := []dirinventory.Generation{}
			if a := h.ActiveAllocation(); a != nil && !h.Retired() {
				generation := dirinventory.Generation{Allocation: *a, State: "allocated", Instances: []dirinventory.Instance{}, Operations: []dirinventory.Operation{}}
				if running := h.RunningOriginal(); running != nil {
					generation.Instances = []dirinventory.Instance{{Name: running.PreStart.NativeName, ResourceID: running.PreStart.ResourceID, Running: true}}
					generation.Operations = []dirinventory.Operation{{ID: running.StartOperation, Status: 200, Instances: []string{running.PreStart.NativeName}}}
				}
				generations = append(generations, generation)
			}
			return admission.GuardedDirInventoryHost{Host: h.Spec.Host, HostIdentitySHA256: identity, BootID: boot, Generations: generations, ObservedAt: time.Now().UTC()}, nil
		}
	}
	reconciler := &tier1writer.GuardedDirInventoryReconciler{Store: x.Server.Store(), Stock: source, Hosts: map[string]tier1writer.GuardedDirHostInventory{
		"host-a": hostReader(x.Hosts[0]),
		"host-b": hostReader(x.Hosts[1]),
	}}
	// A pre-staged reader for a not-yet-enrolled host must not break the
	// two-host controller's reconciliation.
	if len(x.Hosts) > 2 && x.Hosts[2].Spec.Host == "host-c" {
		if err := reconciler.RegisterHost("host-c", hostReader(x.Hosts[2])); err != nil {
			t.Fatal(err)
		}
	}
	return reconciler
}
