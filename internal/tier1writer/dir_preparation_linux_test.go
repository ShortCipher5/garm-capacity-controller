package tier1writer_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestPreparedOriginalRequiresPositiveProofAndExactDemand(t *testing.T) {
	ctx := t.Context()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := tier1writer.NewPreparedBirthFixture(t, hex.EncodeToString(pub))
	restrictToSiblingPools(t, x)
	h := x.Hosts[0]
	pool := h.Spec.GARMPoolID
	setMinimum := func(minimum int64) {
		t.Helper()
		store := x.Server.Store()
		act, auth, err := store.LookupTier1Activation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		policy, err := store.BrokerPolicy(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, repo := range policy.Repositories {
			for j, p := range repo.Pools {
				if p.ID == pool {
					repo.Pools[j].MinPrepared = minimum
				}
			}
		}
		env := admission.Tier1WriterEnvelope{Generation: auth.Generation, Role: admission.Tier1RoleOperator, CallerFingerprint: act.Spec.OperatorClientLeaf, OperationID: tier1writer.DeterministicOperationID("preparation", pool+"-"+strconv.FormatInt(policy.Revision, 10))}
		if _, _, err = store.ReplaceActiveBrokerPolicy(ctx, env, policy); err != nil {
			t.Fatal(err)
		}
	}
	setMinimum(1)
	plan := func(withdraw string) {
		t.Helper()
		view, err := x.Allocator.ReadPlanningState(ctx)
		if err != nil || view.PreparationPools[pool] != h.Spec.Host {
			t.Fatal("plan", err, view.PreparationPools)
		}
		until := time.Now().Add(10 * time.Second)
		if err = x.Allocator.PlanDirPreparation(ctx, view.Generation, view.State.Sequence, pool, withdraw, until); err != nil {
			t.Fatal("intent", err)
		}
	}
	check := func(state string) admission.DirPreparation {
		t.Helper()
		row, err := h.Client.ReadDirPreparation(ctx, pool)
		if err != nil || row.State != state {
			t.Fatal("read", row, err)
		}
		view, err := x.Allocator.ReadPlanningState(ctx)
		if err != nil || view.State.Allocated.Global != row.Size || len(view.State.DirPreparations) != int(row.Size.Runners) || len(view.ReadyDirJobs) != 0 {
			t.Fatal("planning", view.State.Allocated, err)
		}
		current, err := x.Server.Store().ReadBrokerGrantState(ctx)
		if err != nil || current.Allocated.Hosts[h.Spec.Host] != row.Size || current.Allocated.Pools[pool] != row.Size || current.Allocated.Global != row.Size {
			t.Fatal("charge", current.Allocated, err)
		}
		status, err := x.Allocator.InstalledStatus(ctx)
		if err != nil || !status.LaneReplenishmentReady || status.GroupCharged[x.Group] != row.Size.Runners {
			t.Fatal("readiness", state, status.LaneReplenishmentReady, err)
		}
		if h.AllocationCount() != 0 || h.ActiveAllocation() != nil || h.RunningOriginal() != nil {
			t.Fatal("premature stock runner")
		}
		return row
	}
	prove := func(row admission.DirPreparation) admission.DirPreparationReceipt {
		t.Helper()
		digest := strings.Repeat("3", 64)
		if row.State == "withdrawing" {
			if _, err := admission.SignDirPreparation(row, row.BackingDigest, key); err == nil {
				t.Fatal("accepted backing proof as withdrawal")
			}
			digest = strings.Repeat("5", 64)
		}
		proof, err := admission.SignDirPreparation(row, digest, key)
		if err != nil {
			t.Fatal(err)
		}
		invalid := proof
		invalid.Digest = strings.Repeat("4", 64)
		if h.Client.ReportDirPreparation(ctx, invalid) == nil || x.Hosts[3].Client.ReportDirPreparation(ctx, proof) == nil {
			t.Fatal("unverified authority")
		}
		check(row.State)
		for range 2 {
			if err := h.Client.ReportDirPreparation(ctx, proof); err != nil {
				t.Fatal("report", err)
			}
		}
		return proof
	}
	x.Queue(0, 0)
	result, err := brokerinput.ActiveGrantCycle(ctx, x.Allocator, x.Demand, capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 100}, time.Minute)
	if err != nil || len(result.Grants) != 0 {
		t.Fatal("automatic preparation", result, err)
	}
	original := check("preparing")
	x.Restart()
	if check("preparing") != original {
		t.Fatal("lost charge")
	}
	prove(original)
	check("prepared")
	checkConcurrentBrowser(t, x, "prepared")
	setMinimum(0)
	result, err = brokerinput.ActiveGrantCycle(ctx, x.Allocator, x.Demand, capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 100}, time.Minute)
	if err != nil || len(result.Grants) != 0 {
		t.Fatal("reduce target", result, err)
	}
	checkConcurrentBrowser(t, x, "withdrawing")
	withdrawal := check("withdrawing")
	x.Restart()
	prove(withdrawal)
	check("")
	setMinimum(1)
	plan("")
	interrupted := check("preparing")
	for _, host := range x.Hosts {
		x.Server.SetDirLaneSuspended(host.Spec.GARMPoolID, true)
	}
	if _, err := h.Client.ReadDirPreparation(ctx, pool); err == nil {
		t.Fatal("suspended route could still prepare a backing")
	}
	if status, err := x.Allocator.InstalledStatus(ctx); err != nil || status.LaneReplenishmentReady || status.GroupCharged[x.Group] != interrupted.Size.Runners {
		t.Fatal("all approvals suspended", status.LaneReplenishmentReady, err)
	}
	for _, host := range x.Hosts {
		if host.Spec.GARMPoolID != pool {
			x.Server.SetDirLaneSuspended(host.Spec.GARMPoolID, false)
		}
	}
	plan(interrupted.ID)
	cancel := check("withdrawing")
	if !cancel.CancelUnconfirmed || cancel.BackingDigest != "" {
		t.Fatal("missing explicit cancellation fence")
	}
	late, err := admission.SignDirPreparation(interrupted, strings.Repeat("a", 64), key)
	if err != nil || h.Client.ReportDirPreparation(ctx, late) == nil {
		t.Fatal("accepted late materialization after cancellation")
	}
	prove(cancel)
	check("")
	view, err := x.Allocator.ReadPlanningState(ctx)
	if err != nil || !view.SuspendedDirPools[pool] || x.Allocator.PlanDirPreparation(ctx, view.Generation, view.State.Sequence, pool, "", time.Now().Add(10*time.Second)) == nil {
		t.Fatal("suspended pool admitted preparation", err)
	}
	x.Server.SetDirLaneSuspended(pool, false)
	plan("")
	next := check("preparing")
	if next.ID == original.ID || next.RequestKey != original.RequestKey {
		t.Fatal("preparation identity reuse or lane skip")
	}
	prove(next)
	ready := check("prepared")
	d := openUnattendedDaemon(t, x, h, t.TempDir())
	if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	x.Queue(0, 91)
	if report := d.drive(t); report.Ready == nil {
		t.Fatal("queued job could not consume preparation", report)
	}
	lane, err := x.Server.Store().LookupDirLaneReservation(ctx, next.RequestKey)
	if err != nil || lane.PreparationID != ready.ID || lane.BackingDigest != ready.BackingDigest || lane.WorkflowJobID != 91 {
		t.Fatal("transfer", lane, err)
	}
	current, err := x.Server.Store().ReadBrokerGrantState(ctx)
	if err != nil || current.Allocated.Global != ready.Size || len(current.DirPreparations) != 0 {
		t.Fatal("transfer accounting", current.Allocated, err)
	}
	issueQueuedLaneGrant(t, x)
	_, retire := x.StartJob(0, 91, "runner-original", 123)
	retire(true)
	current, err = x.Server.Store().ReadBrokerGrantState(ctx)
	if err != nil || current.Allocated.Global != (admission.Resources{}) {
		t.Fatal("retirement", current.Allocated, err)
	}

	x.Queue(0, 0)
	d.drive(t)
	result, err = brokerinput.ActiveGrantCycle(ctx, x.Allocator, x.Demand, capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 100}, time.Minute)
	if err != nil || len(result.Grants) != 0 {
		t.Fatal("replenishment", result, err)
	}
	successor, err := h.Client.ReadDirPreparation(ctx, pool)
	if err != nil || successor.State != "preparing" || successor.Epoch != ready.Epoch+1 || successor.RequestKey == ready.RequestKey || successor.Size != ready.Size || h.AllocationCount() != 1 {
		t.Fatal("successor identity", successor, err)
	}
	plan(successor.ID)
	closed, err := h.Client.ReadDirPreparation(ctx, pool)
	if err != nil || !closed.CancelUnconfirmed {
		t.Fatal("successor withdrawal", closed, err)
	}
	proof, err := admission.SignDirPreparation(closed, strings.Repeat("6", 64), key)
	if err != nil || h.Client.ReportDirPreparation(ctx, proof) != nil {
		t.Fatal("successor proof", err)
	}
	current, err = x.Server.Store().ReadBrokerGrantState(ctx)
	if err != nil || current.Allocated.Global != (admission.Resources{}) {
		t.Fatal("successor balance", current.Allocated, err)
	}
}
