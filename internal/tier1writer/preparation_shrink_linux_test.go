package tier1writer_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// A ready lane redeems an existing charge only when issuing its grant. Its
// full charge still competes with idle backing under a reduced group limit.
func TestPreparationShrinkRetainsAttachedChargeBeforeGrant(t *testing.T) {
	ctx := t.Context()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	x := tier1writer.NewPreparedBirthFixture(t, hex.EncodeToString(pub))
	host := restrictToSiblingPools(t, x)
	idle, job := x.Hosts[0], x.Hosts[3]
	pool := idle.Spec.GARMPoolID
	store := x.Server.Store()
	change := func(runners int64, op string) {
		t.Helper()
		act, auth, err := store.LookupTier1Activation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		policy, err := store.BrokerPolicy(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, repo := range policy.Repositories {
			for i, p := range repo.Pools {
				if p.ID == pool {
					repo.Pools[i].MinPrepared = 1
				}
			}
		}
		for i, g := range policy.Groups {
			if g.ID == x.Group {
				policy.Groups[i].Limit.Runners = runners
			}
		}
		env := admission.Tier1WriterEnvelope{Generation: auth.Generation, Role: admission.Tier1RoleOperator, CallerFingerprint: act.Spec.OperatorClientLeaf, OperationID: tier1writer.DeterministicOperationID("shrink-preparation", op)}
		if _, _, err := store.ReplaceActiveBrokerPolicy(ctx, env, policy); err != nil {
			t.Fatal(err)
		}
	}
	cycle := func() {
		t.Helper()
		got, err := brokerinput.ActiveGrantCycle(ctx, x.Allocator, x.Demand, capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 100}, time.Minute)
		if err != nil || len(got.Grants) != 0 {
			t.Fatalf("unexpected grant %+v %v", got, err)
		}
	}
	prove := func(state, digest string) {
		t.Helper()
		row, err := idle.Client.ReadDirPreparation(ctx, pool)
		if err != nil || row.State != state {
			t.Fatalf("expected %s got %s %v", state, row.State, err)
		}
		proof, err := admission.SignDirPreparation(row, strings.Repeat(digest, 64), key)
		if err != nil {
			t.Fatal(err)
		}
		if err := idle.Client.ReportDirPreparation(ctx, proof); err != nil {
			t.Fatal(err)
		}
	}
	change(2, "prepare")
	x.Queue(0, 0)
	cycle()
	prove("preparing", "3")
	x.Queue(1, 92)
	d := openUnattendedDaemon(t, x, job, t.TempDir())
	if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	if r := d.drive(t); r.Ready == nil {
		t.Fatal("sibling not attached", r)
	}
	change(1, "shrink")
	view, err := x.Allocator.ReadPlanningState(ctx)
	if err != nil || view.ReadyDirJobs[job.Spec.GARMPoolID] != 92 || view.State.Allocated.Global.Runners != 1 {
		t.Fatalf("missing grant transfer %+v %v", view.ReadyDirJobs, err)
	}
	full, charges, err := view.State.WithReadyDirCharges(view.ReadyDirJobs, view.Charges)
	if err != nil || len(charges) != 2 || full.Allocated.Global.Runners != 2 || full.Allocated.HostPools[host][job.Spec.GARMPoolID].CPU != 3000 || view.State.Allocated.Hosts[host].Runners != 1 || view.State.Allocated.HostPools[host][job.Spec.GARMPoolID].Runners != 0 {
		t.Fatalf("inconsistent charge projection %+v %+v %v", full.Allocated, view.State.Allocated, err)
	}
	cycle()
	held, err := store.ReadBrokerGrantState(ctx)
	if err != nil || held.Allocated.Global != full.Allocated.Global || len(held.Grants) != 0 || len(held.DirPreparations) != 1 || held.DirPreparations[0].State != "withdrawing" {
		t.Fatalf("shrink failed %+v %v", held.DirPreparations, err)
	}
	prove("withdrawing", "5")
	issueQueuedLaneGrant(t, x)
	granted, err := store.ReadBrokerGrantState(ctx)
	if err != nil || granted.Allocated.Global.Runners != 1 || granted.Allocated.Global.CPU != 3000 || len(granted.Grants) != 1 || granted.Grants[0].Spec.Authority.PoolID != job.Spec.GARMPoolID {
		t.Fatalf("lost sibling grant %+v %v", granted.Allocated, err)
	}
}
