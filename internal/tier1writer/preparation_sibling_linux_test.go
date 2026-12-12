package tier1writer_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPreparedShrinkPreservesRunningMediumAndHeavyAlternative(t *testing.T) {
	ctx := t.Context()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := tier1writer.NewPreparedBirthFixture(t, hex.EncodeToString(pub))
	store := x.Server.Store()
	a, b := x.Hosts[0], x.Hosts[1]
	pool := a.Spec.GARMPoolID
	set := func(minimum int64, op string) {
		t.Helper()
		policy, err := store.BrokerPolicy(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range policy.Repositories {
			for i, p := range r.Pools {
				switch p.ID {
				case pool:
					r.Pools[i].MinPrepared = minimum
				case b.Spec.GARMPoolID:
				default:
					r.Pools[i].MaxRunners = 0
				}
			}
		}
		env := admission.Tier1WriterEnvelope{Generation: 1, Role: admission.Tier1RoleOperator, CallerFingerprint: x.OperatorLeaf(), OperationID: tier1writer.DeterministicOperationID("medium-sibling", op)}
		if _, _, err := store.ReplaceActiveBrokerPolicy(ctx, env, policy); err != nil {
			t.Fatal(err)
		}
	}
	cycle := func(state, digest string) {
		t.Helper()
		result, err := brokerinput.ActiveGrantCycle(ctx, x.Allocator, x.Demand, capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 100}, time.Minute)
		if err != nil || len(result.Grants) != 0 {
			t.Fatal("unexpected grant", err)
		}
		row, err := a.Client.ReadDirPreparation(ctx, pool)
		if err != nil || row.State != state || row.Profile != "small" {
			t.Fatal("preparation", row, err)
		}
		proof, err := admission.SignDirPreparation(row, strings.Repeat(digest, 64), key)
		if err != nil || a.Client.ReportDirPreparation(ctx, proof) != nil {
			t.Fatal("proof", err)
		}
	}
	x.Queue(0, 0)
	set(1, "prepare")
	cycle("preparing", "1")
	view, err := x.Allocator.ReadPlanningState(ctx)
	if err != nil || view.State.PendingBirthPools[b.Spec.GARMPoolID].SizeProfile != "medium" || view.State.PendingBirthPools[x.Hosts[3].Spec.GARMPoolID].SizeProfile != "heavy" {
		t.Fatal("mixed sizes", err)
	}
	d := openUnattendedDaemon(t, x, b, t.TempDir())
	if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
		t.Fatal(err)
	}
	x.Queue(1, 92)
	if r := d.drive(t); r.Ready == nil {
		t.Fatal("medium lane blocked", r)
	}
	issueQueuedLaneGrant(t, x)
	_, retire := x.StartJob(1, 92, "runner-successor", 456)
	medium := admission.Resources{CPU: 2000, RAM: 2048, Disk: 6144, Runners: 1}
	check := func(want admission.Resources) {
		t.Helper()
		current, err := store.ReadBrokerGrantState(ctx)
		if err != nil || current.Allocated.Global != want || current.Allocated.Hosts[b.Spec.Host] != medium || b.RunningOriginal() == nil || a.AllocationCount() != 0 {
			t.Fatal("sibling", current.Allocated, err)
		}
	}
	check(admission.Resources{CPU: 3000, RAM: 3072, Disk: 10240, Runners: 2})
	original := b.RunningOriginal().Digest()
	x.Queue(1, 0)
	set(0, "shrink")
	cycle("withdrawing", "2")
	check(medium)
	if b.RunningOriginal().Digest() != original {
		t.Fatal("changed original")
	}
	retire(true)
	current, err := store.ReadBrokerGrantState(ctx)
	if err != nil || current.Allocated.Global != (admission.Resources{}) {
		t.Fatal("final balance", current.Allocated, err)
	}
}
