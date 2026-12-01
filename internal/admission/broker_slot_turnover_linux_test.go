//go:build linux

package admission

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

// This is an offline accounting handoff, not a proof source. The existing
// offlinestack tests authenticate exact job/STOP/DELETE history and always
// retain the charge. Only this test registers the synthetic complete evidence
// required to show what happens after a future installed issuer qualifies.
func TestBrokerSecondPoolWaitsForOriginalRetirementCredit(t *testing.T) {
	registerSlotReuseFixtureSource(t)
	ctx := t.Context()
	cfg := fixture(time.Now())
	cfg.Global.Runners = 1
	a := request(evidenceDigest([]byte("controller-1\x00app\x00runner-1")))
	a.Resources.Disk = 8192
	aPlace := placementRequest("runner-1")
	aPlace.Hosts, aPlace.Resources = []string{"a"}, a.Resources
	aPlace.Execution.Controller = "controller-1"
	aPlace.Key = executionKey(aPlace.Execution, aPlace.Pool)
	aAuth := stockAuthority()
	aAuth.Controller = aPlace.Execution.Controller

	b := placementRequest("runner-b")
	b.Pool, b.Hosts = "api", []string{"b"}
	b.Key = executionKey(b.Execution, b.Pool)
	host := cfg.Hosts["b"]
	host.Budget.CPU, host.Budget.RAM = 8000, 8192
	host.Budget.Runners, host.Mode, host.Healthy = 2, "enabled", true
	cfg.Hosts["b"] = host
	pool := cfg.Pools[b.Pool]
	pool.Hosts, pool.Budget = []string{"b"}, host.Budget
	cfg.Pools[b.Pool] = pool
	cfg.Global.CPU, cfg.Global.RAM, cfg.Global.Disk = 8000, 8192, 32768

	s := sqliteFixtureStore(t, cfg, false)
	fence, err := s.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BindHostIdentities(ctx, fence, []HostBinding{slotFixtureBinding("a", s.now()), slotFixtureBinding("b", s.now())}); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteReconciliation(ctx, fence, InventorySnapshot{Hosts: observations(cfg, s.now())}); err != nil {
		t.Fatal(err)
	}
	stateA, err := s.ReadBrokerGrantState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bindingA, err := s.LookupHostBinding(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	execA := aPlace.Execution
	execA.Name = ""
	grantsA, err := s.IssueBrokerGrants(ctx, BrokerGrantBatch{
		ID: evidenceDigest([]byte("first-pool-turnover")), ExpectedSequence: stateA.Sequence, PolicyRevision: stateA.Policy.Revision,
		Grants: []BrokerGrantSpec{{
			Authority: aAuth, Host: "a", HostBindingSequence: bindingA.Sequence,
			Execution: execA, Resources: aPlace.Resources, ExpiresAt: s.now().Add(time.Minute),
		}},
	})
	if err != nil || len(grantsA) != 1 {
		t.Fatalf("A broker grant: %v %v", grantsA, err)
	}
	planA, err := s.AdmitStockProviderPlacement(ctx, aPlace, aAuth, stockDigest())
	if err != nil {
		t.Fatal(err)
	}
	a = planA.Request
	identity := slotReuseFixtureEvidence(a, 0, s.now()).Identity
	row := InventoryResource{ID: identity.ResourceID, Host: a.Host, Pool: a.Pool, ReservationKey: a.Key, Resources: a.Resources, State: "idle"}
	ids := map[string]slotInventoryFixture{row.ID: {identity, "runner-1", 1}}
	reconcileSlotInventory(t, s, []InventoryResource{row}, ids)
	if _, err := s.MarkDeleting(ctx, a); err != nil {
		t.Fatal(err)
	}
	row.State = "deleting"
	fence = reconcileSlotInventory(t, s, []InventoryResource{row}, ids)

	bAuth := stockAuthority()
	bAuth.PoolID = b.Pool
	issueB := func() ([]BrokerGrant, error) {
		t.Helper()
		state, err := s.ReadBrokerGrantState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		binding, err := s.LookupHostBinding(ctx, "b")
		if err != nil {
			t.Fatal(err)
		}
		exec := b.Execution
		exec.Name = ""
		return s.IssueBrokerGrants(ctx, BrokerGrantBatch{
			ID: evidenceDigest([]byte("second-pool-turnover")), ExpectedSequence: state.Sequence,
			PolicyRevision: state.Policy.Revision,
			Grants: []BrokerGrantSpec{{
				Authority: bAuth, Host: "b", HostBindingSequence: binding.Sequence,
				Execution: exec, Resources: b.Resources, ExpiresAt: s.now().Add(time.Minute),
			}},
		})
	}
	assertBBlocked := func() {
		t.Helper()
		if grants, err := issueB(); !errors.Is(err, ErrDenied) || len(grants) != 0 {
			t.Fatalf("second pool should be held by the shared cap: %v %v", grants, err)
		}
		state, err := s.ReadBrokerGrantState(ctx)
		if err != nil || len(state.Grants) != 1 || state.Grants[0].RequestKey != a.Key || state.Allocated.Global != a.Resources {
			t.Fatalf("outstanding charge changed: %+v %v", state.Allocated, err)
		}
		if _, err := s.LookupRelease(ctx, a.Key); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("unexpected credit: %v", err)
		}
	}
	assertBBlocked()
	for _, mutate := range []func(*SlotReuseEvidence){
		func(e *SlotReuseEvidence) { e.Settlement.JobTerminal = false },
		func(e *SlotReuseEvidence) { e.Teardown.ProcessesSettled = false },
		func(e *SlotReuseEvidence) { e.Teardown.InstanceAbsent = false },
		func(e *SlotReuseEvidence) { e.Teardown.StorageReleased = false },
		func(e *SlotReuseEvidence) { e.Fence.WriterFenced = false },
	} {
		incomplete := slotReuseFixtureEvidence(a, fence.Epoch, s.now())
		mutate(&incomplete)
		d, err := s.ReleaseRetiredSlot(ctx, a, incomplete)
		if !errors.Is(err, ErrSlotReuseEvidence) {
			t.Fatalf("incomplete owner reply: %+v %v", d, err)
		}
		assertNoSlotReuseCredit(t, d)
		assertBBlocked()
	}

	s = reopenSlotReuseStore(t, s)
	t.Cleanup(func() { s.Close() })
	assertBBlocked()
	complete := slotReuseFixtureEvidence(a, fence.Epoch, s.now())
	// Simulate losing the caller's successful response after commit.
	if _, err := s.ReleaseRetiredSlot(ctx, a, complete); err != nil {
		t.Fatal(err)
	}
	s = reopenSlotReuseStore(t, s)
	if replay, err := s.ReleaseRetiredSlot(ctx, a, complete); err != nil || !replay.Replay || replay.EvidenceDigest == "" {
		t.Fatalf("lost release reply not recovered from tombstone: %+v %v", replay, err)
	}
	if grants, err := issueB(); err != nil || len(grants) != 1 {
		t.Fatalf("committed A release did not enable B: %v %v", grants, err)
	}
	if plan, err := s.AdmitStockProviderPlacement(ctx, b, bAuth, stockDigest()); err != nil || plan.Request.Host != "b" {
		t.Fatalf("B could not consume its own grant: %+v %v", plan, err)
	}
	if replay, err := s.ReleaseRetiredSlot(ctx, a, complete); err != nil || !replay.Replay {
		t.Fatalf("A's exact release replay failed after B started: %+v %v", replay, err)
	}
	state, err := s.ReadBrokerGrantState(ctx)
	if err != nil || len(state.Grants) != 2 || state.Allocated.Global != b.Resources ||
		state.Allocated.Pools[b.Pool] != b.Resources || state.Allocated.Pools[a.Pool] != (Resources{}) {
		t.Fatalf("handoff or replay miscounted capacity: %+v %v", state.Allocated, err)
	}
}
