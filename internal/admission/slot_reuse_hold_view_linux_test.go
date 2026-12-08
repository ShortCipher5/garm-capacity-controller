package admission

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

func TestReadSlotReuseHoldsReportsIdentifiedDeletingHold(t *testing.T) {
	ctx := context.Background()
	store, req, epoch := slotReuseHold(t)
	defer store.Close()
	records, err := store.ReadSlotReuseHolds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("want one charged hold, got %+v", records)
	}
	record := records[0]
	identity := slotReuseFixtureEvidence(req, epoch, store.now()).Identity
	if record.Reservation.Request != req || record.Reservation.State != "deleting" {
		t.Fatalf("reservation facts: %+v", record.Reservation)
	}
	if !record.InventoryPresent || record.ResourceID != identity.ResourceID {
		t.Fatalf("linked inventory facts: %+v", record)
	}
	if !record.RecordedIncarnation || record.RecordedConflict {
		t.Fatalf("recorded incarnation facts: %+v", record)
	}
	if record.Instance != evidenceInstanceUUID || record.Generation != evidenceGeneration {
		t.Fatalf("recorded pair: %+v", record)
	}
	if record.RecordedEpoch != epoch || record.ObservedAt.IsZero() {
		t.Fatalf("recorded observation: %+v", record)
	}
}

func TestReadSlotReuseHoldsFlagsPermanentConflictAndKeepsOriginalPair(t *testing.T) {
	ctx := context.Background()
	store, req, _ := slotReuseHold(t)
	defer store.Close()
	first := slotReuseFixtureEvidence(req, 0, store.now()).Identity
	row := InventoryResource{ID: first.ResourceID, Host: req.Host, Pool: req.Pool,
		ReservationKey: req.Key, Resources: req.Resources, State: "deleting"}
	// Same display name, different immutable generation: the replacement stays
	// charged but the row is re-opaqued permanently and the barrier closes.
	replacement := first
	replacement.Generation = "44444444-4444-4444-8444-444444444444"
	reconcileSlotInventory(t, store, []InventoryResource{row},
		map[string]slotInventoryFixture{row.ID: {replacement, "runner-1", 1}}, ErrReconciliation)
	records, err := store.ReadSlotReuseHolds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("want one charged hold, got %+v", records)
	}
	record := records[0]
	if record.RecordedIncarnation || !record.RecordedConflict {
		t.Fatalf("conflict must re-opaque the row: %+v", record)
	}
	if record.Instance != first.Instance || record.Generation != first.Generation {
		t.Fatalf("original recorded pair lost: %+v", record)
	}
	if record.RecordedEpoch != 0 || !record.ObservedAt.IsZero() {
		t.Fatalf("late observation relabelled the opaque row: %+v", record)
	}
	if !record.InventoryPresent || record.ResourceID != first.ResourceID || record.Reservation.Request != req {
		t.Fatalf("charge linkage changed: %+v", record)
	}
	if got := slotReuseCharged(t, store); got != req.Resources {
		t.Fatalf("conflict released credit: %v", got)
	}
}

func TestReadSlotReuseHoldsExcludesReleasedAndEmptyStores(t *testing.T) {
	registerSlotReuseFixtureSource(t)
	ctx := context.Background()
	store, req, epoch := slotReuseHold(t)
	defer store.Close()
	records, err := store.ReadSlotReuseHolds(ctx)
	if err != nil || len(records) != 1 {
		t.Fatalf("charged hold missing: %+v %v", records, err)
	}
	if _, err := store.ReleaseRetiredSlot(ctx, req, slotReuseFixtureEvidence(req, epoch, store.now())); err != nil {
		t.Fatal(err)
	}
	records, err = store.ReadSlotReuseHolds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatalf("released hold still charged: %+v", records)
	}
	// A never-charged store reports no holds either.
	empty := sqliteFixtureStore(t, fixture(time.Now()), false)
	defer empty.Close()
	records, err = empty.ReadSlotReuseHolds(ctx)
	if err != nil || len(records) != 0 {
		t.Fatalf("empty store reported holds: %+v %v", records, err)
	}
}

func TestReadSlotReuseHoldsReturnsNoPartialSnapshot(t *testing.T) {
	ctx := t.Context()
	store := sqliteFixtureStore(t, fixture(time.Now()), false)
	if err := store.transaction(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `WITH RECURSIVE row(n) AS (
 SELECT 1 UNION ALL SELECT n+1 FROM row WHERE n < ?
)
 INSERT INTO reservations(request_key,pool,host,cpu,ram,disk,runners,state,created_at,accounting_version)
 SELECT printf('hold-%04d', n),'pool-a','host-a',1000,2048,0,1,'unknown',?,27 FROM row`,
			maxSlotReuseHolds+1, time.Now().UTC().Format(time.RFC3339Nano))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if holds, err := store.ReadSlotReuseHolds(ctx); err == nil || holds != nil {
		t.Fatalf("oversized snapshot returned %d rows, err %v", len(holds), err)
	}
}
