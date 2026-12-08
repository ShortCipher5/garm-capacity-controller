package hostpressurehistory

import (
	"errors"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
)

func TestPruneBeforeNormalizesWrappedWindowAndKeepsBoundary(t *testing.T) {
	h, err := New(1, 3)
	if err != nil {
		t.Fatal(err)
	}
	scope := Scope{Host: "east", Enrollment: "epoch-one"}
	at := func(sec int) time.Time { return time.Unix(int64(sec), 0).UTC() }
	sample := func(sec int) Observation {
		return Observation{BootID: "boot-one", ObservedAt: at(sec),
			MemoryAvailableBytes: Measurement{Available: true, Value: uint64(sec)}}
	}
	for sec := 1; sec <= 5; sec++ {
		if err := h.Record(scope, sample(sec)); err != nil {
			t.Fatal(err)
		}
	}
	backing := h.scopes[scope].samples
	snapshot, err := h.Recent(scope, time.Time{}, 3)
	if err != nil || len(snapshot) != 3 || !snapshot[0].ObservedAt.Equal(at(3)) {
		t.Fatal("fixture did not wrap")
	}
	if count, err := h.PruneBefore(at(4)); err != nil || count != 1 {
		t.Fatalf("prune count=%d: %v", count, err)
	}
	for _, slot := range backing {
		if slot != (Observation{}) {
			t.Fatal("old ring backing retained an observation")
		}
	}
	if !snapshot[0].ObservedAt.Equal(at(3)) {
		t.Fatal("pruning changed a detached snapshot")
	}
	rows, err := h.Recent(scope, time.Time{}, 3)
	if err != nil || len(rows) != 2 || rows[0] != sample(4) || rows[1] != sample(5) {
		t.Fatalf("exact cutoff or order changed: %+v %v", rows, err)
	}
	if count, err := h.PruneBefore(at(2)); err != nil || count != 0 {
		t.Fatalf("older cutoff was not a no-op: %d %v", count, err)
	}
	if err := h.Record(scope, sample(3)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired receipt resurrected: %v", err)
	}
	if err := h.Record(scope, sample(4)); err != nil {
		t.Fatalf("retained exact retry rejected: %v", err)
	}
	changed := sample(4)
	changed.MemoryAvailableBytes.Value++
	if err := h.Record(scope, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("retained conflicting retry accepted: %v", err)
	}
	for _, sec := range []int{6, 7} {
		if err := h.Record(scope, sample(sec)); err != nil {
			t.Fatal(err)
		}
	}
	rows, err = h.Recent(scope, time.Time{}, 3)
	if err != nil || len(rows) != 3 || rows[0] != sample(5) || rows[1] != sample(6) || rows[2] != sample(7) {
		t.Fatalf("post-prune ring order/cap changed: %+v %v", rows, err)
	}
}

func TestPruneBeforeProtectsReservedScopesAndNewReceipts(t *testing.T) {
	h, err := New(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	scope := Scope{Host: "east", Enrollment: "first"}
	other := Scope{Host: "east", Enrollment: "another"}
	cutoff := time.Unix(20, 0).UTC()
	old := Observation{BootID: "boot", ObservedAt: cutoff.Add(-time.Nanosecond)}
	if _, err := h.PruneBefore(time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero cutoff accepted: %v", err)
	}
	if err := h.Record(scope, old); err != nil {
		t.Fatal(err)
	}
	backing := h.scopes[scope].samples
	if count, err := h.PruneBefore(cutoff); err != nil || count != 1 || backing[0] != (Observation{}) {
		t.Fatalf("complete eviction failed: %d %v", count, err)
	}
	rows, err := h.Recent(scope, time.Time{}, 2)
	if err != nil || len(rows) != 0 {
		t.Fatalf("aged rows remained visible: %+v %v", rows, err)
	}
	if err := h.Record(other, old); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired record from a new scope not refused: %v", err)
	}
	fresh := Observation{BootID: "boot", ObservedAt: cutoff}
	if err := h.Record(other, fresh); !errors.Is(err, ErrCapacity) {
		t.Fatalf("prune freed an enrollment slot: %v", err)
	}
	if err := h.Record(scope, fresh); err != nil {
		t.Fatalf("same scope could not resume at cutoff: %v", err)
	}
}

func TestExpiredObserverLeaseCannotRecordOrPruneHistory(t *testing.T) {
	h, err := New(1, 3)
	if err != nil {
		t.Fatal(err)
	}
	scope := Scope{Host: "east", Enrollment: "lease-guarded"}
	at := time.Now()
	old := Observation{BootID: "boot", ObservedAt: at.Add(-time.Minute)}
	if err := h.Record(scope, old); err != nil {
		t.Fatal(err)
	}
	lease := observerlease.With(t.Context(), func() bool { return false })
	newer := Observation{BootID: "boot", ObservedAt: at}
	if err := h.RecordGuarded(lease, scope, newer); !errors.Is(err, observerlease.ErrExpired) {
		t.Fatal("expired record not refused", err)
	}
	retention, err := NewRetention(h, 30*time.Second, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := retention.TickGuarded(lease, at, 0); !errors.Is(err, observerlease.ErrExpired) {
		t.Fatal("expired prune not refused", err)
	}
	if rows, err := h.Recent(scope, time.Time{}, 3); err != nil || len(rows) != 1 || !rows[0].ObservedAt.Equal(old.ObservedAt) {
		t.Fatalf("expired guard changed history: %+v %v", rows, err)
	}
}
