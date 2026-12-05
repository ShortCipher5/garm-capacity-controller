package hostpressurehistory

import (
	"errors"
	"testing"
	"time"
)

func TestBoundedHistory(t *testing.T) {
	h, err := New(2, 2)
	if err != nil {
		t.Fatal(err)
	}
	scope := Scope{"netcup", "enrollment-1"}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := Observation{BootID: "boot-1", ObservedAt: base}
	b := Observation{BootID: "boot-1", ObservedAt: base.Add(time.Minute), MemoryFullAvg10Hundredths: Measurement{Available: true}}
	c := Observation{BootID: "boot-2", ObservedAt: base.Add(2 * time.Minute)}
	for _, o := range []Observation{a, b, c, b} {
		if err := h.Record(scope, o); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.Record(scope, a); !errors.Is(err, ErrOutOfOrder) {
		t.Fatal(err)
	}
	conflict := b
	conflict.BootID = "different"
	if err := h.Record(scope, conflict); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	rows, err := h.Recent(scope, base, 2)
	if err != nil || len(rows) != 2 || rows[0] != b || rows[1] != c {
		t.Fatalf("rows %v, %v", rows, err)
	}
	rows[1] = a
	rows, err = h.Recent(scope, b.ObservedAt.Add(time.Second), 2)
	if err != nil || len(rows) != 1 || rows[0] != c {
		t.Fatalf("rows %v, %v", rows, err)
	}
	other := Scope{"netcup", "enrollment-2"}
	rows, err = h.Recent(other, base, 2)
	if err != nil || len(rows) != 0 {
		t.Fatalf("rows %v, %v", rows, err)
	}
	if err := h.Record(other, a); err != nil {
		t.Fatal(err)
	}
	if err := h.Record(Scope{"mumbai", "enrollment-3"}, a); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
}
func TestInvalidInputs(t *testing.T) {
	if _, err := New(8192, 9); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	h, _ := New(1, 2)
	scope := Scope{"host", "enrollment"}
	o := Observation{BootID: "boot", ObservedAt: time.Now(), IOFullAvg10Hundredths: Measurement{Available: true, Value: 10001}}
	if err := h.Record(scope, o); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	o.IOFullAvg10Hundredths = Measurement{Value: 1}
	if err := h.Record(scope, o); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := h.Recent(scope, time.Time{}, 3); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestProducerOutageLeavesGapAndHostScopeCannotGrow(t *testing.T) {
	h, _ := New(2, 2)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	one, two := Scope{"netcup", "one"}, Scope{"mumbai", "two"}
	for _, s := range []Scope{one, two} {
		for i, lag := range []time.Duration{0, time.Minute, 3 * time.Hour} {
			boot := "before"
			if i == 2 {
				boot = "after"
			}
			o := Observation{BootID: boot, ObservedAt: start.Add(lag)}
			if err := h.Record(s, o); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i := 0; i < 100; i++ {
		if err := h.Record(Scope{"netcup", "different"}, Observation{BootID: "after", ObservedAt: start}); !errors.Is(err, ErrCapacity) {
			t.Fatal(err)
		}
	}
	for _, s := range []Scope{one, two} {
		rows, err := h.Recent(s, start, 2)
		if err != nil || len(rows) != 2 || rows[0].BootID != "before" || rows[1].BootID != "after" || rows[1].ObservedAt.Sub(rows[0].ObservedAt) != 179*time.Minute {
			t.Fatalf("scope %v: rows %v, err %v", s, rows, err)
		}
	}
	if len(h.scopes) != 2 {
		t.Fatalf("unexpected scope growth: %d", len(h.scopes))
	}
}
