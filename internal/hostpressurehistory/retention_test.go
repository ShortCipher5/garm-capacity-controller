package hostpressurehistory

import (
	"errors"
	"testing"
	"time"
)

func TestRetentionTickCapsForwardWallJumpAndWorksWithoutSamples(t *testing.T) {
	h, err := New(1, 4)
	if err != nil {
		t.Fatal(err)
	}
	anchor := time.Unix(1000, 0).UTC()
	s := Scope{Host: "east", Enrollment: "epoch-one"}
	receipt := func(offset time.Duration) Observation {
		return Observation{BootID: "boot", ObservedAt: anchor.Add(offset)}
	}
	for _, offset := range []time.Duration{-9 * time.Second, -8 * time.Second, -7 * time.Second, -5 * time.Second} {
		if err := h.Record(s, receipt(offset)); err != nil {
			t.Fatal(err)
		}
	}
	retention, err := NewRetention(h, 10*time.Second, anchor)
	if err != nil {
		t.Fatal(err)
	}
	// Two elapsed seconds imply cutoff -8s; a 24-hour wall jump cannot
	// evict the observation exactly at the cutoff, or either newer one.
	if n, err := retention.Tick(anchor.Add(24*time.Hour), 2*time.Second); err != nil || n != 1 {
		t.Fatalf("unsafe forward-step result: %d %v", n, err)
	}
	rows, err := h.Recent(s, time.Time{}, 4)
	if err != nil || len(rows) != 3 || rows[0] != receipt(-8*time.Second) {
		t.Fatalf("equality or post-cutoff rows lost: %+v %v", rows, err)
	}
	// No new acquisition is necessary to expire more rows.
	if n, err := retention.Tick(anchor.Add(4*time.Second), 4*time.Second); err != nil || n != 2 {
		t.Fatalf("idle tick did not age out old rows: %d %v", n, err)
	}
	rows, err = h.Recent(s, time.Time{}, 4)
	if err != nil || len(rows) != 1 || rows[0] != receipt(-5*time.Second) {
		t.Fatalf("idle tick retained unexpected data: %+v %v", rows, err)
	}
}

func TestRetentionClockRegressionCannotMoveFloorOrExpireRows(t *testing.T) {
	h, err := New(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	anchor := time.Unix(2000, 0).UTC()
	s := Scope{Host: "east", Enrollment: "epoch-one"}
	waiting := Observation{BootID: "boot", ObservedAt: anchor.Add(-6 * time.Second)}
	if err := h.Record(s, waiting); err != nil {
		t.Fatal(err)
	}
	r, err := NewRetention(h, 10*time.Second, anchor)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := r.Tick(anchor.Add(3*time.Second), 3*time.Second); err != nil || n != 0 {
		t.Fatalf("unexpected baseline tick: %d %v", n, err)
	}
	for _, stamp := range []struct {
		wall    time.Time
		elapsed time.Duration
	}{{anchor.Add(time.Second), 4 * time.Second}, {anchor.Add(time.Hour), 3 * time.Second}, {time.Time{}, 6 * time.Second}, {anchor, -1}} {
		if n, err := r.Tick(stamp.wall, stamp.elapsed); n != 0 || !errors.Is(err, ErrRetentionClock) {
			t.Fatalf("invalid clock mutated retention: %d %v", n, err)
		}
	}
	tooOld := Observation{BootID: "boot", ObservedAt: anchor.Add(-8 * time.Second)}
	if err := h.Record(s, tooOld); !errors.Is(err, ErrExpired) {
		t.Fatalf("invalid clock lowered store cutoff: %v", err)
	}
	if rows, err := h.Recent(s, time.Time{}, 2); err != nil || len(rows) != 1 || rows[0] != waiting {
		t.Fatalf("invalid clock removed an observation: %+v %v", rows, err)
	}
	if n, err := r.Tick(anchor.Add(5*time.Second), 5*time.Second); err != nil || n != 1 {
		t.Fatalf("normal clock did not recover: %d %v", n, err)
	}
}

func TestRetentionRequiresPositiveTTLAndTrustedAnchor(t *testing.T) {
	h, err := New(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	anchor := time.Unix(2000, 0)
	if r, err := NewRetention(h, 0, anchor); r != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero TTL accepted: %+v %v", r, err)
	}
	if r, err := NewRetention(h, time.Second, time.Time{}); r != nil || !errors.Is(err, ErrRetentionClock) {
		t.Fatalf("invalid anchor accepted: %+v %v", r, err)
	}
}
