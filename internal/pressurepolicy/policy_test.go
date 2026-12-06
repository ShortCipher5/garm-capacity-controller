package pressurepolicy

import (
	"testing"
	"time"
)

func TestSustainedHoldAndExplicitRecovery(t *testing.T) {
	id := Identity{"host", "boot", "enroll"}
	start := time.Unix(1000, 0)
	l := Limits{1000, 400, 2000, 500, 20 * time.Second, 20 * time.Second, 10 * time.Second, 20 * time.Second}
	s := New(id, l)
	var zero State
	if zero.View(start) != Disabled || s.View(start) != Unobserved {
		t.Fatal("default and missing states must remain distinct")
	}
	observe := func(seconds int, seq uint64, memory, io uint16) time.Time {
		t.Helper()
		now := start.Add(time.Duration(seconds) * time.Second)
		if !s.Observe(now, Evidence{id, now, seq, memory, io, true}) {
			t.Fatal("valid observation refused")
		}
		return now
	}
	if s.View(observe(0, 1, 1000, 0)) != Open || s.View(observe(10, 2, 1000, 0)) != Open {
		t.Fatal("single spike or insufficient dwell held host")
	}
	now := observe(20, 3, 0, 2000)
	if s.View(now) != Held || s.Observe(now, Evidence{id, now, 3, 0, 0, true}) {
		t.Fatal("sustained hold missing or replay accepted")
	}
	if s.View(now.Add(l.MaxAge)) != Held {
		t.Fatal("expiry released existing hold")
	}
	// Boot replacement preserves the hold but invalidates its old evidence.
	newID := Identity{"host", "newboot", "enroll"}
	if !s.Rebind(newID) || s.Recover(now, id, 3) || s.View(now) != Held {
		t.Fatal("unsafe rebind")
	}
	id = newID
	observe(30, 1, 0, 0)
	observe(50, 2, 0, 0) // gap resets the healthy dwell
	if s.View(observe(60, 3, 0, 0)) != Held {
		t.Fatal("gapped evidence supported recovery")
	}
	now = observe(70, 4, 0, 0)
	if s.View(now) != RecoveryReady || s.Recover(now, id, 3) ||
		s.Recover(now.Add(l.MaxAge), id, 4) || !s.Recover(now, id, 4) || s.View(now) != Open {
		t.Fatal("recovery did not require exact fresh evidence and explicit action")
	}
}

func TestInvalidEvidenceDoesNotOpenHost(t *testing.T) {
	now := time.Unix(1000, 0)
	id := Identity{"host", "boot", "enroll"}
	l := Limits{1000, 400, 2000, 500, time.Second, time.Second, time.Second, time.Second}
	s := New(id, l)
	for _, e := range []Evidence{
		{Identity{"other", "boot", "enroll"}, now, 1, 0, 0, true},
		{id, now.Add(time.Second), 1, 0, 0, true},
		{id, now.Add(-time.Second), 1, 0, 0, true},
	} {
		if s.Observe(now, e) || s.View(now) != Unobserved {
			t.Fatal("invalid evidence opened host")
		}
	}
	if !s.Observe(now, Evidence{id, now, 1, 0, 0, true}) || s.View(now.Add(l.MaxAge)) != Unobserved {
		t.Fatal("valid zeros or exact expiry mishandled")
	}
}

func TestAuthenticatedPartialBreaksBothStreaks(t *testing.T) {
	id := Identity{"host", "boot", "enroll"}
	start := time.Unix(1000, 0)
	s := New(id, Limits{1000, 400, 2000, 500, 2 * time.Second, 2 * time.Second, time.Second, 3 * time.Second})
	report := func(offset int, memory uint16, complete bool, expected Decision) {
		t.Helper()
		now := start.Add(time.Duration(offset) * time.Second)
		if !s.Observe(now, Evidence{id, now, uint64(offset + 1), memory, 0, complete}) || s.View(now) != expected {
			t.Fatalf("sample %d: got %s, want %s", offset, s.View(now), expected)
		}
	}
	report(0, 1000, true, Open)
	report(1, 0, false, Unobserved)
	report(2, 1000, true, Open)
	report(3, 1000, true, Open)
	report(4, 1000, true, Held)
	report(5, 0, true, Held)
	report(6, 10001, true, Held)
	report(7, 0, true, Held)
	report(8, 0, true, Held)
	report(9, 0, true, RecoveryReady)
}

func TestRecoveryDwellExpiresAtObservationGap(t *testing.T) {
	id := Identity{"host", "boot", "enroll"}
	start := time.Unix(1000, 0)
	limits := Limits{1000, 400, 2000, 500, 2 * time.Second, 2 * time.Second, time.Second, 3 * time.Second}
	initial := New(id, limits)

	observe := func(state *State, captured time.Time, seq uint64, memory uint16) {
		t.Helper()
		if !state.Observe(captured, Evidence{id, captured, seq, memory, 0, true}) {
			t.Fatalf("observation %d refused", seq)
		}
	}
	for i := range 6 {
		var memory uint16
		if i < 3 {
			memory = 1000
		}
		observe(&initial, start.Add(time.Duration(i)*time.Second), uint64(i+1), memory)
	}
	last := start.Add(5 * time.Second)
	boundary := last.Add(limits.MaxGap)
	atBoundary := initial
	if atBoundary.View(boundary) != RecoveryReady || !atBoundary.Recover(boundary, id, 6) {
		t.Fatal("exact MaxGap must still allow explicit recovery")
	}

	afterGap := boundary.Add(time.Nanosecond)
	got := initial.View(afterGap)
	accepted := initial.Recover(afterGap, id, 6)
	if got != Held || accepted {
		t.Fatalf("missed sample must preserve hold: view=%q recovery accepted=%v", got, accepted)
	}
	observe(&initial, afterGap, 7, 0)
	observe(&initial, afterGap.Add(time.Second), 8, 0)
	if now := afterGap.Add(time.Second); initial.View(now) != Held || initial.Recover(now, id, 8) {
		t.Fatal("first new observations must not reuse pre-gap healthy dwell")
	}
	recovered := afterGap.Add(2 * time.Second)
	observe(&initial, recovered, 9, 0)
	if initial.View(recovered) != RecoveryReady || initial.Recover(recovered, id, 8) ||
		!initial.Recover(recovered, id, 9) || initial.View(recovered) != Open {
		t.Fatal("a fresh continuous dwell must allow recovery only for its exact latest evidence")
	}
}
