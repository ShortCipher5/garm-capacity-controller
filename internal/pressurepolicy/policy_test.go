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
		{id, now, 1, 0, 0, false},
		{id, now.Add(time.Second), 1, 0, 0, true},
		{id, now.Add(-time.Second), 1, 0, 0, true},
		{id, now, 1, 10001, 0, true},
	} {
		if s.Observe(now, e) || s.View(now) != Unobserved {
			t.Fatal("invalid evidence opened host")
		}
	}
	if !s.Observe(now, Evidence{id, now, 1, 0, 0, true}) || s.View(now.Add(l.MaxAge)) != Unobserved {
		t.Fatal("valid zeros or exact expiry mishandled")
	}
}
