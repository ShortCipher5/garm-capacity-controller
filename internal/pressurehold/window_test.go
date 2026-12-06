package pressurehold

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

func pressureWindowFixture() (WindowIdentity, []PressureReceipt, time.Time) {
	id := WindowIdentity{"alpha", "boot-1", strings.Repeat("a", 64), [32]byte{1}, 1}
	start := time.Unix(1000, 0).UTC()
	r := make([]PressureReceipt, 0, 3)
	for i, digestChar := range []string{"b", "c", "d"} {
		r = append(r, PressureReceipt{id, start.Add(time.Duration(i) * 30 * time.Second), strings.Repeat(digestChar, 64), pressureHigh, 0, true, true})
	}
	return id, r, start.Add(time.Minute)
}

func TestPressureWindowFailClosedAndBounded(t *testing.T) {
	id, r, now := pressureWindowFixture()
	got := EvaluatePressureWindow(id, r, now)
	if got.Band() != WindowSustainedHigh || got.evidence == "" || got != EvaluatePressureWindow(id, r, now) {
		t.Fatal("expected deterministic high decision")
	}
	cases := []struct {
		name string
		edit func([]PressureReceipt)
	}{
		{"missing", func(r []PressureReceipt) { r[1].IOAvailable = false }},
		{"duplicate digest", func(r []PressureReceipt) { r[1].EvidenceDigest = r[0].EvidenceDigest }},
		{"duplicate time", func(r []PressureReceipt) { r[1].ObservedAt = r[0].ObservedAt }},
		{"gap", func(r []PressureReceipt) { r[1].ObservedAt = r[0].ObservedAt.Add(time.Second) }},
		{"boot", func(r []PressureReceipt) { r[1].Identity.BootID = "boot-2" }},
		{"epoch", func(r []PressureReceipt) { r[1].Identity.Epoch++ }},
		{"out of range", func(r []PressureReceipt) { r[1].IOFull = pressureMax + 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := slices.Clone(r)
			tc.edit(bad)
			if EvaluatePressureWindow(id, bad, now).Band() != WindowUnknown {
				t.Fatal("bad evidence classified as pressure or healthy")
			}
		})
	}
	if EvaluatePressureWindow(id, r, now.Add(maxLatestSampleAge+time.Nanosecond)).Band() != WindowUnknown ||
		EvaluatePressureWindow(id, r[:2], now).Band() != WindowUnknown ||
		EvaluatePressureWindow(id, make([]PressureReceipt, maxWindowReceipts+1), now).Band() != WindowUnknown {
		t.Fatal("stale or wrongly sized evidence accepted")
	}
}

func TestPressureWindowLatchDoesNotRecoverOrReplay(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "holds.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s, err := Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	id, r, now := pressureWindowFixture()
	high := EvaluatePressureWindow(id, r, now)
	if err := s.LatchPressureWindow(ctx, id, 0, high, now); err != nil {
		t.Fatal(err)
	}
	for i := range r {
		r[i].MemoryFull = 0
	}
	low := EvaluatePressureWindow(id, r, now)
	if low.Band() != WindowSustainedLow {
		t.Fatal("complete low window was not recognized")
	}
	if err := s.LatchPressureWindow(ctx, id, 1, low, now); !errors.Is(err, ErrInvalid) {
		t.Fatal("low recommendation affected hold", err)
	}
	current, err := s.Current(ctx, id.Host)
	if err != nil || !current.Held || current.Revision != 1 {
		t.Fatal("hold was not retained", err)
	}
	recovery := now.Add(time.Second)
	if err := s.Recover(ctx, id.Host, 1, strings.Repeat("e", 64), strings.Repeat("f", 64), recovery, recovery, recovery.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.LatchPressureWindow(ctx, id, 2, high, recovery); !errors.Is(err, ErrConflict) {
		t.Fatal("old window was allowed to replay after recovery", err)
	}
}

func TestPressureRecoveryRefusesWindowAtCommitExpiry(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "holds.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s, err := Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	id, receipts, now := pressureWindowFixture()
	if err := s.LatchPressureWindow(ctx, id, 0, EvaluatePressureWindow(id, receipts, now), now); err != nil {
		t.Fatal(err)
	}
	for i := range receipts {
		receipts[i].MemoryFull = 0
		receipts[i].ObservedAt = receipts[i].ObservedAt.Add(2 * time.Minute)
	}
	now = now.Add(2 * time.Minute)
	low := EvaluatePressureWindow(id, receipts, now)
	actor := strings.Repeat("f", 64)
	if err := s.RecoverPressureWindow(ctx, id, 1, low, actor, now.Add(maxLatestSampleAge)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("recovery without time to commit accepted: %v", err)
	}
	if state, err := s.Current(ctx, id.Host); err != nil || !state.Held || state.Revision != 1 {
		t.Fatalf("expired evidence changed the hold: %+v %v", state, err)
	}
}
