package pressurehold

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInstalledPressureHoldNeedsUninterruptedRecoveryAfterHold(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "hold.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	id, initial, now := pressureWindowFixture()
	p, err := NewInstalledPolicy(store, id.Host, State{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range initial {
		if err := p.Observe(ctx, &r, r.ObservedAt); err != nil {
			t.Fatal(err)
		}
	}
	check := func(at time.Time, held bool, revision int64, status string) State {
		t.Helper()
		got, err := p.Status(ctx, at)
		if err != nil || !got.Available || got.Held != held || got.Revision != revision || got.Status != status {
			t.Fatalf("advisory = %+v, %v", got, err)
		}
		state, err := store.Current(ctx, id.Host)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	state := check(now, true, 1, "sustained_pressure_held")
	p, err = NewInstalledPolicy(store, id.Host, state)
	if err != nil {
		t.Fatal(err)
	}
	check(now.Add(time.Minute), true, 1, "sustained_pressure_held")
	actor := strings.Repeat("a", 64)
	for i := 1; i <= 5; i++ {
		at := now.Add(time.Duration(i) * 30 * time.Second)
		hash := sha256.Sum256([]byte(fmt.Sprint(i)))
		r := PressureReceipt{id, at, hex.EncodeToString(hash[:]), 0, 0, true, true}
		if i == 2 {
			if err := p.Observe(ctx, nil, at); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := p.Observe(ctx, &r, at); err != nil {
			t.Fatal(err)
		}
		if i < 5 && p.Recover(ctx, 1, actor, at) == nil {
			t.Fatal("an interrupted window cleared a durable hold")
		}
	}
	healthy := now.Add(150 * time.Second)
	check(healthy, true, 1, "healthy_recovery_requires_operator")
	if err := p.Recover(ctx, 1, actor, healthy); err != nil {
		t.Fatal(err)
	}
	check(healthy, false, 2, "not_blocked_by_pressure")
	if err := p.Recover(ctx, 1, actor, healthy); err == nil {
		t.Fatal("replayed recovery")
	}
	recovered, err := store.Current(ctx, id.Host)
	if err != nil || recovered.Revision != 2 || recovered.Held {
		t.Fatalf("release happened incorrectly: %+v %v", recovered, err)
	}
	if _, err := db.Exec(`DELETE FROM advisory_pressure_hold_v1 WHERE revision = 2`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Status(ctx, healthy); err == nil {
		t.Fatal("rolled-back local state accepted")
	}
}
