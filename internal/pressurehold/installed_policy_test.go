package pressurehold

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
	"github.com/mattn/go-sqlite3"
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

func TestInstalledRecoveryCannotClearHoldAfterLeaseExpiry(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "guarded-hold.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	id, high, now := pressureWindowFixture()
	p, err := NewInstalledPolicy(store, id.Host, State{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range high {
		if err := p.Observe(ctx, &r, r.ObservedAt); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 4; i++ {
		at := now.Add(time.Duration(i) * 30 * time.Second)
		hash := sha256.Sum256([]byte(fmt.Sprint(i)))
		r := PressureReceipt{id, at, hex.EncodeToString(hash[:]), 0, 0, true, true}
		if err := p.Observe(ctx, &r, at); err != nil {
			t.Fatal(err)
		}
	}
	healthy := now.Add(2 * time.Minute)
	status, err := p.Status(ctx, healthy)
	if err != nil || status.Status != "healthy_recovery_requires_operator" {
		t.Fatalf("fixture is not eligible, %+v %v", status, err)
	}
	checks := 0
	lease := observerlease.With(ctx, func() bool {
		checks++
		// Policy's post-lock and post-read checks and the transaction's
		// pre- and post-begin checks all pass. Expiry occurs after INSERT.
		return checks < 5
	})
	if err := p.Recover(lease, 1, strings.Repeat("a", 64), healthy); !errors.Is(err, observerlease.ErrExpired) || checks != 5 || lease.Err() != nil {
		t.Fatalf("expiry before commit not observed: %d, %v, cancel=%v", checks, err, lease.Err())
	}
	state, err := store.Current(ctx, id.Host)
	if err != nil || !state.Held || state.Revision != 1 {
		t.Fatalf("expired recovery changed the durable hold: %+v %v", state, err)
	}
	if err := p.Recover(ctx, 1, strings.Repeat("a", 64), healthy); err == nil {
		t.Fatal("retry reused a healthy window after authority loss")
	}
}

func TestGuardedRecoveryDoesNotWaitForSQLiteCommitReadLock(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "rollback-journal.db")
	db, err := sql.Open("sqlite3", path+"?_journal_mode=DELETE&_busy_timeout=1000&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	store, err := Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	id, high, now := pressureWindowFixture()
	p, err := NewInstalledPolicy(store, id.Host, State{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range high {
		if err := p.Observe(ctx, &r, r.ObservedAt); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 4; i++ {
		at := now.Add(time.Duration(i) * 30 * time.Second)
		hash := sha256.Sum256([]byte(fmt.Sprint(i)))
		r := PressureReceipt{id, at, hex.EncodeToString(hash[:]), 0, 0, true, true}
		if err := p.Observe(ctx, &r, at); err != nil {
			t.Fatal(err)
		}
	}
	reader, err := sql.Open("sqlite3", path+"?_journal_mode=DELETE&_busy_timeout=1000")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	readTx, err := reader.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer readTx.Rollback()
	var snapshot int
	if err := readTx.QueryRowContext(ctx, "SELECT COUNT(*) FROM advisory_pressure_hold_v1").Scan(&snapshot); err != nil || snapshot != 1 {
		t.Fatalf("separate reader did not observe latched state: %d, %v", snapshot, err)
	}
	// The reader permits BEGIN IMMEDIATE and INSERT, but denies the
	// exclusive lock COMMIT requires. Release it only after proof expires.
	expiry := time.Now().Add(350 * time.Millisecond)
	lease := observerlease.WithWindow(ctx, func() time.Duration { return time.Until(expiry) })
	release := make(chan error, 1)
	go func() {
		time.Sleep(time.Until(expiry) + 100*time.Millisecond)
		release <- readTx.Rollback()
	}()
	err = p.Recover(lease, 1, strings.Repeat("a", 64), now.Add(2*time.Minute))
	var sqliteErr sqlite3.Error
	if !errors.As(err, &sqliteErr) || sqliteErr.Code != sqlite3.ErrBusy {
		t.Fatalf("guarded recovery waited for reader instead of refusing: %v", err)
	}
	if lease.Err() != nil {
		t.Fatalf("Go cancellation cannot prove this test: %v", lease.Err())
	}
	if err := <-release; err != nil {
		t.Fatal(err)
	}
	st, err := store.Current(ctx, id.Host)
	if err != nil || !st.Held || st.Revision != 1 {
		t.Fatalf("busy commit cleared the durable hold: %+v, %v", st, err)
	}
	var timeout int
	if err := db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&timeout); err != nil || timeout != 1000 {
		t.Fatalf("ordinary connection timeout not restored: %d, %v", timeout, err)
	}
}
