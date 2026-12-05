package pressurehold

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

func TestRestartAndRecoveryAudit(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "holds.db")
	open := func() (*sql.DB, *Store) {
		t.Helper()
		db, err := sql.Open("sqlite3", path+"?_busy_timeout=2000")
		if err != nil {
			t.Fatal(err)
		}
		s, err := Open(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db, s
	}
	now := time.Unix(1000, 0)
	host := "netcup"
	a, b, actor := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	db, s := open()
	if _, err := s.Current(ctx, host); !errors.Is(err, ErrUninitialized) {
		t.Fatal(err)
	}
	if err := s.Latch(ctx, host, 0, a, now); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, s = open()
	v, err := s.Current(ctx, host)
	if err != nil || !v.Held || v.Revision != 1 || v.EvidenceDigest != a {
		t.Fatalf("%+v %v", v, err)
	}
	future := now.Add(time.Second)
	if err := s.Recover(ctx, host, 1, b, actor, future, future, future); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := s.Recover(ctx, host, 1, a, actor, now, now, future); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	captured := now.Add(time.Millisecond)
	if err := s.Recover(ctx, host, 1, b, actor, captured, now, future); !errors.Is(err, ErrConflict) {
		t.Fatalf("pre-hold capture: %v", err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Go(func() { results <- s.Recover(ctx, host, 1, b, actor, captured, captured, future) })
	}
	wg.Wait()
	close(results)
	var success, conflict int
	for err := range results {
		switch {
		case err == nil:
			success++
		case errors.Is(err, ErrConflict):
			conflict++
		default:
			t.Fatal(err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("success=%d conflicts=%d", success, conflict)
	}
	v, err = s.Current(ctx, host)
	if err != nil || v.Held || v.Revision != 2 || v.RecoveryActorDigest != actor || v.EvidenceDigest != b {
		t.Fatalf("%+v %v", v, err)
	}
	var count int
	if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM advisory_pressure_hold_v1`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("count=%d err=%v", count, err)
	}
	if err := s.Latch(ctx, host, 2, a, future); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if err := s.Recover(ctx, host, maxRevisions, b, actor, captured, captured, future); !errors.Is(err, ErrRetentionLimit) {
		t.Fatalf("retention cap: %v", err)
	}
	if _, err := s.Current(ctx, "other-host"); !errors.Is(err, ErrUninitialized) {
		t.Fatal(err)
	}
}
