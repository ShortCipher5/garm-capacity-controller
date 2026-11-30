package brokerinput

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// openRawStockApplyWriter is a second, separate writer connection with the
// same immediate locking as the journal and the recovery tooling. It stands in
// for the recovery CLI holding a BEGIN IMMEDIATE write transaction.
func openRawStockApplyWriter(t *testing.T, path string, busyMillis string) *sql.DB {
	t.Helper()
	location := url.URL{Scheme: "file", Path: path}
	query := url.Values{"mode": {"rw"}, "_busy_timeout": {busyMillis}, "_journal_mode": {"WAL"}, "_synchronous": {"FULL"}, "_foreign_keys": {"on"}, "_txlock": {"immediate"}}
	location.RawQuery = query.Encode()
	db, err := sql.Open("sqlite3", location.String())
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

// TestStockApplyViewConcurrentWithHeldRecoveryWrite proves the gateway
// observation surfaces keep answering while a separate writer (the recovery
// tooling) holds a BEGIN IMMEDIATE transaction on the same journal, that a
// second writer is still refused while it is held, and that the deferred
// read-only snapshot never observes the held write before it commits.
func TestStockApplyViewConcurrentWithHeldRecoveryWrite(t *testing.T) {
	controller, _, path, _ := stockApplyTestController(t)
	ctx := context.Background()
	plan, now := validatedStockApplyPlan(t, 1)
	if err := controller.RecordProposal(ctx, plan, 1, now); err != nil {
		t.Fatal(err)
	}
	scope := plan.Scope
	eval := func() StockApplyEvaluation {
		return stockApplyEval(time.Now().UTC(), StockApplyCapabilityClaim{Interface: StockApplyStockInterface}, 0, nil, true)
	}
	baseline, err := controller.View(ctx, scope, eval())
	if err != nil || baseline.State != StockApplyStateProposed {
		t.Fatal(err, baseline.State)
	}

	// The recovery CLI holds an uncommitted pause on its own connection.
	held := openRawStockApplyWriter(t, path, "5000")
	heldTx, err := held.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer heldTx.Rollback()
	if _, err := heldTx.Exec("INSERT INTO stock_apply_mode(scope,paused,reason,updated_at) VALUES(?,1,'held write','2026-11-30T00:00:00Z')", hex.EncodeToString(scope[:])); err != nil {
		t.Fatal(err)
	}

	// Gateway polling observes a consistent snapshot and is not blocked by the
	// held writer lock.
	var wg sync.WaitGroup
	errs := make([]error, 8)
	views := make([]StockApplyView, 8)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			view, err := controller.View(ctx, scope, eval())
			views[i], errs[i] = view, err
		}(i)
	}
	wg.Wait()
	for i := range errs {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if views[i].State != StockApplyStateProposed || views[i].Paused {
			t.Fatal("held write leaked into the read snapshot or view blocked", views[i].State, views[i].Paused)
		}
	}
	recovery, err := controller.RecoverScope(ctx, scope, time.Now().UTC())
	if err != nil || recovery.Inflight != StockApplyInflightProposalOpen {
		t.Fatal(err, recovery.Inflight)
	}

	// Writer exclusivity is preserved: a second immediate writer is refused
	// while the recovery transaction is held.
	second := openRawStockApplyWriter(t, path, "250")
	if _, err := second.BeginTx(ctx, nil); err == nil {
		t.Fatal("second writer admitted while recovery write transaction held")
	}

	// After the held write commits, the observation surfaces see it.
	if err := heldTx.Commit(); err != nil {
		t.Fatal(err)
	}
	after, err := controller.View(ctx, scope, eval())
	if err != nil {
		t.Fatal(err)
	}
	if !after.Paused || after.State != StockApplyStatePausedMaintenance {
		t.Fatal("committed pause not visible after recovery transaction committed", after.State, after.Paused)
	}
}

// TestStockApplyReadViewRejectsReplacedJournal proves the read-only snapshot
// re-verifies lineage and refuses a replaced journal exactly like the writer
// opener, instead of serving state from an adopted file.
func TestStockApplyReadViewRejectsReplacedJournal(t *testing.T) {
	controller, scope, path, _ := stockApplyTestController(t)
	if _, err := controller.View(context.Background(), scope, stockApplyEval(time.Now().UTC(), StockApplyCapabilityClaim{}, 0, nil, true)); err != nil {
		t.Fatal(err)
	}
	if err := controller.Close(); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Remove(path + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	replacement, err := InitializeStockApplyJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	replacement.Close()
	if _, err := controller.View(context.Background(), scope, stockApplyEval(time.Now().UTC(), StockApplyCapabilityClaim{}, 0, nil, true)); !errors.Is(err, ErrStockApplyJournal) {
		t.Fatal("replaced journal served read view", err)
	}
}
