package admission

import (
	"database/sql"
	"errors"
	"maps"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecoveryReceiptBoundToOriginalActorAndGeneration(t *testing.T) {
	db := sqliteFixtureStore(t, fixture(time.Now()), true)
	actor, operation := strings.Repeat("a", 64), strings.Repeat("b", 64)
	err := db.transaction(t.Context(), func(tx *sql.Tx) error {
		job := RecoveryJob{Intent: operation, State: "queued", Target: RecoveryEntryView{Allocation: strings.Repeat("c", 64)}}
		if err := recoveryWrite(tx, 1, actor, operation, job, time.Now()); err != nil {
			return err
		}
		for _, wrong := range []struct {
			generation uint64
			actor, op  string
		}{{2, actor, operation}, {1, operation, operation}, {1, actor, actor}} {
			if j, err := recoveryReceipt(tx, wrong.generation, wrong.actor, wrong.op); err != nil || j != nil {
				return errors.New("receipt crossed operation scope")
			}
		}
		if j, err := recoveryReceipt(tx, 1, actor, operation); err != nil || j == nil || j.Revision != operation || j.Intent != operation {
			return errors.New("original operation unavailable")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Matched fixture schedules use simulated seconds, independent of SQLite
// latency. No service is started. The final time measures disposable ledger
// readiness only. The detached copy never receives an admission or dispatch.
func TestDetachedRecoveryOutages(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		hostBack, observerBack int
	}{
		{"reference", 0, 0},
		{"host", 5, 0},
		{"observer", 0, 10},
		{"both", 5, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			dir := sqliteBackupDir(t)
			path := filepath.Join(dir, "original.db")
			config := fixture(time.Now())
			source, err := OpenSQLite(path, config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { source.Close() })
			reconcileSQLite(t, source, nil)
			a, b := request("lost-reply"), request("independent")
			b.Host = "b"
			for _, req := range []Request{b, a} {
				// Discard the response after the reservation commit.
				if _, err := source.Admit(ctx, req); err != nil {
					t.Fatal(err)
				}
			}
			if err := source.Close(); err != nil {
				t.Fatal(err)
			}
			restarted, err := OpenSQLite(path, Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer restarted.Close()
			// Read the original reservation and audit receipt before doing
			// anything else. No second call to Admit for either identity.
			before := sqliteSnapshot(t, restarted)
			receipts := 0
			for _, row := range before.Audit {
				if row.RequestKey == a.Key && row.Kind == "reserved" {
					receipts++
				}
			}
			if receipts != 1 || before.Reservations[a.Key].Request != a || before.Reservations[b.Key].Request != b || len(before.Reservations) != 2 {
				t.Fatal("cannot resolve original admission")
			}
			backup, restored := filepath.Join(dir, "backup.db"), filepath.Join(dir, "detached.db")
			if err := restarted.BackupSQLite(ctx, backup); err != nil {
				t.Fatal(err)
			}
			if err := restarted.Close(); err != nil {
				t.Fatal(err)
			}
			if err := RestoreSQLite(ctx, backup, restored); err != nil {
				t.Fatal(err)
			}
			db, err := OpenSQLite(restored, Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			assertCharges := func(ready bool) SQLiteSnapshot {
				t.Helper()
				s := sqliteSnapshot(t, db)
				if s.Ready != ready || !maps.Equal(s.Reservations, before.Reservations) || s.Allocated.Global != before.Allocated.Global ||
					!maps.Equal(s.Allocated.Hosts, before.Allocated.Hosts) || !maps.Equal(s.Allocated.Pools, before.Allocated.Pools) {
					t.Fatalf("unexpected restored charges %+v", s.Allocated)
				}
				return s
			}
			assertCharges(false)
			safe, returned := -1, -1
			var lastRevision string
			for second := 0; second <= 10; second += 5 {
				fence, err := db.BeginReconciliation(ctx)
				if err != nil {
					t.Fatal(err)
				}
				current := assertCharges(false)
				c := OutstandingCharge{Kind: "reservation", Host: a.Host, ID: a.Key, Since: before.Reservations[a.Key].CreatedAt}
				c.explain()
				fact := recoveryEvidence(c, RecoveryEntryView{Owner: c.Owner, Reason: c.Evidence}, current.Config, current.Ready, time.Now(), "fixture")
				if fact.InventoryStatus != "unusable_after_barrier_or_readiness_loss" || fact.ObligationSince == nil || fact.Authority == "" || fact.Request == "" {
					t.Fatalf("unqualified old inventory %+v", fact)
				}
				var revision string
				if err := db.readTransaction(ctx, func(tx *sql.Tx) error {
					var e error
					revision, e = recoveryPageRevision(tx, "fixture", RecoveryView{Generation: 1}, current.Epoch, current.Ready, []OutstandingCharge{c})
					return e
				}); err != nil || revision == lastRevision {
					t.Fatalf("stale handover survived a new barrier %v", err)
				}
				lastRevision = revision
				if safe < 0 {
					safe = second
				}
				var view InventorySnapshot
				for _, host := range observations(config, time.Now()) {
					if host.Host == a.Host && second < tc.hostBack {
						continue
					}
					host.GarmComplete = second >= tc.observerBack
					view.Hosts = append(view.Hosts, host)
				}
				for _, req := range []Request{a, b} {
					if req.Host == a.Host && second < tc.hostBack {
						continue
					}
					view.Resources = append(view.Resources, InventoryResource{ID: "resource-" + req.Key, Host: req.Host, Pool: req.Pool, Resources: req.Resources, ReservationKey: req.Key, State: "unknown"})
				}
				err = db.CompleteReconciliation(ctx, fence, view)
				if second < max(tc.hostBack, tc.observerBack) {
					if !errors.Is(err, ErrReconciliation) {
						t.Fatalf("incomplete feed result %v", err)
					}
					assertCharges(false)
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				if len(assertCharges(true).Inventory) != 2 {
					t.Fatal("original inventory missing after return")
				}
				returned = second
				break
			}
			if safe != 0 || returned != max(tc.hostBack, tc.observerBack) {
				t.Fatalf("safe decision %d s, ledger ready %d s", safe, returned)
			}
			t.Logf("synthetic-recovery-v1 %s safe hold %d s, simulated service readiness %d s, retained %+v", tc.name, safe, returned, before.Allocated.Global)
		})
	}
}
