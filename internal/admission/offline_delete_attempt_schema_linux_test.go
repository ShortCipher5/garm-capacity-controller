//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOfflineNativeDeleteAttemptCatalog(t *testing.T) {
	ctx := context.Background()
	budget := Resources{CPU: 2000, RAM: 2048, Disk: 8192, Runners: 1}
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), Config{
		Global:            budget,
		MaxObservationAge: time.Hour,
		Hosts:             map[string]Host{"host-a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools:             map[string]Pool{"11111111-1111-4111-8111-111111111111": {Budget: budget, Hosts: []string{"host-a"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var lineage string
	if err := store.db.QueryRow("SELECT lineage_id FROM ledger_lineage WHERE id=1").Scan(&lineage); err != nil {
		t.Fatal(err)
	}
	verify := func(want int, exact bool) {
		t.Helper()
		if err := store.readTransaction(ctx, func(tx *sql.Tx) error {
			if n, gotExact := offlineNativeDeleteAttemptCatalog(tx); n != want || gotExact != exact {
				t.Fatalf("unexpected catalog: count=%d exact=%v", n, gotExact)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	refuse := func(pin string) {
		t.Helper()
		if err := store.prepareOfflineNativeDeleteAttemptCatalog(ctx, pin); !errors.Is(err, errOfflineNativeDeleteAttemptSchema) {
			t.Fatalf("expected refusal, got %v", err)
		}
	}
	refuse(lineage)
	verify(0, false)
	if err := store.PrepareGuardedStockTier1Journal(ctx); err != nil {
		t.Fatal(err)
	}
	wrong := strings.Repeat("a", len(lineage))
	if wrong == lineage {
		wrong = strings.Repeat("b", len(lineage))
	}
	refuse(wrong)
	verify(0, false)
	for i := 0; i < 2; i++ {
		if err := store.prepareOfflineNativeDeleteAttemptCatalog(ctx, lineage); err != nil {
			t.Fatal(err)
		}
	}
	verify(3, true)
	var version, rows int
	if err := store.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != sqliteCurrentVersion {
		t.Fatalf("offline schema version changed: %d, %v", version, err)
	}
	if err := store.db.QueryRow("SELECT COUNT(*) FROM offline_native_delete_attempts").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("schema preparation inserted attempts: %d, %v", rows, err)
	}

	// Test-only catalog corruption must be refused rather than repaired.
	if _, err := store.db.Exec("DROP TRIGGER offline_native_delete_attempt_permanent"); err != nil {
		t.Fatal(err)
	}
	refuse(lineage)
	verify(2, false)
}
