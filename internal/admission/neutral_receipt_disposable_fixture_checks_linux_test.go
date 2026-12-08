//go:build linux && garm_disposable_qualification

package admission

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func disposableNeutralTestConfig() Config {
	budget := Resources{CPU: 1000, RAM: 1024, Runners: 1}
	return Config{
		Global:            budget,
		MaxObservationAge: time.Minute,
		Hosts: map[string]Host{
			"fixture": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()},
		},
		Pools: map[string]Pool{
			"fixture": {Budget: budget, Hosts: []string{"fixture"}},
		},
	}
}

func TestDisposableNeutralFixtureInstallsExactReceiptSchemaOnlyInPrivateLedger(t *testing.T) {
	f, err := newDisposableNeutralLedger(t, disposableNeutralTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(f.store.path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("fixture did not use a new private regular backing file: %v", err)
	}
	err = f.transaction(context.Background(), func(tx *sql.Tx) error {
		var tables, triggers, version, markerCount int
		if err := tx.QueryRow(`SELECT count(*) FROM sqlite_schema WHERE type='table'
AND name IN ('native_neutral_launches','native_neutral_consumptions')`).Scan(&tables); err != nil {
			return err
		}
		if err := tx.QueryRow(`SELECT count(*) FROM sqlite_schema WHERE type='trigger'
AND tbl_name IN ('native_neutral_launches','native_neutral_consumptions')`).Scan(&triggers); err != nil {
			return err
		}
		if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
			return err
		}
		if err := tx.QueryRow("SELECT count(*) FROM native_neutral_fixture_origin").Scan(&markerCount); err != nil {
			return err
		}
		if tables != 2 || triggers != 4 || version != 32 || markerCount != 1 {
			t.Errorf("fixture schema drift: tables %d, triggers %d, version %d, origin rows %d", tables, triggers, version, markerCount)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	other, err := OpenSQLite(filepath.Join(t.TempDir(), "ordinary-offline.sqlite"), disposableNeutralTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	var objects int
	if err := other.db.QueryRow(`SELECT count(*) FROM sqlite_schema
WHERE name GLOB 'native_neutral_*'`).Scan(&objects); err != nil || objects != 0 {
		t.Fatalf("ordinary offline opener installed experimental receipt schema: %d, %v", objects, err)
	}
	ordinary := &disposableNeutralLedger{store: other, lineage: f.lineage}
	if err := ordinary.transaction(context.Background(), func(*sql.Tx) error {
		t.Error("unmarked ordinary offline ledger reached the preview callback")
		return nil
	}); !errors.Is(err, errDisposableNeutralLedger) {
		t.Fatalf("unmarked or swapped ledger was not refused: %v", err)
	}
}

func TestDisposableNeutralFixtureRejectsPersistedNonOfflineLineage(t *testing.T) {
	for _, role := range []string{"active", "archive", "restored"} {
		t.Run(role, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			db := filepath.Join(dir, "role.sqlite")
			if role == "active" {
				if err := InitializeSQLite(db, db+".identity", disposableNeutralTestConfig()); err != nil {
					t.Fatal(err)
				}
			}
			// Open via the ordinary offline entry point deliberately. This is
			// only a test-owned file; the handle alone doesn't describe its role.
			s, err := OpenSQLite(db, disposableNeutralTestConfig())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			if s.RuntimeLineageBound() {
				t.Fatal("control did not exercise persisted role independently of handle mode")
			}
			if role != "active" {
				if _, err := s.db.Exec("UPDATE ledger_lineage SET runtime_kind=? WHERE id=1", role); err != nil {
					t.Fatal(err)
				}
			}
			err = s.transaction(context.Background(), func(tx *sql.Tx) error {
				var persisted string
				if err := tx.QueryRow("SELECT runtime_kind FROM ledger_lineage WHERE id=1").Scan(&persisted); err != nil {
					return err
				}
				if persisted != role {
					t.Errorf("wrong persisted control role: %q", persisted)
				}
				if id, err := disposableNeutralOfflineLineage(tx); id != "" || !errors.Is(err, errDisposableNeutralLedger) {
					t.Errorf("persisted %s received a fixture lineage: %v", role, err)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDisposableNeutralFixtureRefusesRebindingAndRollsBackRoleDrift(t *testing.T) {
	f, err := newDisposableNeutralLedger(t, disposableNeutralTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, query := range []string{
		"INSERT INTO native_neutral_fixture_origin SELECT * FROM native_neutral_fixture_origin",
		"UPDATE native_neutral_fixture_origin SET lineage_id=lineage_id",
		"DELETE FROM native_neutral_fixture_origin",
	} {
		err := f.transaction(ctx, func(tx *sql.Tx) error {
			_, err := tx.Exec(query)
			return err
		})
		if err == nil {
			t.Fatal("SQLite accepted duplicate or mutable fixture origin")
		}
	}
	err = f.transaction(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE ledger_lineage SET runtime_kind='archive' WHERE id=1")
		return err
	})
	if !errors.Is(err, errDisposableNeutralLedger) {
		t.Fatalf("role drift before fixture commit was not refused: %v", err)
	}
	if err := f.transaction(ctx, func(*sql.Tx) error { return nil }); err != nil {
		t.Fatalf("rejected transaction did not roll back lineage drift: %v", err)
	}
}
