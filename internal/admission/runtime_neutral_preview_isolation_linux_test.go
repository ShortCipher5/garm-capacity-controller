//go:build linux

package admission

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestRuntimeLedgerDoesNotImplicitlyEnableNeutralPreview(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	dbPath, identityPath := filepath.Join(dir, "runtime.db"), filepath.Join(dir, "runtime.id")
	budget := Resources{CPU: 1000, RAM: 1024, Runners: 1}
	initial := Config{
		Global:            budget,
		MaxObservationAge: time.Minute,
		Hosts: map[string]Host{
			"fixture": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()},
		},
		Pools: map[string]Pool{
			"fixture": {Budget: budget, Hosts: []string{"fixture"}},
		},
	}
	if err := InitializeSQLite(dbPath, identityPath, initial); err != nil {
		t.Fatal(err)
	}
	store, err := OpenRuntimeSQLite(dbPath, identityPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var version, previewObjects, previewMigrations int
	if err := store.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow(`SELECT count(*) FROM sqlite_master
WHERE name GLOB 'native_neutral_*' OR tbl_name GLOB 'native_neutral_*'`).Scan(&previewObjects); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow(`SELECT count(*) FROM audit WHERE kind='schema_migrated_v33'`).Scan(&previewMigrations); err != nil {
		t.Fatal(err)
	}
	if version != 32 || previewObjects != 0 || previewMigrations != 0 {
		t.Fatalf("ordinary runtime silently enrolled neutral preview: schema=%d objects=%d migration-audits=%d", version, previewObjects, previewMigrations)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// Make a future-version control only in this test-owned fixture; do not
	// downgrade it, add the neutral schema, or imply that it is a usable v33 DB.
	control, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.Exec("PRAGMA user_version=33"); err != nil {
		_ = control.Close()
		t.Fatal(err)
	}
	if err := control.Close(); err != nil {
		t.Fatal(err)
	}
	before := neutralPreviewFixtureFiles(t, dbPath)
	reopened, err := OpenRuntimeSQLite(dbPath, identityPath)
	if reopened != nil {
		_ = reopened.Close()
	}
	if !errors.Is(err, ErrRuntimeLineage) || reopened != nil {
		t.Fatal("ordinary v32 runtime adopted an unknown future ledger")
	}
	if after := neutralPreviewFixtureFiles(t, dbPath); !reflect.DeepEqual(before, after) {
		t.Fatal("future-schema refusal changed the database or its sidecars")
	}
}

func neutralPreviewFixtureFiles(t *testing.T, path string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		b, err := os.ReadFile(path + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		files[suffix] = string(b)
	}
	return files
}
