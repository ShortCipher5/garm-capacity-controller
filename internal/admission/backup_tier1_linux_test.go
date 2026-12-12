package admission

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTier1BackupWALAndRestoreRemainDisabled(t *testing.T) {
	ctx := t.Context()
	s, env := openDirLaneReservationStore(t)
	dir := filepath.Dir(s.path)
	id := filepath.Join(dir, "lane.id")
	if _, err := s.db.Exec("PRAGMA wal_autocheckpoint=0"); err != nil {
		t.Fatal(err)
	}
	lane := laneReservationFixture(strings.Repeat("a", 64), 1, 101, 9001)
	if _, _, _, err := s.ReserveDirLane(ctx, env, lane); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BeginReconciliation(ctx); err != nil {
		t.Fatal(err)
	}
	var nonce, began string
	if err := s.db.QueryRow("SELECT nonce,began_at FROM metadata").Scan(&nonce, &began); err != nil || nonce == "" || began == "" {
		t.Fatal("source fence unavailable", err)
	}
	backup := filepath.Join(dir, "archive.db")
	file := filepath.Join(dir, "file.db")
	restored := filepath.Join(dir, "restored.db")
	if err := s.BackupSQLite(ctx, backup); err != nil {
		t.Fatal(err)
	}
	if err := BackupSQLiteFile(ctx, s.path, file); err != nil {
		t.Fatal(err)
	}
	if err := RestoreSQLite(ctx, file, restored); err != nil {
		t.Fatal(err)
	}
	if err := RestoreSQLite(ctx, s.path, filepath.Join(dir, "active-restore.db")); err == nil {
		t.Fatal("restored an active v33 source")
	}
	if err := BackupSQLiteFile(ctx, backup, filepath.Join(dir, "double-backup.db")); err == nil {
		t.Fatal("backed up an archive")
	}
	if err := RestoreSQLite(ctx, restored, filepath.Join(dir, "double-restore.db")); err == nil {
		t.Fatal("restored a non-archive")
	}
	if report, err := AssessRecoverySQLiteFile(ctx, s.path, "", 1); err == nil || report.ResumeAuthorized || report.GlobalAllocated != nil {
		t.Fatal("assessed active v33 writer")
	}
	for path, kind := range map[string]string{backup: "archive", file: "archive", restored: "restored"} {
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		report, err := AssessRecoverySQLiteFile(ctx, path, "", 1)
		if err != nil || report.ArtifactKind != kind || report.ResumeAuthorized || len(report.Blockers) == 0 ||
			report.GlobalAllocated == nil || report.GlobalAllocated.Runners != 1 || len(report.Entries) != 0 {
			t.Fatalf("unreported reserved lane on %s: %+v %v", kind, report, err)
		}
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
			t.Fatal("assessment changed disabled artifact", err)
		}
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			if _, err := os.Stat(path + suffix); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("required %s", suffix)
			}
		}
		db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro")
		if err != nil {
			t.Fatal(err)
		}
		var complete bool
		err = db.QueryRow(`SELECT EXISTS(SELECT 1 FROM ledger_lineage l JOIN metadata m USING(id)
   WHERE l.lineage_id=? AND l.runtime_kind=? AND m.ready=0 AND m.nonce='' AND m.began_at=''
   AND EXISTS(SELECT 1 FROM guarded_dir_lane_reservations WHERE lane_id=? AND state='reserved')
   AND EXISTS(SELECT 1 FROM tier1_writer_operations WHERE operation_id=? AND state='committed')
   AND EXISTS(SELECT 1 FROM audit WHERE kind='backup_created')
   AND (?='archive' OR EXISTS(SELECT 1 FROM audit WHERE kind='backup_restored')))`, s.runtimeID, kind, lane.LaneID, env.OperationID, kind).Scan(&complete)
		if err != nil || !complete {
			t.Fatalf("lost evidence on %s: %v", kind, err)
		}
		if v, err := sqliteExportVersion(ctx, db); err != nil || v != sqliteTier1ActiveVersion {
			t.Fatal(v, err)
		}
		db.Close()
		if active, err := OpenActiveTier1WriterSQLite(ctx, path, id, s.WriterAuthorityID()); active != nil || !errors.Is(err, ErrRuntimeLineage) {
			t.Fatalf("active writer accepted %s: %v", kind, err)
		}
		if active, err := OpenActiveTier1UnactivatedSQLite(ctx, path, id); active != nil || !errors.Is(err, ErrRuntimeLineage) {
			t.Fatalf("activation opener accepted %s: %v", kind, err)
		}
		if ordinary, err := OpenSQLite(path, Config{}); ordinary != nil || err == nil {
			t.Fatal("ordinary open accepted v33")
		}
		if err := MigrateActiveTier1SQLite(ctx, path, id); err == nil {
			t.Fatal("migration activated archive")
		}
	}
	var same bool
	if err := s.db.QueryRow("SELECT nonce=? AND began_at=? FROM metadata", nonce, began).Scan(&same); err != nil || !same {
		t.Fatal("changed original barrier", err)
	}
}

func TestTier1BackupRefusesCatalogDrift(t *testing.T) {
	ctx := t.Context()
	dir := sqliteBackupDir(t)
	path := filepath.Join(dir, "source.db")
	id := filepath.Join(dir, "source.id")
	if err := InitializeActiveTier1SQLite(ctx, path, id, tier1ActiveTestConfig("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, stmt string }{
		{"writer schema", "DROP TRIGGER tier1_active_release_permanent"},
		{"lineage guard", "DROP TRIGGER ledger_lineage_no_activation"},
		{"foreign application", "PRAGMA application_id=42"},
		{"metadata hook", "CREATE TRIGGER drift AFTER UPDATE ON metadata BEGIN UPDATE metadata SET ready=1; END"},
		{"invalid policy", "UPDATE broker_group_policy SET document=CAST('invalid' AS BLOB)"},
		{"reopened barrier", "UPDATE metadata SET ready=1"},
		{"lost audit", "DELETE FROM audit WHERE kind='backup_created'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := sqliteBackupDir(t)
			copy := filepath.Join(dir, "restored.db")
			if err := BackupSQLiteFile(ctx, path, copy); err != nil {
				t.Fatal(err)
			}
			db, err := sql.Open("sqlite3", copy)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(tc.stmt); err != nil {
				t.Fatal(err)
			}
			db.Close()
			if report, err := AssessRecoverySQLiteFile(ctx, copy, "", 1); err == nil || report.GlobalAllocated != nil {
				t.Fatal("assessed damaged archive", tc.stmt)
			}
			output := filepath.Join(dir, "rejected.db")
			if err := RestoreSQLite(ctx, copy, output); err == nil {
				t.Fatal("accepted drift", tc.stmt)
			}
			if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("published invalid artifact")
			}
		})
	}
}

func TestTier1BackupUnknownChargeSurvivesRestore(t *testing.T) {
	ctx := t.Context()
	dir := sqliteBackupDir(t)
	path, id := filepath.Join(dir, "source.db"), filepath.Join(dir, "source.id")
	if err := InitializeActiveTier1SQLite(ctx, path, id, fixture(time.Now())); err != nil {
		t.Fatal(err)
	}
	s, err := OpenActiveTier1UnactivatedSQLite(ctx, path, id)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	reconcileSQLite(t, s, nil)
	req := request("retained")
	if _, err := s.Admit(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordState(ctx, req.Key, "unknown"); err != nil {
		t.Fatal(err)
	}
	backup, restored := filepath.Join(dir, "archive.db"), filepath.Join(dir, "restored.db")
	if err := s.BackupSQLite(ctx, backup); err != nil {
		t.Fatal(err)
	}
	if err := RestoreSQLite(ctx, backup, restored); err != nil {
		t.Fatal(err)
	}
	if snap := sqliteSnapshot(t, s); !snap.Ready || snap.Allocated.Global != req.Resources {
		t.Fatal("source changed")
	}
	for _, copy := range []string{backup, restored} {
		report, err := AssessRecoverySQLiteFile(ctx, copy, "", 1)
		if err != nil || report.ResumeAuthorized || report.GlobalAllocated == nil || *report.GlobalAllocated != req.Resources ||
			len(report.Entries) != 1 || !report.Entries[0].LedgerCharged || report.Entries[0].State != "unknown" {
			t.Fatalf("unknown missing from recovery assessment: %+v %v", report, err)
		}
		db, err := sql.Open("sqlite3", "file:"+copy+"?mode=ro")
		if err != nil {
			t.Fatal(err)
		}
		handle := &SQLiteStore{db: db, path: copy, now: time.Now, expectedVersion: sqliteTier1ActiveVersion}
		snap, err := handle.ReadSnapshot(ctx)
		handle.Close()
		if err != nil || snap.Ready || snap.Reservations[req.Key].State != "unknown" || snap.Allocated.Global != req.Resources {
			t.Fatalf("missing retained charge %+v %v", snap.Allocated, err)
		}
	}

	// Disabled copies are standalone. Never ignore or clean a sidecar, or
	// infer release from a row without the authenticated historical chain.
	refuse := func(path string) {
		t.Helper()
		if got, err := AssessRecoverySQLiteFile(ctx, path, "", 1); err == nil || got.Entries != nil || got.GlobalAllocated != nil {
			t.Fatalf("unsafe assessment: %+v %v", got, err)
		}
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if err := os.WriteFile(restored+suffix, []byte("retained"), 0600); err != nil {
			t.Fatal(err)
		}
		refuse(restored)
		if b, err := os.ReadFile(restored + suffix); err != nil || string(b) != "retained" {
			t.Fatal("changed sidecar")
		}
		if err := os.Remove(restored + suffix); err != nil {
			t.Fatal(err)
		}
	}
	for copy, stmt := range map[string]string{
		restored: "DELETE FROM audit WHERE kind='backup_created'",
		backup: `INSERT INTO releases(request_key,pool,host,cpu,ram,disk,runners,absence_digest,record,released_at)
			SELECT request_key,pool,host,cpu,ram,disk,runners,lower(hex(zeroblob(32))),CAST('{}' AS BLOB),created_at FROM reservations`,
	} {
		db, err := sql.Open("sqlite3", copy)
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(stmt)
		db.Close()
		if err != nil {
			t.Fatal(err)
		}
		refuse(copy)
	}
}
