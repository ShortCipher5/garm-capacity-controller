package admission

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSQLiteRecoveryRejectsTruncationAndEqualCostSubstitution(t *testing.T) {
	ctx := t.Context()
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	reserveDispatch(t, s, "held")
	if err := s.RecordState(ctx, "held", "unknown"); err != nil {
		t.Fatal(err)
	}
	dir := sqliteBackupDir(t)
	archive := filepath.Join(dir, "archive.db")
	restore := filepath.Join(dir, "restore.db")
	later := filepath.Join(dir, "later.db")
	if err := s.BackupSQLite(ctx, archive); err != nil {
		t.Fatal(err)
	}
	if err := RestoreSQLite(ctx, archive, restore); err != nil {
		t.Fatal(err)
	}
	if err := s.BackupSQLite(ctx, later); err != nil {
		t.Fatal(err)
	}
	report, err := CompareRecoverySQLiteFiles(ctx, restore, later)
	if err != nil || report.ResumeAuthorized || report.Counts["unverified"] != 1 ||
		report.Snapshot.Allocated != request("held").Resources {
		t.Fatal(report, err)
	}
	change := func(path, query string) {
		t.Helper()
		db, err := sql.Open("sqlite3", path+"?mode=rw&_txlock=immediate")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		result, err := db.Exec(query)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			t.Fatal(n, err)
		}
	}
	change(later, "UPDATE reservations SET request_key='other' WHERE request_key='held'")
	if _, err := CompareRecoverySQLiteFiles(ctx, restore, later); !errors.Is(err, ErrConflict) {
		t.Fatal("equal charge hid changed obligation", err)
	}
	const truncate = "DELETE FROM audit WHERE kind='state_recorded' AND request_key='held'"
	change(restore, truncate)
	if _, err := CompareRecoverySQLiteFiles(ctx, restore, ""); !errors.Is(err, ErrConflict) {
		t.Fatal("restored journal gap accepted without later evidence", err)
	}
	change(archive, truncate)
	out := filepath.Join(dir, "refused.db")
	if err := RestoreSQLite(ctx, archive, out); !errors.Is(err, ErrConflict) {
		t.Fatal("incomplete archive accepted", err)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published rejected restore", err)
	}
}

func TestSQLiteRecoveryDuringPendingWrite(t *testing.T) {
	ctx := t.Context()
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	if err := os.Chmod(filepath.Dir(s.path), 0700); err != nil {
		t.Fatal(err)
	}
	pending := reserveDispatch(t, s, "pending")
	if _, err := s.ClaimDispatch(ctx, pending); err != nil {
		t.Fatal(err)
	}
	dir := sqliteBackupDir(t)
	archive := filepath.Join(dir, "backup.db")
	restore := filepath.Join(dir, "restore.db")
	later := filepath.Join(dir, "later.db")
	// A separate, physically read-only connection takes the online backup
	// while the source writer holds its next state and audit uncommitted.
	if err := s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec("UPDATE reservations SET state='unknown' WHERE request_key=?", pending.Key); err != nil {
			return err
		}
		if err := sqliteAudit(tx, "state_recorded", pending.Key, s.now()); err != nil {
			return err
		}
		return BackupSQLiteFile(ctx, s.path, archive)
	}); err != nil {
		t.Fatal(err)
	}
	if err := RestoreSQLite(ctx, archive, restore); err != nil {
		t.Fatal(err)
	}
	if err := BackupSQLiteFile(ctx, s.path, later); err != nil {
		t.Fatal(err)
	}
	report, err := CompareRecoverySQLiteFiles(ctx, restore, later)
	if err != nil || report.ResumeAuthorized || report.Counts["changed"] != 1 ||
		report.Later == nil || report.Later.Sequence != report.Snapshot.Sequence+1 ||
		report.Snapshot.Allocated != pending.Resources || report.Later.Allocated != pending.Resources {
		t.Fatal("lost or partially copied write", report, err)
	}
	copy, err := OpenSQLite(restore, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer copy.Close()
	if _, err := copy.Admit(ctx, request("new")); !errors.Is(err, ErrReconciliation) {
		t.Fatal("restore opened without inventory", err)
	}
	if got := sqliteSnapshot(t, copy); got.Ready || got.Reservations[pending.Key].State != "creating" {
		t.Fatal("uncommitted state escaped", got)
	}
	reconcileSQLite(t, copy, nil)
	if _, err := copy.ClaimDispatch(ctx, pending); !errors.Is(err, ErrDispatchClaimed) {
		t.Fatal("pending intent reusable", err)
	}
	if got := sqliteSnapshot(t, copy); !got.Ready || got.Allocated.Global != pending.Resources {
		t.Fatal("fresh inventory lost pending charge", got)
	}
}

func TestSQLiteRecoveryWriterGenerationRequiresNewHistory(t *testing.T) {
	ctx := t.Context()
	s, _ := openDirLaneReservationStore(t)
	dir := sqliteBackupDir(t)
	archive := filepath.Join(dir, "archive.db")
	restore := filepath.Join(dir, "restore.db")
	later := filepath.Join(dir, "later.db")
	if err := s.BackupSQLite(ctx, archive); err != nil {
		t.Fatal(err)
	}
	if err := RestoreSQLite(ctx, archive, restore); err != nil {
		t.Fatal(err)
	}
	if err := s.BackupSQLite(ctx, later); err != nil {
		t.Fatal(err)
	}
	r, err := CompareRecoverySQLiteFiles(ctx, restore, later)
	if err != nil || r.RestoredGeneration == 0 || r.RestoredGeneration != r.LaterGeneration {
		t.Fatal("generation unavailable", err)
	}
	db, err := sql.Open("sqlite3", later+"?mode=rw&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("UPDATE tier1_writer_authority SET generation=generation+1"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := CompareRecoverySQLiteFiles(ctx, restore, later); !errors.Is(err, ErrConflict) {
		t.Fatal("unaudited generation change accepted", err)
	}
}
