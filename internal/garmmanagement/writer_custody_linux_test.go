package garmmanagement

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func makeWriterLock(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "writer.lock")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writerPin(lock string, checkpoint WriterCheckpoint) WriterCustodyPin {
	return WriterCustodyPin{LockPath: lock, LockDevice: checkpoint.LockDevice, LockInode: checkpoint.LockInode, JournalDevice: checkpoint.JournalDevice, JournalInode: checkpoint.JournalInode, CheckpointSHA256: checkpoint.CheckpointSHA256}
}

func TestWriterCustodyColdStartPreservesUnresolvedAndRefusesHistoricalRawCopy(t *testing.T) {
	ctx := t.Context()
	manager, journal, remote, path := setup(t)
	lock := makeWriterLock(t)
	lineage := journal.Lineage()
	older := filepath.Join(filepath.Dir(path), "older.db")
	if _, err := journal.db.ExecContext(ctx, "VACUUM INTO ?", older); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(older, 0600); err != nil {
		t.Fatal(err)
	}
	remote.fail = errors.New("disposable unknown outcome")
	if _, err := manager.UpdatePool(ctx, requestID, poolID, fingerprint, structPoolPriority(2), "custody fixture"); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatal(err)
	}
	// The write is committed in WAL while the original writer is still open.
	initial, err := InspectWriterCustody(ctx, path, lineage, lock)
	if err != nil || initial.Unresolved != 1 || initial.WritesPermitted {
		t.Fatalf("checkpoint did not include committed WAL: %+v %v", initial, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := InspectWriterCustody(ctx, path, lineage, lock)
	if err != nil || after != initial {
		t.Fatalf("physical checkpoint changed logical digest: %+v %v", after, err)
	}
	pin := writerPin(lock, initial)
	owner, err := OpenWriterCustody(ctx, path, lineage, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	if _, err := InspectWriterCustody(ctx, path, lineage, lock); !errors.Is(err, ErrWriterCustodyBusy) {
		t.Fatal("same process second open not refused", err)
	}
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWriterCustodyCompetingProcess$")
	child.Env = append(os.Environ(), "GCC_CUSTODY_FIXTURE_JOURNAL="+path, "GCC_CUSTODY_FIXTURE_LINEAGE="+lineage, "GCC_CUSTODY_FIXTURE_LOCK="+lock)
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("real competing process did not observe the lock: %s %v", out, err)
	}
	status, err := New(remote, owner.Journal())
	if err != nil {
		t.Fatal("existing bound manager could not open read-only handle", err)
	}
	pending, err := status.Status(ctx)
	if err != nil || !pending.WriteBlocked || len(pending.Pending) != 1 || pending.Pending[0].RequestID != requestID {
		t.Fatalf("lost original hold: %+v %v", pending, err)
	}
	if _, err := owner.Journal().db.ExecContext(ctx, "UPDATE intents SET state='confirmed'"); err == nil {
		t.Fatal("custody opened writable journal")
	}
	if err := owner.Check(ctx, owner.Journal()); err != nil {
		t.Fatal(err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	original := path + ".original"
	if err := os.Rename(path, original); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(older, path); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if stale, err := OpenWriterCustody(ctx, path, lineage, pin); stale != nil || !errors.Is(err, ErrWriterCheckpointMismatch) {
		t.Fatalf("same-lineage older active copy was adopted: %v", err)
	}
	if disk, err := os.ReadFile(path); err != nil || !bytes.Equal(disk, contents) {
		t.Fatal("refusal edited stale copy", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if stale, err := OpenWriterCustody(ctx, path, lineage, pin); stale != nil || !errors.Is(err, ErrWriterCustodyUnavailable) {
		t.Fatalf("missing source was adopted: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refusal created an active journal", err)
	}
	if err := os.Rename(original, path); err != nil {
		t.Fatal(err)
	}
	// An in-place rollback at the original inode still cannot pass with
	// the independently retained newer logical checkpoint.
	latest, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if stale, err := OpenWriterCustody(ctx, path, lineage, pin); stale != nil || !errors.Is(err, ErrWriterCheckpointMismatch) {
		t.Fatalf("same-inode older committed prefix was adopted: %v", err)
	}
	if err := os.WriteFile(path, latest, 0600); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenWriterCustody(ctx, path, lineage, pin)
	if err != nil {
		t.Fatal("original checkpoint did not reopen after local owner closed", err)
	}
	defer reopened.Close()
	rows, err := reopened.Journal().Pending(ctx)
	if err != nil || len(rows) != 1 || rows[0].State != "unknown" || rows[0].RequestID != requestID || remote.writes != 1 {
		t.Fatalf("custody changed intent or issued a remote operation: %+v %v", rows, err)
	}
}

func TestWriterCustodyCompetingProcess(t *testing.T) {
	path := os.Getenv("GCC_CUSTODY_FIXTURE_JOURNAL")
	if path == "" {
		t.Skip("run by parent custody regression")
	}
	if out, err := InspectWriterCustody(t.Context(), path, os.Getenv("GCC_CUSTODY_FIXTURE_LINEAGE"), os.Getenv("GCC_CUSTODY_FIXTURE_LOCK")); !errors.Is(err, ErrWriterCustodyBusy) || (out != WriterCheckpoint{}) {
		t.Fatalf("unexpected second owner result: %+v %v", out, err)
	}
}

func TestWriterCustodyRefusesReplacedLockAndQuarantinedArchive(t *testing.T) {
	ctx := context.Background()
	_, j, _, path := setup(t)
	oldLock := makeWriterLock(t)
	lineage := j.Lineage()
	checkpoint, err := InspectWriterCustody(ctx, path, lineage, oldLock)
	if err != nil {
		t.Fatal(err)
	}
	pin := writerPin(oldLock, checkpoint)
	owner, err := OpenWriterCustody(ctx, path, lineage, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := os.Rename(oldLock, oldLock+".held"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldLock, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := owner.Check(ctx, owner.Journal()); !errors.Is(err, ErrWriterCustodyUnavailable) {
		t.Fatal("owner did not notice pathname replacement", err)
	}
	if next, err := OpenWriterCustody(ctx, path, lineage, pin); next != nil || !errors.Is(err, ErrWriterCheckpointMismatch) {
		t.Fatalf("unreviewed lock inode adopted: %v", err)
	}
	if _, err := InspectWriterCustody(ctx, path, strings.Repeat("f", 64), oldLock); !errors.Is(err, ErrWriterCheckpointMismatch) {
		t.Fatal("foreign journal lineage reported as exact", err)
	}
	archive := filepath.Join(filepath.Dir(path), "quarantined.db")
	if _, err := j.Backup(ctx, archive); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectWriterCustody(ctx, archive, lineage, oldLock); !errors.Is(err, ErrWriterCheckpointMismatch) {
		t.Fatal("historical archive accepted as active", err)
	}
}

func TestWriterCustodyCheckpointBindsSchemaWithSameJournalRows(t *testing.T) {
	ctx := t.Context()
	_, journal, _, path := setup(t)
	lock := makeWriterLock(t)
	lineage := journal.Lineage()
	pinBefore, err := InspectWriterCustody(ctx, path, lineage, lock)
	if err != nil {
		t.Fatal(err)
	}
	// Header, inode, lineage, sequence counters and projected journal rows
	// remain unchanged. Only the disposable fixture's schema is changed.
	if _, err := journal.db.ExecContext(ctx, `CREATE TRIGGER fixture_schema_drift AFTER INSERT ON audit BEGIN SELECT 1; END`); err != nil {
		t.Fatal(err)
	}
	pinAfter, err := InspectWriterCustody(ctx, path, lineage, lock)
	if err != nil {
		t.Fatal(err)
	}
	if pinAfter.JournalInode != pinBefore.JournalInode || pinAfter.Unresolved != pinBefore.Unresolved || pinAfter.CheckpointSHA256 == pinBefore.CheckpointSHA256 {
		t.Fatalf("schema-only change did not alter its pin: %#v %#v", pinBefore, pinAfter)
	}
	if old, err := OpenWriterCustody(ctx, path, lineage, writerPin(lock, pinBefore)); old != nil || !errors.Is(err, ErrWriterCheckpointMismatch) {
		t.Fatalf("changed schema accepted under original exact pin: %v", err)
	}
	if _, err := journal.db.ExecContext(ctx, `ALTER TABLE audit RENAME TO audit_fixture; CREATE VIEW audit AS SELECT * FROM audit_fixture`); err != nil {
		t.Fatal(err)
	}
	if got, err := InspectWriterCustody(ctx, path, lineage, lock); !errors.Is(err, ErrWriterCheckpointMismatch) || (got != WriterCheckpoint{}) {
		t.Fatalf("same-projection view accepted as original table: %+v %v", got, err)
	}
}

func TestWriterCustodyRejectsUnexpectedSequenceShape(t *testing.T) {
	for _, tt := range []struct{ name, edit string }{
		{"extra-fourth", `INSERT INTO sqlite_sequence(name,seq) VALUES('zz-extra-a',1),('zz-extra-b',2)`},
		{"duplicate-audit", `INSERT INTO sqlite_sequence(name,seq) VALUES('audit',9)`},
		{"noninteger", `UPDATE sqlite_sequence SET seq='9' WHERE name='intents'`},
		{"below-retained", `UPDATE sqlite_sequence SET seq=1 WHERE name='audit'`},
		{"missing-retained", `DELETE FROM sqlite_sequence WHERE name='intents'`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			manager, journal, remote, path := setup(t)
			lock := makeWriterLock(t)
			remote.fail = errors.New("disposable unknown outcome")
			if _, err := manager.UpdatePool(ctx, requestID, poolID, fingerprint, structPoolPriority(2), "custody sequence fixture"); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatal(err)
			}
			initial, err := InspectWriterCustody(ctx, path, journal.Lineage(), lock)
			if err != nil || initial.Unresolved != 1 {
				t.Fatalf("normal sequences refused: %+v %v", initial, err)
			}
			if _, err := journal.db.ExecContext(ctx, tt.edit); err != nil {
				t.Fatal(err)
			}
			if got, err := InspectWriterCustody(ctx, path, journal.Lineage(), lock); got != (WriterCheckpoint{}) || !errors.Is(err, ErrWriterCheckpointMismatch) {
				t.Fatalf("unexpected sequence shape captured: %+v %v", got, err)
			}
			rows, err := journal.Pending(ctx)
			if err != nil || len(rows) != 1 || rows[0].State != "unknown" {
				t.Fatalf("inspection modified retained unresolved intent: %+v %v", rows, err)
			}
		})
	}
}

func TestWriterCustodyAcceptsPreviouslyMigratedV3WithoutMigrating(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(privateJournalDir(t), "legacy.db")
	lock := makeWriterLock(t)
	lineage := strings.Repeat("d", 64)
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	legacy := strings.NewReplacer(" dispatch_json BLOB,\n", "", "PRAGMA user_version=3;", "PRAGMA user_version=2;").Replace(schema)
	if _, err := db.ExecContext(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO journal_identity(id,lineage) VALUES(1,?)", lineage); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO binding(id,identity) VALUES(1,?)", remoteFixture().ManagementIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectWriterCustody(ctx, path, lineage, lock); !errors.Is(err, ErrWriterCheckpointMismatch) {
		t.Fatal("custody accepted active v2", err)
	}
	journal, err := OpenJournal(path, lineage) // Deliberate ordinary v2→v3 migration, not performed by custody.
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	observed, err := InspectWriterCustody(ctx, path, lineage, lock)
	if err != nil {
		t.Fatal("legitimately migrated v3 journal not checkpointable", err)
	}
	owner, err := OpenWriterCustody(ctx, path, lineage, writerPin(lock, observed))
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := owner.Check(ctx, owner.Journal()); err != nil {
		t.Fatal(err)
	}
}
