package admission

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
	"github.com/mattn/go-sqlite3"
)

// BackupSQLite exports a consistent SQLite online-backup snapshot, including
// committed WAL contents, to a NEW private path. It does not change source
// readiness. The artifact itself is admission-blocked and has no usable fence.
// This is an offline recovery primitive, not a live gateway recovery workflow.
func (s *SQLiteStore) BackupSQLite(ctx context.Context, destination string) error {
	if err := s.runtimePathCheck(); err != nil {
		return err
	}
	if s.poisoned.Load() {
		return ErrUncertain
	}
	return sqliteExport(ctx, s.db, s.expectedSchemaVersion(), destination, "backup_created", func() error {
		if err := s.runtimePathCheck(); err != nil {
			return err
		}
		if s.poisoned.Load() {
			return ErrUncertain
		}
		return nil
	})
}

// BackupSQLiteFile exports an existing private ledger through a read-only handle.
// It never creates or migrates the source database. Like BackupSQLite, its
// standalone artifact is admission-blocked and includes committed WAL contents.
// A live source may still have cooperating writers; this is not writer fencing.
func BackupSQLiteFile(ctx context.Context, source, destination string) error {
	return sqliteExportFile(ctx, source, destination, "backup_created")
}

// RestoreSQLite exports a private owned backup to a NEW private database path.
// It never overwrites a database or returns a ready Store. Before using the
// result, callers must stop/fence old external writers, then begin a NEW
// reconciliation and collect authoritative complete inventory after its barrier.
// A historical snapshot cannot prove the absence of post-backup resources.
func RestoreSQLite(ctx context.Context, backup, destination string) error {
	return sqliteExportFile(ctx, backup, destination, "backup_restored")
}

func sqliteExportFile(ctx context.Context, input, destination, auditKind string) error {
	return sqliteExportFileLimited(ctx, input, destination, auditKind, 0)
}
func sqliteExportFileLimited(ctx context.Context, input, destination, auditKind string, maxBytes int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	source, err := sqlitePrivatePath(input, true)
	if err != nil {
		return err
	}
	location := url.URL{Scheme: "file", Path: source}
	location.RawQuery = "mode=ro&_busy_timeout=100&_foreign_keys=on"
	db, err := sql.Open("sqlite3", location.String())
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	version, err := sqliteExportVersion(ctx, db)
	if err != nil {
		return err
	}
	var pages int64
	if maxBytes > 0 {
		var size int64
		if version != sqliteTier1ActiveVersion || db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&size) != nil || size <= 0 || maxBytes < size {
			return ErrDenied
		}
		pages = maxBytes / size
	}
	return sqliteExportBounded(ctx, db, version, destination, auditKind, func() error { return nil }, pages)
}

// The immediate parent and source file must be private and owned by the
// effective user. Ancestors remain trusted. This does not defend against
// the owner editing files or concurrently reusing the destination path.
func sqlitePrivatePath(path string, exists bool) (string, error) {
	return sqlitePrivatePathWith(path, exists, uint32(os.Geteuid()), os.Lstat)
}

func sqliteExportPathOwned(info os.FileInfo, uid uint32) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat != nil && stat.Uid == uid
}

func sqlitePrivatePathWith(path string, exists bool, uid uint32, lstat func(string) (os.FileInfo, error)) (string, error) {
	if path == "" {
		return "", errors.New("a local database path is required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	parent, err := lstat(filepath.Dir(absolute))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0077 != 0 || !sqliteExportPathOwned(parent, uid) {
		return "", errors.New("backup and restore require a private real parent directory owned by the effective user")
	}
	info, err := lstat(absolute)
	if exists {
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || !sqliteExportPathOwned(info, uid) {
			return "", errors.New("backup must be a private regular file owned by the effective user")
		}
	} else {
		if err == nil {
			return "", os.ErrExist
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			if _, err := lstat(absolute + suffix); !errors.Is(err, os.ErrNotExist) {
				return "", errors.New("destination has an existing SQLite sidecar")
			}
		}
	}
	return absolute, nil
}

func sqliteExport(ctx context.Context, source *sql.DB, version int, destination, auditKind string, sourceOK func() error) error {
	return sqliteExportBounded(ctx, source, version, destination, auditKind, sourceOK, 0)
}
func sqliteExportBounded(ctx context.Context, source *sql.DB, version int, destination, auditKind string, sourceOK func() error, maxPages int64) error {
	// Busy sources and continuously changing large databases must not wait forever.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	path, err := sqlitePrivatePath(destination, false)
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".ledger-backup-*.db")
	if err != nil {
		return err
	}
	temporary := temp.Name()
	defer func() {
		for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
			_ = os.Remove(temporary + suffix)
		}
	}()
	if err := temp.Close(); err != nil {
		return err
	}
	location := url.URL{Scheme: "file", Path: temporary, RawQuery: "mode=rw&_busy_timeout=100&_synchronous=FULL"}
	target, err := sql.Open("sqlite3", location.String())
	if err != nil {
		return err
	}
	target.SetMaxOpenConns(1)
	err = sqliteOnlineCopyBounded(ctx, source, target, maxPages)
	if err == nil {
		var copied int
		copied, err = sqliteExportVersion(ctx, target)
		if err == nil && copied != version {
			err = errors.New("ledger version changed during export")
		}
	}
	closeErr := target.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := sourceOK(); err != nil {
		return err
	}

	// Validate ownership before any writable migration, then validate logical
	// accounting as well as physical integrity on the isolated copy.
	artifact, err := sqliteOpenExportCopy(ctx, temporary, version, auditKind)
	if err != nil {
		return err
	}
	defer artifact.Close()
	if err := sqliteCheckArtifact(ctx, artifact); err != nil {
		return err
	}
	if err := artifact.transaction(ctx, func(tx *sql.Tx) error {
		kind := "archive"
		if auditKind == "backup_restored" {
			kind = "restored"
			// Historical inputs migrate on the isolated copy. Current
			// snapshots must retain their complete original audit range.
			if version >= sqliteCurrentVersion {
				if err := checkRecoveryAuditRange(tx); err != nil {
					return err
				}
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE ledger_lineage SET runtime_kind=? WHERE id=1", kind); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
			return err
		}
		if err := sqliteAudit(tx, auditKind, "", artifact.now()); err != nil {
			return err
		}
		var disabled bool
		if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM ledger_lineage l JOIN metadata m USING(id)
WHERE l.id=1 AND l.runtime_kind=? AND m.ready=0 AND m.nonce='' AND m.began_at='')`, kind).Scan(&disabled) != nil || !disabled {
			return ErrRuntimeLineage
		}
		return nil
	}); err != nil {
		return err
	}
	// Leave one standalone database, not a .db file that still needs WAL pages.
	var mode string
	if err := artifact.db.QueryRowContext(ctx, "PRAGMA journal_mode=DELETE").Scan(&mode); err != nil {
		return err
	}
	if mode != "delete" {
		return errors.New("could not finalize standalone backup")
	}
	if err := artifact.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := os.OpenFile(temporary, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	err = file.Sync()
	closeErr = file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	// link is an atomic no-overwrite install on this same local filesystem.
	if _, err := sqlitePrivatePath(path, false); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Link(temporary, path); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("%w: backup published but directory sync unavailable", ErrUncertain)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("%w: backup published but directory sync failed", ErrUncertain)
	}
	if err := os.Remove(temporary); err != nil {
		return fmt.Errorf("%w: backup published but temporary link remains", ErrUncertain)
	}
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("%w: backup published but cleanup sync failed", ErrUncertain)
	}
	return nil
}

func sqliteOnlineCopy(ctx context.Context, source, target *sql.DB) error {
	return sqliteOnlineCopyBounded(ctx, source, target, 0)
}
func sqliteOnlineCopyBounded(ctx context.Context, source, target *sql.DB, maxPages int64) error {
	src, err := source.Conn(ctx)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := target.Conn(ctx)
	if err != nil {
		return err
	}
	defer dst.Close()
	return src.Raw(func(sourceDriver any) error {
		sourceConn, ok := sourceDriver.(*sqlite3.SQLiteConn)
		if !ok {
			return errors.New("unsupported SQLite backup source driver")
		}
		return dst.Raw(func(targetDriver any) (result error) {
			targetConn, ok := targetDriver.(*sqlite3.SQLiteConn)
			if !ok {
				return errors.New("unsupported SQLite backup destination driver")
			}
			backup, err := targetConn.Backup("main", sourceConn, "main")
			if err != nil {
				return err
			}
			defer func() {
				if err := backup.Finish(); result == nil {
					result = err
				}
			}()
			for {
				if err := ctx.Err(); err != nil {
					return err
				}
				done, err := backup.Step(128)
				if err != nil {
					return err
				}
				if maxPages > 0 && int64(backup.PageCount()) > maxPages {
					return ErrDenied
				}
				if done {
					return nil
				}
				// Step reports BUSY/LOCKED as not-done without an error. Yield on all
				// incomplete steps, respecting cancellation and avoiding a busy spin.
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(time.Millisecond):
				}
			}
		})
	})
}

func sqliteCheckArtifact(ctx context.Context, s *SQLiteStore) error {
	rows, err := s.db.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return err
	}
	count := 0
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			rows.Close()
			return err
		}
		if result != "ok" {
			rows.Close()
			return errors.New("backup integrity check failed")
		}
		count++
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("backup integrity check incomplete")
	}
	rows, err = s.db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	invalid := rows.Next()
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if invalid {
		return errors.New("backup foreign key check failed")
	}
	if _, err = s.Snapshot(ctx); err != nil {
		return err
	}
	if err := sqliteCheckExecutionPlans(ctx, s); err != nil {
		return err
	}
	if err := sqliteCheckOriginalPreparations(ctx, s); err != nil {
		return err
	}
	if err := sqliteCheckStockProviderOrigins(ctx, s); err != nil {
		return err
	}
	if err := s.checkBrokerGrantArchives(ctx); err != nil {
		return err
	}
	if err := sqliteCheckNativeExecutions(ctx, s); err != nil {
		return err
	}
	if err := s.checkRunnerMixes(ctx); err != nil {
		return err
	}
	if err := s.checkBrokerProfiles(ctx); err != nil {
		return err
	}
	if err := s.checkNativeArtifactOverheads(ctx); err != nil {
		return err
	}
	if err := s.checkNativeDomainOverheads(ctx); err != nil {
		return err
	}
	if err := s.checkNativeRetirements(ctx); err != nil {
		return err
	}
	if err := sqliteCheckIndexedSlotReleases(ctx, s); err != nil {
		return err
	}
	if err := s.checkNativeRootFences(ctx); err != nil {
		return err
	}
	if err := s.checkNativeJobs(ctx); err != nil {
		return err
	}
	if err := s.checkNativeBootstraps(ctx); err != nil {
		return err
	}
	if err := s.checkNativeOperations(ctx); err != nil {
		return err
	}
	return sqliteCheckPoolRoutes(ctx, s)
}

// sqliteCheckIndexedSlotReleases checks the consistency of the durable
// release journal on an isolated backup/restore copy. A release key excludes
// that reservation from allocation, so a valid SQLite row alone is insufficient.
// This does not reauthorize a release, establish physical absence, or fence a
// prior writer. A v2 receipt and its release audit predate schema 31, which
// added the two index fields. Use the first migration audit sequence, not wall
// time or the evidence version, to distinguish those compatible unindexed rows
// from a modern row whose fields have been lost.
func sqliteCheckIndexedSlotReleases(ctx context.Context, s *SQLiteStore) error {
	return s.readTransaction(ctx, sqliteReleaseCheck(ctx, s.expectedSchemaVersion()))
}

// sqliteReleaseCheck also validates historical releases before a recovery
// assessment reports a reservation as no longer charged in a v33 artifact.
func sqliteReleaseCheck(ctx context.Context, version int) func(*sql.Tx) error {
	return func(tx *sql.Tx) error {
		conflict := fmt.Errorf("invalid indexed slot release in backup: %w", ErrConflict)
		// sqliteExport has already opened/migrated the isolated artifact to
		// the current schema. The migration writes this marker atomically.
		var firstIndexed sql.NullInt64
		if err := tx.QueryRowContext(ctx, "SELECT min(sequence) FROM audit WHERE kind='schema_migrated_v31' AND request_key=''").Scan(&firstIndexed); err != nil {
			return err
		}
		if !firstIndexed.Valid || firstIndexed.Int64 <= 0 {
			return conflict
		}
		var orphan bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM audit a WHERE a.kind IN ('slot_reuse_released','released_guarded_dir_original','released_guarded_original_stock_runner') AND a.sequence>? AND
 NOT EXISTS(SELECT 1 FROM releases x WHERE x.request_key=a.request_key))`, firstIndexed.Int64).Scan(&orphan); err != nil {
			return err
		}
		if orphan {
			return conflict
		}
		rows, err := tx.QueryContext(ctx, `SELECT x.request_key,x.pool,x.host,x.cpu,x.ram,x.disk,x.runners,
 x.absence_digest,x.record,x.released_at,x.scoped_resource_id,x.physical_pair,
 EXISTS(SELECT 1 FROM reservations r WHERE r.request_key=x.request_key AND r.pool=x.pool AND r.host=x.host
  AND r.cpu=x.cpu AND r.ram=x.ram AND r.disk=x.disk AND r.runners=x.runners),
 COALESCE(a.n,0),COALESCE(a.recorded_at,''),COALESCE(a.last_sequence,0),COALESCE(a.kind,'')
FROM releases x LEFT JOIN (
 SELECT request_key,count(*) AS n,min(recorded_at) AS recorded_at,max(sequence) AS last_sequence,min(kind) AS kind
 FROM audit WHERE kind IN ('slot_reuse_released','released_confirmed_absence','released_guarded_dir_original','released_guarded_original_stock_runner') GROUP BY request_key
) a ON a.request_key=x.request_key`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var hold Request
			var digest, releasedAt, scopedID, pair, auditAt, auditKind string
			var record []byte
			var hasReservation bool
			var auditCount, auditSequence int64
			if err := rows.Scan(&hold.Key, &hold.Pool, &hold.Host, &hold.Resources.CPU,
				&hold.Resources.RAM, &hold.Resources.Disk, &hold.Resources.Runners,
				&digest, &record, &releasedAt, &scopedID, &pair, &hasReservation, &auditCount, &auditAt, &auditSequence, &auditKind); err != nil {
				return err
			}
			at, err := time.Parse(time.RFC3339Nano, releasedAt)
			if err != nil || at.IsZero() || !validRequest(hold) || !hasReservation ||
				auditCount != 1 || auditAt != releasedAt || auditSequence <= 0 ||
				len(record) == 0 || len(record) > 16384 ||
				evidenceDigest(record) != digest {
				return conflict
			}
			var decoded any
			switch auditKind {
			case dirReleaseAudit:
				if version != sqliteTier1ActiveVersion || scopedID != "" || pair != "" || auditSequence <= firstIndexed.Int64 {
					return conflict
				}
				var evidence dirReleaseRecord
				if readDirEvent(tx, hold.Key, "release", &evidence) != nil || !sqliteBackupDirRelease(tx, hold, evidence, at) {
					return conflict
				}
				decoded = evidence
			case guardedStockReleaseAudit:
				var evidence guardedStockReleaseEvidence
				if version != sqliteTier1ActiveVersion || scopedID != "" || pair != "" ||
					auditSequence <= firstIndexed.Int64 || json.Unmarshal(record, &evidence) != nil ||
					!sqliteBackupStockRelease(tx, hold, evidence, digest, auditSequence) {
					return conflict
				}
				decoded = evidence
			case "slot_reuse_released":
				var evidence SlotReuseEvidence
				if json.Unmarshal(record, &evidence) != nil || evidence.Version != SlotReuseEvidenceVersion ||
					!validSlotReuseIdentity(evidence.Identity, hold) {
					return conflict
				}
				if auditSequence < firstIndexed.Int64 {
					if scopedID != "" || pair != "" {
						return conflict
					}
				} else if auditSequence == firstIndexed.Int64 || scopedID != evidence.Identity.ResourceID ||
					pair != evidence.Identity.Instance+"/"+evidence.Identity.Generation {
					return conflict
				}
				decoded = evidence
			case "released_confirmed_absence":
				var evidence incusapi.ProjectAbsenceRecord
				if scopedID != "" || pair != "" || json.Unmarshal(record, &evidence) != nil {
					return conflict
				}
				subject := evidence.Identity.Subject
				if subject.ReservationKey != hold.Key || subject.PoolID != hold.Pool ||
					subject.CPUMillis != hold.Resources.CPU || subject.RAMMiB != hold.Resources.RAM ||
					evidence.MatchingPasses != 2 || evidence.SnapshotAtomic || !evidence.ProjectOnly ||
					evidence.StartedAt.IsZero() || !evidence.CompletedAt.After(evidence.StartedAt) {
					return conflict
				}
				decoded = evidence
			default:
				return conflict
			}
			canonical, err := json.Marshal(decoded)
			if err != nil || !bytes.Equal(canonical, record) {
				return conflict
			}
		}
		return rows.Err()
	}
}

// This is a read of the SQLite view including committed WAL, never an
// immutable main-file preflight. No runtime opener accepts additional versions.
func sqliteExportVersion(ctx context.Context, db *sql.DB) (int, error) {
	var version, app int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return 0, err
	}
	if err := db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app); err != nil {
		return 0, err
	}
	if app != 0x47434331 || (!sqliteSupportedVersion(version) && version != sqliteTier1ActiveVersion) {
		return 0, errors.New("export requires an owned versioned ledger")
	}
	return version, nil
}

// A v33 copy has no writer, runtime identity or activation privileges. Keep
// the private handle inside the exporter. In particular, never temporarily
// reactivate an archive to reuse the active writer opener.
func sqliteOpenExportCopy(ctx context.Context, path string, version int, auditKind string) (*SQLiteStore, error) {
	if version != sqliteTier1ActiveVersion {
		return OpenSQLite(path, Config{})
	}
	loc := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_foreign_keys=on&_synchronous=FULL&_txlock=immediate&_busy_timeout=100"}
	db, err := sql.Open("sqlite3", loc.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	a := &SQLiteStore{db: db, path: path, now: time.Now, expectedVersion: version, initialized: true}
	if err := a.readTransaction(ctx, func(tx *sql.Tx) error { return sqliteCheckTier1Export(tx, auditKind) }); err != nil {
		db.Close()
		return nil, err
	}
	return a, nil
}

func sqliteCheckTier1Export(tx *sql.Tx, auditKind string) error {
	var lineage, kind string
	if tx.QueryRow("SELECT lineage_id,runtime_kind FROM ledger_lineage WHERE id=1").Scan(&lineage, &kind) != nil || !nonZeroDigest(lineage) {
		return ErrRuntimeLineage
	}
	switch auditKind {
	case "backup_created":
		if kind != "active" {
			return ErrRuntimeLineage
		}
	case "backup_restored":
		var blocked bool
		if kind != "archive" || tx.QueryRow(`SELECT ready=0 AND nonce='' AND began_at='' AND
		(SELECT kind='backup_created' AND request_key='' FROM audit ORDER BY sequence DESC LIMIT 1) FROM metadata WHERE id=1`).Scan(&blocked) != nil ||
			!blocked {
			return ErrRuntimeLineage
		}
	default:
		return ErrRuntimeLineage
	}
	return sqliteCheckTier1Contents(tx, lineage)
}

func sqliteCheckTier1Contents(tx *sql.Tx, lineage string) error {
	if err := sqliteCheckTier1ExportCatalog(tx, lineage); err != nil {
		return err
	}
	if _, err := sqliteBrokerPolicy(tx); err != nil {
		return err
	}
	if _, _, _, _, err := sqliteMetadata(tx); err != nil {
		return err
	}
	return sqliteCheckTier1ExportActivation(tx, lineage)
}

func sqliteCheckTier1ExportCatalog(tx *sql.Tx, lineage string) error {
	// Protect the permanent no-activation rule throughout export and restore.
	var count int
	if tx.QueryRow("SELECT count(*) FROM main.sqlite_schema WHERE tbl_name='ledger_lineage' OR (tbl_name IN ('metadata','audit') AND type='trigger')").Scan(&count) != nil ||
		count != 4 {
		return ErrRuntimeLineage
	}
	for _, ddl := range strings.Split(strings.TrimSpace(sqliteRuntimeSchema), ";\n") {
		if strings.HasPrefix(ddl, "PRAGMA ") {
			continue
		}
		if tx.QueryRow("SELECT count(*) FROM main.sqlite_schema WHERE tbl_name='ledger_lineage' AND sql=?", ddl).Scan(&count) != nil || count != 1 {
			return ErrRuntimeLineage
		}
	}
	if !guardedTier1CatalogExact(tx) {
		return ErrTier1ActiveMigration
	}
	// preparedActiveTier1Schema additionally requires runtime_kind=active.
	// Validate the same exact catalog for permanently disabled copies.
	expected := map[string]int{}
	for _, obj := range sqliteTier1ActiveOnlyObjects {
		expected[obj.table]++
		var got string
		if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE type=? AND name=? AND tbl_name=?", obj.kind, obj.name, obj.table).Scan(&got) != nil ||
			got != obj.sql {
			return ErrTier1ActiveMigration
		}
	}
	if !checkRenewalCatalog(tx, expected) {
		return ErrTier1ActiveMigration
	}
	for table, want := range expected {
		if tx.QueryRow("SELECT count(*) FROM main.sqlite_schema WHERE tbl_name=? AND (type!='index' OR sql IS NOT NULL)", table).Scan(&count) != nil ||
			count != want {
			return ErrTier1ActiveMigration
		}
	}
	if tx.QueryRow("SELECT count(*) FROM audit WHERE kind=? AND request_key=?", tier1ActiveMigrationAudit, lineage).Scan(&count) != nil ||
		count != 1 {
		return ErrTier1ActiveMigration
	}
	return nil
}

func sqliteCheckTier1ExportActivation(tx *sql.Tx, lineage string) error {
	var activated, authority, recorded bool
	if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM tier1_active_activations),EXISTS(SELECT 1 FROM tier1_writer_authority),EXISTS(SELECT 1 FROM audit WHERE kind=?)", tier1ActiveActivationAudit).Scan(&activated, &authority, &recorded) != nil ||
		activated != authority || activated != recorded {
		return ErrTier1NotActivated
	}
	if !activated {
		return nil
	}
	var authorityID, updated string
	if tx.QueryRow("SELECT authority_id,updated_at FROM tier1_writer_authority WHERE id=1 AND last_operation_seq<=(SELECT max(sequence) FROM audit)").Scan(&authorityID, &updated) != nil ||
		!nonZeroDigest(authorityID) {
		return ErrTier1NotActivated
	}
	if _, err := time.Parse(time.RFC3339Nano, updated); err != nil {
		return ErrTier1NotActivated
	}
	var payload, digest, controller, writer, qualification string
	var seq int64
	if tx.QueryRow("SELECT payload,payload_hash,controller_id,writer_authority_id,qualification_id,record_sequence FROM tier1_active_activations WHERE id=1 AND lineage_id=?", lineage).Scan(&payload, &digest, &controller, &writer, &qualification, &seq) != nil ||
		!nativeAuditMatches(tx, seq, tier1ActiveActivationAudit, qualification) {
		return ErrTier1NotActivated
	}
	var spec Tier1ActivationSpec
	if json.Unmarshal([]byte(payload), &spec) != nil || ValidateTier1ActivationSpec(spec) != nil || spec.LineageID != lineage ||
		spec.WriterAuthorityID != writer || spec.ControllerID != controller || spec.QualificationID != qualification {
		return ErrTier1NotActivated
	}
	raw, hash, err := canonicalTier1ActivationPayload(spec)
	if err != nil || raw != payload || hash != digest {
		return ErrTier1NotActivated
	}
	if len(spec.DirPreparationKeys) > 0 {
		if ok, err := prepCatalog.check(tx, false); err != nil || !ok {
			return ErrTier1NotActivated
		}
	}
	if err := applyEnrolledScopes(tx, &spec); err != nil {
		return err
	}
	return applyBirthPromotions(tx, &spec)
}

func sqliteBackupDirRelease(tx *sql.Tx, req Request, record dirReleaseRecord, at time.Time) bool {
	var original nativeidentity.DirIncarnation
	var deleted DirDeleteRecord
	if record.Request != req || readDirEvent(tx, req.Key, "started", &original) != nil || original != record.Original ||
		!original.Valid() || readDirEvent(tx, req.Key, "delete", &deleted) != nil || deleted.Claim != record.Delete.Claim ||
		deleted.Operation != record.Delete.Operation || deleted.ProcessRecord != record.Delete.ProcessRecord ||
		!bytes.Equal(deleted.RetainedProcess, record.Delete.RetainedProcess) {
		return false
	}
	a := original.PreStart.Allocation
	var generation uint64
	var payload string
	if a.Host != req.Host || a.GARMPoolID != req.Pool ||
		tx.QueryRow("SELECT writer_generation,payload FROM guarded_dir_charges WHERE request_key=? AND allocation_id=? AND allocation_sha=?", req.Key, a.ID, a.Digest()).Scan(&generation, &payload) != nil ||
		generation == 0 {
		return false
	}
	raw, err := json.Marshal(a)
	if err != nil || string(raw) != payload || !nonZeroDigest(record.ReleaseKey) {
		return false
	}
	if !a.Staged() {
		// A legacy external pin cannot be inferred from a release receipt.
		return false
	}
	pin, _, err := readDirGeneration(tx.QueryRow("SELECT serial,allocation_sha,payload,payload_sha FROM guarded_dir_generations WHERE allocation_sha=?", a.Digest()))
	if err != nil || pin.Allocation != a || !pin.ValidDeployed() {
		return false
	}
	charged, err := guardedDirCharge(tx, pin, generation)
	if err != nil || charged != req {
		return false
	}
	claim, err := readDirRetirementClaim(tx, req.Key, "delete")
	if err != nil || claim.Claim != deleted.Claim || claim.Target.Original != original || !nonZeroDigest(claim.Dispatch) {
		return false
	}
	// Check internal consistency at the recorded release time. This historical
	// checkpoint and challenge cannot grant authority to retire anything now.
	var owner nativeidentity.DirProcessRetirementEnvelope
	if json.Unmarshal(record.Owner, &owner) != nil || owner.Statement.TerminalRecord != deleted.ProcessRecord {
		return false
	}
	ownerKey, storageKey := pin.keys()
	trust := nativeidentity.DirRetirementTrust{
		OwnerKey: ownerKey, CustodianKey: storageKey, Challenge: owner.Statement.Challenge,
		DeleteClaim: deleted.Claim, DeleteID: deleted.Operation,
		CheckpointSHA256: record.Checkpoint.CheckpointSHA256, CheckpointEpoch: record.Checkpoint.Epoch,
		PolicyGeneration: pin.PolicyGeneration, ExclusionPolicySHA: pin.ExclusionPolicySHA256,
	}
	proof, err := nativeidentity.VerifyDirRetirement(record.Owner, record.Storage, original, trust, at)
	if err != nil || !proof.Matches(original, at) || proof.ReleaseKey() != record.ReleaseKey {
		return false
	}
	retained, err := nativeidentity.VerifyDirRetainedProcess(deleted.RetainedProcess, ownerKey, original, deleted.Claim, deleted.Operation, at)
	return err == nil && retained.TerminalRecord() == deleted.ProcessRecord && retained.CompletedAt.Equal(owner.Statement.CompletedAt)
}

func sqliteBackupStockRelease(tx *sql.Tx, req Request, ev guardedStockReleaseEvidence, digest string, seq int64) bool {
	var raw string
	var origin stockProviderOrigin
	handle, err := stockhandle.Parse(ev.Handle)
	if err != nil || ev.Version != "guarded-stock-release/v1" || ev.RequestKey != req.Key || ev.StorageBackend != "zfs" ||
		tx.QueryRow("SELECT payload FROM stock_provider_origins WHERE request_key=?", req.Key).Scan(&raw) != nil ||
		json.Unmarshal([]byte(raw), &origin) != nil || origin.Authority.PoolID != req.Pool {
		return false
	}
	p, err := guardedStockPhysicalBindingTx(tx, origin.Authority, handle)
	if err != nil || p.Host != req.Host || p.RequestKey != req.Key || ev.PermitID != p.PermitID ||
		ev.OwnerIncarnation != p.OwnerIncarnation || ev.OwnerScopeSHA256 != p.OwnerScopeSHA256 || ev.ResourceID != p.ResourceID ||
		ev.Generation != p.Generation || ev.Dataset != p.Dataset || ev.DatasetGUID != p.DatasetGUID ||
		ev.PIDNamespaceIno != p.PIDNamespaceInode || ev.CgroupIno != p.CgroupInode {
		return false
	}
	var payload, hash, op string
	err = tx.QueryRow(`SELECT payload,payload_hash,operation_id FROM tier1_active_releases
WHERE handle=? AND request_key=? AND permit_id=? AND owner_incarnation=?
AND owner_scope_sha256=? AND group_id=? AND proof_digest=? AND record_sequence=?`,
		ev.Handle, req.Key, p.PermitID, p.OwnerIncarnation, p.OwnerScopeSHA256, ev.GroupID, digest, seq).Scan(&payload, &hash, &op)
	return err == nil && op == evidenceDigest([]byte("tier1-active-release-op/v1\x00"+req.Key+"\x00"+digest)) &&
		hash == evidenceDigest([]byte("tier1-active-release/v1\x00"+ev.Handle+"\x00"+payload))
}
