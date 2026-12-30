package admission

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dbhealth"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/mattn/go-sqlite3"
)

var ErrReconciliation = errors.New("complete bounded reconciliation required")
var ErrFence = errors.New("stale or inactive reconciliation fence")

// SQLiteStore is a local, single-controller-machine allocation ledger.
// It is an offline core, not a provider adapter or production enforcement mode.
type SQLiteStore struct {
	trial             atomic.Pointer[trialLease]
	prediction        atomic.Pointer[PredictionLease]
	timings           dbhealth.Timing
	teamEnabled       atomic.Bool
	sizingLease       atomic.Pointer[sizingLease]
	path              string
	db                *sql.DB
	poisoned          atomic.Bool
	closed            atomic.Bool
	now               func() time.Time
	runtimeID         string
	runtimeFile       os.FileInfo
	initialized       bool
	expectedVersion   int
	activeTier1Writer bool
	writerAuthorityID string
}

const sqliteCurrentVersion = 32

func (s *SQLiteStore) expectedSchemaVersion() int {
	if s != nil && s.expectedVersion > 0 {
		return s.expectedVersion
	}
	return sqliteCurrentVersion
}

// ActiveTier1WriterBound reports whether this store handle was opened by the
// dedicated Tier 1 active writer service against a v33 active runtime ledger.
func (s *SQLiteStore) ActiveTier1WriterBound() bool {
	return s != nil && s.activeTier1Writer && s.runtimeID != "" && s.expectedVersion == sqliteTier1ActiveVersion
}

// WriterAuthorityID returns the pinned writer authority digest bound to this
// active Tier 1 writer handle, or "" for ordinary/offline handles.
func (s *SQLiteStore) WriterAuthorityID() string {
	if s == nil {
		return ""
	}
	return s.writerAuthorityID
}

func sqliteSupportedVersion(version int) bool { return version >= 1 && version <= sqliteCurrentVersion }

const sqliteSchema = `
CREATE TABLE IF NOT EXISTS metadata (
 id INTEGER PRIMARY KEY CHECK(id=1), config BLOB NOT NULL,
 ready INTEGER NOT NULL CHECK(ready IN (0,1)),
 epoch INTEGER NOT NULL CHECK(typeof(epoch)='integer' AND epoch>=0),
 nonce TEXT NOT NULL, began_at TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS reservations (
 request_key TEXT PRIMARY KEY NOT NULL, pool TEXT NOT NULL, host TEXT NOT NULL,
 cpu INTEGER NOT NULL CHECK(cpu>0), ram INTEGER NOT NULL CHECK(ram>0),
 runners INTEGER NOT NULL CHECK(runners=1),
 state TEXT NOT NULL CHECK(state IN ('creating','idle','running','failed','unknown','deleting')),
 created_at TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS inventory (
 host TEXT NOT NULL, resource_id TEXT NOT NULL, pool TEXT NOT NULL,
 reservation_key TEXT UNIQUE REFERENCES reservations(request_key),
 cpu INTEGER NOT NULL CHECK(cpu>0), ram INTEGER NOT NULL CHECK(ram>0),
 runners INTEGER NOT NULL CHECK(runners=1),
 state TEXT NOT NULL CHECK(state IN ('creating','idle','running','failed','unknown','deleting')),
 PRIMARY KEY(host,resource_id)
) STRICT;
CREATE TABLE IF NOT EXISTS audit (
 sequence INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
 request_key TEXT NOT NULL, recorded_at TEXT NOT NULL
) STRICT;
PRAGMA application_id=0x47434331;
PRAGMA user_version=1;
`

// OpenSQLite never imports or overwrites the original JSON ledger. Initial
// configuration applies only to an empty database. Inventory starts blocked.
func OpenSQLite(path string, initial Config) (*SQLiteStore, error) {
	return openSQLite(path, initial, "", "")
}

func openSQLite(path string, initial Config, initializeID, runtimeID string) (*SQLiteStore, error) {
	absolute, err := filepath.Abs(path)
	if err != nil || path == "" {
		return nil, errors.New("a local database path is required")
	}
	if runtimeID == "" {
		f, err := os.OpenFile(absolute, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err == nil {
			if err = f.Close(); err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("database must be a private regular file")
	}
	location := url.URL{Scheme: "file", Path: absolute}
	// Inspect existing ownership read-only before configuring WAL. Refusing a
	// foreign database must not first change its persistent journal mode.
	if runtimeID != "" {
		if err := sqliteRuntimePreflight(absolute, runtimeID); err != nil {
			return nil, err
		}
	}
	if err := sqlitePreflightOpen(location, runtimeID != ""); err != nil {
		return nil, err
	}
	query := url.Values{
		"mode": {"rw"}, "_busy_timeout": {"5000"}, "_foreign_keys": {"on"},
		"_journal_mode": {"WAL"}, "_synchronous": {"FULL"}, "_txlock": {"immediate"},
	}
	location.RawQuery = query.Encode()
	db, err := sql.Open("sqlite3", location.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &SQLiteStore{db: db, now: time.Now, path: absolute, runtimeID: runtimeID, runtimeFile: info}
	err = s.transaction(context.Background(), func(tx *sql.Tx) error {
		var version, syncMode, foreignKeys, application int
		var journal string
		for pragma, target := range map[string]any{
			"PRAGMA user_version": &version, "PRAGMA application_id": &application, "PRAGMA synchronous": &syncMode,
			"PRAGMA foreign_keys": &foreignKeys, "PRAGMA journal_mode": &journal,
		} {
			if err := tx.QueryRow(pragma).Scan(target); err != nil {
				return err
			}
		}
		if journal != "wal" || syncMode != 2 || foreignKeys != 1 {
			return errors.New("required SQLite durability settings unavailable")
		}
		if version != 0 && !sqliteSupportedVersion(version) {
			return errors.New("unsupported SQLite schema version")
		}
		if sqliteSupportedVersion(version) && application != 0x47434331 {
			return errors.New("database belongs to a different application")
		}
		if runtimeID != "" {
			// Enforce again under the SQLite writer reservation. The
			// observational preflight alone is not a migration fence.
			if err := sqliteRuntimeSchemaOpen(version, sqliteCurrentVersion); err != nil {
				return err
			}
		}
		if version == 0 {
			if err := sqliteEmptyDatabase(tx, application); err != nil {
				return err
			}
			if err := validateConfig(initial); err != nil {
				return err
			}
			encoded, err := json.Marshal(initial)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(sqliteSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("INSERT INTO metadata(id,config,ready,epoch,nonce,began_at) VALUES(1,?,0,0,'','')", encoded); err != nil {
				return err
			}
		}
		if version < 2 {
			if _, err := tx.Exec(sqliteDispatchSchema); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v2", "", s.now()); err != nil {
				return err
			}
		}
		if version < 3 {
			if _, err := tx.Exec(sqliteCancellationSchema); err != nil {
				return err
			}
			if version == 1 || version == 2 {
				// Old schema version alone cannot prove dispatch provenance;
				// version two may itself descend from a pre-journal ledger.
				if _, err := tx.Exec("INSERT INTO cancellation_history_exclusions(request_key) SELECT request_key FROM reservations"); err != nil {
					return err
				}
			}
			if err := sqliteAudit(tx, "schema_migrated_v3", "", s.now()); err != nil {
				return err
			}
		}
		if version < 4 {
			if _, err := tx.Exec(sqliteHostBindingSchema); err != nil {
				return err
			}
			if version > 0 {
				if _, err := tx.Exec("INSERT INTO host_binding_history_exclusions(host) SELECT host FROM reservations UNION SELECT host FROM inventory"); err != nil {
					return err
				}
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v4", "", s.now()); err != nil {
				return err
			}
		}
		if version < 5 {
			if _, err := tx.Exec(sqliteCreateEvidenceSchema); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v5", "", s.now()); err != nil {
				return err
			}
		}
		if version < 6 {
			if _, err := tx.Exec(sqliteRuntimeSchema); err != nil {
				return err
			}
			id, kind := initializeID, "active"
			if id == "" {
				id, err = sqliteNewLineage()
				kind = "offline"
				if err != nil {
					return err
				}
			}
			if _, err := tx.Exec("INSERT INTO ledger_lineage(id,lineage_id,runtime_kind) VALUES(1,?,?)", id, kind); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v6", "", s.now()); err != nil {
				return err
			}
		}
		if version < 7 {
			if _, err := tx.Exec(sqlitePlacementSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v7", "", s.now()); err != nil {
				return err
			}
		}
		if version < 8 {
			if _, err := tx.Exec(sqliteOriginalPreparationSchema); err != nil {
				return err
			}
			if version > 0 {
				if _, err := tx.Exec("INSERT INTO original_preparation_history_exclusions SELECT request_key FROM reservations"); err != nil {
					return err
				}
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v8", "", s.now()); err != nil {
				return err
			}
		}
		if version < 9 {
			if _, err := tx.Exec(sqliteInactivePoolRouteSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v9", "", s.now()); err != nil {
				return err
			}
		}
		if version < 10 {
			for _, table := range []string{"reservations", "inventory", "cancellations"} {
				if err := sqliteAddDiskColumn(tx, table); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(sqliteProfileUsageSchema); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v10", "", s.now()); err != nil {
				return err
			}
		}
		if version < 11 {
			if _, err := tx.Exec(sqliteReleaseSchema); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v11", "", s.now()); err != nil {
				return err
			}
		}
		if version < 12 {
			if _, err := tx.Exec(sqliteBrokerPolicySchema); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v12", "", s.now()); err != nil {
				return err
			}
		}
		if version < 13 {
			if _, err := tx.Exec(sqliteDiscoveryReviewSchema); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v13", "", s.now()); err != nil {
				return err
			}
		}
		if version < 14 {
			if _, err := tx.Exec(sqliteConnectionsSchema); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v14", "", s.now()); err != nil {
				return err
			}
		}

		if version < 15 {
			if _, err := tx.Exec(sqliteRetirementSchema); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v15", "", s.now()); err != nil {
				return err
			}
		}

		if version < 16 {
			if _, err := tx.Exec(sqliteStockProviderSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v16", "", s.now()); err != nil {
				return err
			}
		}

		if version < 17 {
			if _, err := tx.Exec(sqliteBrokerGrantSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v17", "", s.now()); err != nil {
				return err
			}
		}

		if version < 18 {
			if _, err := tx.Exec(sqliteBrokerArchiveSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v18", "", s.now()); err != nil {
				return err
			}
		}

		if version < 19 {
			if _, err := tx.Exec(sqliteNativeExecutionSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v19", "", s.now()); err != nil {
				return err
			}
		}
		if version < 20 {
			if _, err := tx.Exec(sqliteBrokerProfileSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v20", "", s.now()); err != nil {
				return err
			}
		}
		if version < 21 {
			if _, err := tx.Exec(sqliteNativeOperationSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v21", "", s.now()); err != nil {
				return err
			}
		}
		if version < 22 {
			if _, err := tx.Exec(sqliteNativeBootstrapSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v22", "", s.now()); err != nil {
				return err
			}
		}
		if version < 23 {
			if _, err := tx.Exec(sqliteNativeJobSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v23", "", s.now()); err != nil {
				return err
			}
		}
		if version < 24 {
			if _, err := tx.Exec(sqliteNativeFenceSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v24", "", s.now()); err != nil {
				return err
			}
		}
		if version < 25 {
			if _, err := tx.Exec(sqliteNativeRetirementSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v25", "", s.now()); err != nil {
				return err
			}
		}
		if version < 26 {
			if _, err := tx.Exec(sqliteNativeDomainOverheadSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v26", "", s.now()); err != nil {
				return err
			}
		}
		if version < 27 {
			if _, err := tx.Exec(sqliteNativeArtifactOverheadSchema); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v27", "", s.now()); err != nil {
				return err
			}
		}
		if version < 28 {
			if _, err := tx.Exec(sqliteRunnerMixSchema); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v28", "", s.now()); err != nil {
				return err
			}
		}
		if version < 29 {
			if _, err := tx.Exec(sqliteUsageHistoryIndex); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v29", "", s.now()); err != nil {
				return err
			}
		}
		if version < 30 {
			// Older v29 handles check user_version before every write. Fence
			// them out before enforcing the new shared admission semantics.
			if _, err := tx.Exec(`CREATE INDEX IF NOT EXISTS shared_admission_barriers ON audit(sequence)
 WHERE kind IN ('reconciliation_completed','advisory_broker_policy_replaced');
 UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1;
 PRAGMA user_version=30;`); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v30", "", s.now()); err != nil {
				return err
			}
		}
		if version < 31 {
			if err := migrateSlotIncarnations(tx); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v31", "", s.now()); err != nil {
				return err
			}
		}
		if version < 32 {
			if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS broker_group_policy (id INTEGER PRIMARY KEY CHECK(id=1),document BLOB NOT NULL) STRICT; INSERT OR IGNORE INTO broker_group_policy VALUES(1,CAST('[]' AS BLOB)); PRAGMA user_version=32;"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "schema_migrated_v32", "", s.now()); err != nil {
				return err
			}
		}
		// The optional history projection searches a bounded set of original
		// request keys. Keep this additive access path independent of ledger
		// version and never prune the immutable audit journal.
		if _, err := tx.Exec("CREATE INDEX IF NOT EXISTS audit_by_original ON audit(request_key,kind)"); err != nil {
			return err
		}
		// Validate the complete saved policy on first open, including the
		// freshly migrated group document. Backup and restore also open the
		// isolated copy here before publishing it as a usable artifact.
		if _, err := sqliteBrokerPolicy(tx); err != nil {
			return err
		}
		_, _, _, _, err := sqliteMetadata(tx)
		return err
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	s.initialized = true
	if err := s.checkRunnerMixes(context.Background()); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.checkBrokerProfiles(context.Background()); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.checkBrokerGrantArchives(context.Background()); err != nil {
		s.Close()
		return nil, err
	}
	if err := sqliteCheckNativeExecutions(context.Background(), s); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.checkNativeOperations(context.Background()); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.checkNativeJobs(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.checkNativeBootstraps(context.Background()); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.checkNativeRootFences(context.Background()); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.checkNativeRetirements(context.Background()); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.checkNativeDomainOverheads(context.Background()); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.checkNativeArtifactOverheads(context.Background()); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// sqlitePreflight does not configure persistent pragmas or create schema.
// It is used for observing an export source; only the new private copy may
// migrate during backup or restore.
func sqlitePreflight(location url.URL) error {
	return sqlitePreflightOpen(location, false)
}

func sqlitePreflightOpen(location url.URL, existingRuntime bool) error {
	// Read the SQLite view (including committed WAL), not only the main-file
	// header used by the separate immutable lineage check.
	location.RawQuery = "mode=ro&_busy_timeout=5000"
	db, err := sql.Open("sqlite3", location.String())
	if err != nil {
		return err
	}
	defer db.Close()
	var version, application int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if err := db.QueryRow("PRAGMA application_id").Scan(&application); err != nil {
		return err
	}
	if version == 0 {
		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").Scan(&count); err != nil {
			return err
		}
		if count != 0 || application != 0 {
			return errors.New("refusing a nonempty or foreign unversioned database")
		}
		return nil
	}
	if !sqliteSupportedVersion(version) || application != 0x47434331 {
		return errors.New("unsupported or foreign SQLite database")
	}
	if existingRuntime {
		return sqliteRuntimeSchemaOpen(version, sqliteCurrentVersion)
	}
	return nil
}

func sqliteEmptyDatabase(tx *sql.Tx, application int) error {
	var count int
	if err := tx.QueryRow("SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").Scan(&count); err != nil {
		return err
	}
	if count != 0 || application != 0 {
		return errors.New("refusing a nonempty or foreign unversioned database")
	}
	return nil
}

func sqliteObservationsFresh(config Config, now time.Time) bool {
	for _, host := range config.Hosts {
		age := now.Sub(host.ObservedAt)
		if age < 0 || age > config.MaxObservationAge {
			return false
		}
	}
	return true
}

func (s *SQLiteStore) Close() error { s.closed.Store(true); return s.db.Close() }

// Driver _txlock=immediate makes BeginTx acquire the write reservation before
// reading budgets. Separate database handles/processes cannot write-skew.
func (s *SQLiteStore) transaction(ctx context.Context, fn func(*sql.Tx) error) error {
	return s.runTransaction(ctx, fn, false, 1)
}

// observationTransaction is only for the exact-catalog optional journals.
// A context rollback racing their commit cannot leave an uncertain capacity
// mutation. Other commit failures retain the normal fail-closed handling.
func (s *SQLiteStore) observationTransaction(ctx context.Context, fn func(*sql.Tx) error) error {
	return s.runTransaction(ctx, fn, true, 1)
}

// Retry only a busy BEGIN IMMEDIATE. Each attempt goes through database/sql
// again, giving other callers a turn. No transaction body or commit is replayed.
func beginSQLiteWrite(ctx context.Context, attempts int, begin func() (*sql.Tx, error)) (*sql.Tx, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		tx, err := begin()
		attempts--
		var driverErr sqlite3.Error
		if attempts <= 0 || !errors.As(err, &driverErr) || driverErr.Code != sqlite3.ErrBusy {
			return tx, err
		}
	}
}

func (s *SQLiteStore) runTransaction(ctx context.Context, fn func(*sql.Tx) error, observation bool, attempts int, final ...func() error) error {
	return s.runTransactionMode(ctx, fn, observation, attempts, false, final...)
}

func (s *SQLiteStore) gatewayExclusionTransaction(ctx context.Context, fn func(*sql.Tx) error) error {
	return s.runTransactionMode(ctx, fn, false, 1, true)
}

func (s *SQLiteStore) runTransactionMode(ctx context.Context, fn func(*sql.Tx) error, observation bool, attempts int, exclusionOperation bool, final ...func() error) error {
	started := time.Now()
	tx, err := beginSQLiteWrite(ctx, attempts, func() (*sql.Tx, error) {
		if err := s.runtimePathCheck(); err != nil {
			return nil, err
		}
		if s.poisoned.Load() {
			return nil, ErrUncertain
		}
		tx, e := s.db.BeginTx(ctx, nil)
		s.timings.Error(e)
		return tx, e
	})
	defer s.timings.Begin(started, err == nil)()
	if err != nil {
		return err
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			s.poisoned.Store(true)
		}
	}()
	if s.poisoned.Load() {
		return ErrUncertain
	}
	if s.initialized {
		var version int
		if tx.QueryRow("PRAGMA user_version").Scan(&version) != nil || version != s.expectedSchemaVersion() {
			return ErrBrokerGrant
		}
	}
	if s.runtimeID != "" {
		if err := sqliteRuntimeIdentity(tx.QueryRow, s.runtimeID); err != nil {
			return err
		}
	}
	if s.ActiveTier1WriterBound() && !exclusionOperation {
		lock, release, err := readGatewaySuccessorExclusionTx(tx)
		if err != nil {
			return err
		}
		if lock != nil && release == nil {
			return ErrGatewaySuccessorExclusion
		}
	}
	meter := s.ActiveTier1WriterBound() && !observation && !exclusionOperation
	var changes int64
	if meter && tx.QueryRow("SELECT total_changes()").Scan(&changes) != nil {
		return ErrDenied
	}
	if err := fn(tx); err != nil {
		s.timings.Error(err)
		return err
	}
	if meter {
		var changed bool
		if tx.QueryRow("SELECT total_changes()!=?", changes).Scan(&changed) != nil {
			return ErrDenied
		}
		if changed {
			if err := s.syncCosts(tx); err != nil {
				return err
			}
		}
	}
	for _, check := range final {
		if err := check(); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		s.timings.Error(err)
		if observation && ctx.Err() != nil && (errors.Is(err, ctx.Err()) || errors.Is(err, sql.ErrTxDone)) {
			return ctx.Err()
		}
		s.poisoned.Store(true)
		return fmt.Errorf("%w: SQLite commit outcome unavailable", ErrUncertain)
	}
	return nil
}

func sqliteMetadata(tx *sql.Tx) (Config, bool, int64, string, error) {
	var encoded []byte
	var ready bool
	var epoch int64
	var nonce string
	if err := tx.QueryRow("SELECT config,ready,epoch,nonce FROM metadata WHERE id=1").Scan(&encoded, &ready, &epoch, &nonce); err != nil {
		return Config{}, false, 0, "", err
	}
	var config Config
	if err := json.Unmarshal(encoded, &config); err != nil {
		return Config{}, false, 0, "", errors.New("invalid stored policy")
	}
	if err := validateConfig(config); err != nil {
		return Config{}, false, 0, "", err
	}
	return config, ready, epoch, nonce, nil
}

func sqliteAudit(tx *sql.Tx, kind, key string, now time.Time) error {
	_, err := tx.Exec("INSERT INTO audit(kind,request_key,recorded_at) VALUES(?,?,?)", kind, key, now.UTC().Format(time.RFC3339Nano))
	return err
}

func sqliteReservations(tx *sql.Tx) (map[string]Reservation, error) {
	rows, err := tx.Query("SELECT request_key,pool,host,cpu,ram,disk,runners,state,created_at FROM reservations")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]Reservation{}
	for rows.Next() {
		var r Reservation
		var created string
		if err := rows.Scan(&r.Request.Key, &r.Request.Pool, &r.Request.Host, &r.Request.Resources.CPU, &r.Request.Resources.RAM, &r.Request.Resources.Disk, &r.Request.Resources.Runners, &r.State, &created); err != nil {
			return nil, err
		}
		r.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
		if err != nil || !validRequest(r.Request) || !validState(r.State) {
			return nil, errors.New("invalid stored reservation")
		}
		result[r.Request.Key] = r
	}
	return result, rows.Err()
}

// InventoryResource is a bounded allocation, not observed utilization.
// ID must be a stable, project-qualified identity supplied by a trusted adapter.
// No such live adapter exists in this slice.
type InventoryResource struct {
	listed         incusapi.ListedInstanceObservation
	ID             string    `json:"id"`
	Host           string    `json:"host"`
	Pool           string    `json:"pool"`
	ReservationKey string    `json:"reservation_key,omitempty"`
	Resources      Resources `json:"resources"`
	State          string    `json:"state"`
}

func sqliteInventory(tx *sql.Tx) ([]InventoryResource, error) {
	rows, err := tx.Query("SELECT resource_id,host,pool,COALESCE(reservation_key,''),cpu,ram,disk,runners,state FROM inventory ORDER BY host,resource_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []InventoryResource
	for rows.Next() {
		var resource InventoryResource
		if err := rows.Scan(&resource.ID, &resource.Host, &resource.Pool, &resource.ReservationKey, &resource.Resources.CPU, &resource.Resources.RAM, &resource.Resources.Disk, &resource.Resources.Runners, &resource.State); err != nil {
			return nil, err
		}
		if !validInventory(resource) {
			return nil, errors.New("invalid stored inventory")
		}
		result = append(result, resource)
	}
	return result, rows.Err()
}

type Allocations struct {
	Heavy            map[string]int64                `json:"heavy,omitempty"`
	HostPools        map[string]map[string]Resources `json:"host_pools"`
	ArtifactOverhead Resources                       `json:"artifact_overhead"`
	DomainOverhead   Resources                       `json:"domain_overhead"`
	Global           Resources                       `json:"global"`
	Hosts            map[string]Resources            `json:"hosts"`
	Pools            map[string]Resources            `json:"pools"`
}

// Classify each runner using the current host policy and its durable charge.
// Aggregated CPU cannot distinguish several small runners from one heavy one.
func heavyCharge(h Host, r Resources) int64 {
	if h.FairUse.Active() && h.FairUse.HeavyCPU > 0 && r.CPU >= h.FairUse.HeavyCPU {
		return r.Runners
	}
	return 0
}

func (a Allocations) fitsHeavy(id string, h Host, r Resources) bool {
	n := heavyCharge(h, r)
	return n == 0 || a.Heavy[id] <= h.FairUse.HeavyMax-n
}

func (a *Allocations) addHeavy(id string, n int64) {
	if n > 0 {
		if a.Heavy == nil {
			a.Heavy = map[string]int64{}
		}
		a.Heavy[id] += n // bounded by the checked host runner total
	}
}

// addPoolCharge updates all dimensions of the same commitment. HostPools
// attributes a shared server's charge without adding capacity to any budget.
func (a *Allocations) addPoolCharge(c Config, host, pool string, size Resources) bool {
	h, p := a.Hosts[host], a.Pools[pool]
	if a.HostPools == nil {
		a.HostPools = map[string]map[string]Resources{}
	}
	if a.HostPools[host] == nil {
		a.HostPools[host] = map[string]Resources{}
	}
	hp := a.HostPools[host][pool]
	if !accumulate(&a.Global, size) || !accumulate(&h, size) || !accumulate(&p, size) || !accumulate(&hp, size) {
		return false
	}
	a.Hosts[host], a.Pools[pool], a.HostPools[host][pool] = h, p, hp
	a.addHeavy(host, heavyCharge(c.Hosts[host], size))
	return true
}

func sqliteAllocations(config Config, reservations map[string]Reservation, inventory []InventoryResource, released map[string]bool) (Allocations, error) {
	total := Allocations{HostPools: map[string]map[string]Resources{}, Hosts: map[string]Resources{}, Pools: map[string]Resources{}}
	add := func(host, pool string, resources Resources) error {
		if _, ok := config.Hosts[host]; !ok {
			return errors.New("unknown allocation host")
		}
		if _, ok := config.Pools[pool]; !ok {
			return errors.New("unknown allocation pool")
		}
		if !total.addPoolCharge(config, host, pool, resources) {
			return errors.New("allocation accounting overflow")
		}
		return nil
	}
	for _, r := range reservations {
		// The immutable release tombstone retires the charge; the reservation
		// row itself stays because dispatch/create-evidence history references
		// it by foreign key and that journal is never rewritten.
		if released[r.Request.Key] {
			continue
		}
		if err := add(r.Request.Host, r.Request.Pool, r.Request.Resources); err != nil {
			return Allocations{}, err
		}
	}
	linked := map[string]bool{}
	for _, resource := range inventory {
		charge := resource.Resources
		if resource.ReservationKey != "" {
			r, ok := reservations[resource.ReservationKey]
			if !ok || linked[resource.ReservationKey] || r.Request.Host != resource.Host || r.Request.Pool != resource.Pool {
				return Allocations{}, errors.New("conflicting reservation binding")
			}
			linked[resource.ReservationKey] = true
			if released[resource.ReservationKey] {
				// A guest that reappears under a released identity is an
				// unverified orphan: charge it in full instead of letting the
				// retired identity absorb it.
				charge = resource.Resources
			} else {
				h := config.Hosts[resource.Host]
				observed := r.Request.Resources
				observed.CPU = max(observed.CPU, resource.Resources.CPU)
				total.addHeavy(resource.Host, heavyCharge(h, observed)-heavyCharge(h, r.Request.Resources))
				charge = Resources{
					CPU:     max(0, resource.Resources.CPU-r.Request.Resources.CPU),
					RAM:     max(0, resource.Resources.RAM-r.Request.Resources.RAM),
					Disk:    max(0, resource.Resources.Disk-r.Request.Resources.Disk),
					Runners: 0,
				}
			}
		}
		if err := add(resource.Host, resource.Pool, charge); err != nil {
			return Allocations{}, err
		}
	}
	return total, nil
}

// Admit persists a reservation and audit event in the same transaction.
// Replay is only a lookup, including when reconciliation currently blocks new
// admissions. It must never be interpreted as permission to repeat a create.
func (s *SQLiteStore) Admit(ctx context.Context, req Request) (Decision, error) {
	var result Decision
	var outcome error
	// Four bounded lock attempts for concurrent admission across handles.
	err := s.runTransaction(ctx, func(tx *sql.Tx) error {
		config, ready, epoch, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		reservations, err := sqliteReservations(tx)
		if err != nil {
			return err
		}
		deny := func(reason string, denied error) error {
			outcome = denied
			return sqliteAudit(tx, reason, "", s.now())
		}
		if !validRequest(req) {
			return deny("denied_invalid_request", ErrDenied)
		}
		if cancelled, err := cancellationRecord(tx, req.Key); err == nil {
			if cancelled.Request != req {
				return deny("denied_cancelled_identity_conflict", ErrConflict)
			}
			return deny("denied_cancelled_request", ErrCancelled)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if released, err := releaseRecord(tx, req.Key); err == nil {
			if released.Request != req {
				return deny("denied_released_identity_conflict", ErrConflict)
			}
			return deny("denied_released_request", ErrDenied)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if existing, ok := reservations[req.Key]; ok {
			if existing.Request != req {
				return deny("denied_identity_conflict", ErrConflict)
			}
			result = Decision{Simulation: true, Replay: true, Reservation: existing}
			return sqliteAudit(tx, "replayed", req.Key, s.now())
		}
		if !ready || epoch == int64(1<<63-1) {
			return deny("denied_reconciliation", ErrReconciliation)
		}
		// Global accounting depends on every host/source view remaining fresh.
		// Expiry consumes readiness until a new barrier and snapshot succeed.
		if !sqliteObservationsFresh(config, s.now()) {
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='' WHERE id=1"); err != nil {
				return err
			}
			return deny("denied_global_freshness", ErrReconciliation)
		}
		host, hostOK := config.Hosts[req.Host]
		pool, poolOK := config.Pools[req.Pool]
		if !hostOK || !poolOK || !contains(pool.Hosts, req.Host) {
			return deny("denied_mapping", ErrDenied)
		}
		now := s.now()
		age := now.Sub(host.ObservedAt)
		if host.Mode != "enabled" || !host.Healthy || age < 0 || age > config.MaxObservationAge {
			return deny("denied_host_health", ErrDenied)
		}
		inventory, err := sqliteInventory(tx)
		if err != nil {
			return err
		}
		released, err := sqliteReleasedKeys(tx)
		if err != nil {
			return err
		}
		allocated, err := sqliteAllocationsWithGrants(tx, config, reservations, inventory, released)
		if err != nil {
			return err
		}
		policy, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		shared, err := s.readSharedAdmission(tx, policy, allocated)
		if err != nil {
			return err
		}
		if shared != nil {
			bindings, err := sqliteHostBindings(tx, config)
			if err != nil {
				return err
			}
			if !shared.permitsCharge(req.Pool, req.Resources, req.Resources.Runners, allocated.Pools[req.Pool].Runners) ||
				!shared.permitsGroup(req.Pool, req.Host, allocated, req.Resources) || !shared.permitsHost(req.Pool, req.Host, bindings[req.Host].Sequence, config) {
				return deny("denied_shared_policy", ErrDenied)
			}
		}
		if !host.FairUse.AllowsPool(fairStatus(tx, config, req.Host, s.now()), req.Pool) || !fits(allocated.Global, req.Resources, config.Global) || !allocated.fitsHeavy(req.Host, host, req.Resources) || !fits(allocated.Hosts[req.Host], req.Resources, host.Budget) || !fits(allocated.Pools[req.Pool], req.Resources, pool.Budget) {
			return deny("denied_capacity", ErrDenied)
		}
		_, err = tx.Exec("INSERT INTO reservations(request_key,pool,host,cpu,ram,disk,runners,state,created_at,accounting_version) VALUES(?,?,?,?,?,?,?,'creating',?,27)", req.Key, req.Pool, req.Host, req.Resources.CPU, req.Resources.RAM, req.Resources.Disk, req.Resources.Runners, now.UTC().Format(time.RFC3339Nano))
		if err != nil {
			return err
		}
		result = Decision{Simulation: true, Reservation: Reservation{Request: req, State: "creating", CreatedAt: now}}
		return sqliteAudit(tx, "reserved", req.Key, now)
	}, false, 4)
	if err != nil {
		return Decision{}, err
	}
	return result, outcome
}

// RecordState never releases an allocation, regardless of state or age.
func (s *SQLiteStore) RecordState(ctx context.Context, key, state string) error {
	if !validState(state) {
		return errors.New("unsupported state; release is not implemented")
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		result, err := tx.Exec("UPDATE reservations SET state=? WHERE request_key=?", state, key)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return errors.New("unknown reservation")
		}
		return sqliteAudit(tx, "state_recorded", key, s.now())
	})
}

// Fence is a durable generation plus a random nonce to avoid epoch ABA reuse.
// It is not authentication and does not fence any external provider yet.
type Fence struct {
	Epoch int64
	Nonce string
}

// BeginReconciliation durably blocks ALL new admissions before collection.
// A crash, incomplete snapshot or invalid response leaves that barrier closed.
func (s *SQLiteStore) BeginReconciliation(ctx context.Context) (Fence, error) {
	var entropy [16]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return Fence{}, err
	}
	var result Fence
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		_, _, epoch, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		if epoch == int64(1<<63-1) {
			return errors.New("reconciliation epoch exhausted")
		}
		result = Fence{Epoch: epoch + 1, Nonce: hex.EncodeToString(entropy[:])}
		if _, err := tx.Exec("UPDATE metadata SET ready=0,epoch=?,nonce=?,began_at=? WHERE id=1", result.Epoch, result.Nonce, s.now().UTC().Format(time.RFC3339Nano)); err != nil {
			return err
		}
		return sqliteAudit(tx, "reconciliation_started", "", s.now())
	})
	if err != nil {
		return Fence{}, err
	}
	return result, nil
}

// HostObservation is supplied by a trusted reconciler, not by a browser/job.
// Completeness assertions are an adapter contract, not independently verified
// proof. There is no live adapter or enforcement mode in this repository.
type HostObservation struct {
	Host               string
	ObservedAt         time.Time
	Healthy            bool
	GarmComplete       bool
	IncusComplete      bool
	OperationsComplete bool
	Bounded            bool
}

type InventorySnapshot struct {
	Preparations []GarmPreparation
	Hosts        []HostObservation
	Resources    []InventoryResource
}

func validInventory(r InventoryResource) bool {
	return r.ID != "" && len(r.ID) <= 256 && validRequest(Request{Key: r.ID, Pool: r.Pool, Host: r.Host, Resources: r.Resources}) && validState(r.State)
}

// CompleteReconciliation imports bounded resources conservatively. Missing
// previous resources become unknown but remain charged. There is no retirement.
// Identity/binding changes and duplicate links fail closed, requiring a future
// explicit identity-resolution workflow rather than freeing capacity implicitly.
func (s *SQLiteStore) CompleteReconciliation(ctx context.Context, fence Fence, snapshot InventorySnapshot) error {
	return s.completeReconciliation(ctx, fence, func(*sql.Tx, Config, time.Time) (InventorySnapshot, error) { return snapshot, nil })
}

func (s *SQLiteStore) completeReconciliation(ctx context.Context, fence Fence, collect func(*sql.Tx, Config, time.Time) (InventorySnapshot, error)) error {
	var conflict bool
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		config, ready, epoch, nonce, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		if ready || epoch == 0 || fence.Epoch != epoch || fence.Nonce != nonce || nonce == "" {
			return ErrFence
		}
		var beganAt string
		if err := tx.QueryRow("SELECT began_at FROM metadata WHERE id=1").Scan(&beganAt); err != nil {
			return err
		}
		began, err := time.Parse(time.RFC3339Nano, beganAt)
		if err != nil {
			return ErrReconciliation
		}
		now := s.now()
		snapshot, err := collect(tx, config, now)
		if err != nil {
			return err
		}
		seenHosts := map[string]bool{}
		for _, observation := range snapshot.Hosts {
			host, exists := config.Hosts[observation.Host]
			age := now.Sub(observation.ObservedAt)
			if !exists || seenHosts[observation.Host] || !observation.GarmComplete || !observation.IncusComplete || !observation.OperationsComplete || !observation.Bounded || observation.ObservedAt.Before(began) || age < 0 || age > config.MaxObservationAge {
				return ErrReconciliation
			}
			seenHosts[observation.Host] = true
			host.Healthy, host.ObservedAt = observation.Healthy, observation.ObservedAt
			config.Hosts[observation.Host] = host
		}
		if len(seenHosts) != len(config.Hosts) {
			return ErrReconciliation
		}
		reservations, err := sqliteReservations(tx)
		if err != nil {
			return err
		}
		previous, err := sqliteInventory(tx)
		if err != nil {
			return err
		}
		if err := sqliteGarmPreparations(tx, config, fence, snapshot, reservations, previous, began, now); err != nil {
			return err
		}
		existing := map[[2]string]InventoryResource{}
		for _, resource := range previous {
			existing[[2]string{resource.Host, resource.ID}] = resource
		}
		seen := map[[2]string]bool{}
		if _, err := tx.Exec("UPDATE inventory SET state='unknown'"); err != nil {
			return err
		}
		for _, resource := range snapshot.Resources {
			identity := [2]string{resource.Host, resource.ID}
			_, poolOK := config.Pools[resource.Pool]
			// Eligibility limits NEW placement, never visibility of existing charge.
			if !validInventory(resource) || !seenHosts[resource.Host] || !poolOK || seen[identity] {
				return ErrReconciliation
			}
			seen[identity] = true
			if old, ok := existing[identity]; ok && (old.Pool != resource.Pool || old.ReservationKey != resource.ReservationKey) {
				return ErrReconciliation
			}
			var link any
			if resource.ReservationKey != "" {
				r, ok := reservations[resource.ReservationKey]
				if !ok || r.Request.Host != resource.Host || r.Request.Pool != resource.Pool {
					return ErrReconciliation
				}
				link = resource.ReservationKey
			}
			_, err := tx.Exec(`INSERT INTO inventory(host,resource_id,pool,reservation_key,cpu,ram,disk,runners,state) VALUES(?,?,?,?,?,?,?,?,?)
ON CONFLICT(host,resource_id) DO UPDATE SET cpu=MAX(inventory.cpu,excluded.cpu),ram=MAX(inventory.ram,excluded.ram),disk=MAX(inventory.disk,excluded.disk),state=excluded.state`, resource.Host, resource.ID, resource.Pool, link, resource.Resources.CPU, resource.Resources.RAM, resource.Resources.Disk, resource.Resources.Runners, resource.State)
			if err != nil {
				return err
			}
			if !resource.listed.StartedAt.IsZero() {
				_, existed := existing[identity]
				if err := recordListedIncarnation(tx, resource, existed, fence, began, now, config.MaxObservationAge); err != nil {
					return err
				}
			}
		}
		inventory, err := sqliteInventory(tx)
		if err != nil {
			return err
		}
		released, err := sqliteReleasedKeys(tx)
		if err != nil {
			return err
		}
		if _, err := sqliteAllocationsWithGrants(tx, config, reservations, inventory, released); err != nil {
			return err
		}
		encoded, err := json.Marshal(config)
		if err != nil {
			return err
		}
		// Two positively identified incarnations under one accounting key may
		// represent two physical charges. Retain the observations and keep the
		// barrier closed across retries and restarts until lineage is resolved.
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM inventory WHERE incarnation_conflict=1)").Scan(&conflict); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE metadata SET config=?,ready=?,nonce='' WHERE id=1", encoded, !conflict); err != nil {
			return err
		}
		if conflict {
			return sqliteAudit(tx, "reconciliation_incarnation_conflict", "", now)
		}
		return sqliteAudit(tx, "reconciliation_completed", "", now)
	})
	if err == nil && conflict {
		return ErrReconciliation
	}
	return err
}

type AuditEvent struct {
	Host       string
	Sequence   int64
	Kind       string
	RequestKey string
	RecordedAt time.Time
}

type SQLiteSnapshot struct {
	FairUse                      map[string]FairStatus
	FleetSummary                 *FleetSummary
	GuardedInventoryHold         string
	ExecutionPlanCount           int64
	UnplannedReservationCount    int64
	LegacySourcePreparationCount int64
	HostBindings                 map[string]HostBinding
	HostRunnerStates             map[string]HostRunnerStates
	RunnerHostEpochs             map[string]int64 `json:"-"`
	LegacyUnboundHosts           []string
	Ready                        bool
	Epoch                        int64
	Config                       Config
	Reservations                 map[string]Reservation
	// RecentCancellations is at most 100 entries, NEVER absence proof.
	RecentCancellations map[string]Cancellation
	CancellationCount   int64
	Inventory           []InventoryResource
	Allocated           Allocations
	Audit               []AuditEvent
}

// Snapshot returns one transactionally consistent view and the last 100 events.
// It also durably consumes expired readiness, so Ready never reports a stale
// snapshot as eligible merely because no new admission has been attempted.
func (s *SQLiteStore) Snapshot(ctx context.Context) (SQLiteSnapshot, error) {
	var result SQLiteSnapshot
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		var err error
		result.Config, result.Ready, result.Epoch, _, err = sqliteMetadata(tx)
		if err != nil {
			return err
		}
		result.FairUse = fairStatuses(tx, result.Config, s.now())
		if result.Ready && !sqliteObservationsFresh(result.Config, s.now()) {
			if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='' WHERE id=1"); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "readiness_expired", "", s.now()); err != nil {
				return err
			}
			result.Ready = false
		}
		if !result.Ready {
			result.GuardedInventoryHold, err = guardedInventoryHold(tx)
			if err != nil {
				return err
			}
		}
		result.Reservations, err = sqliteReservations(tx)
		if err != nil {
			return err
		}
		result.ExecutionPlanCount, result.UnplannedReservationCount, err = sqliteExecutionPlanCounts(tx)
		if err != nil {
			return err
		}
		if err := tx.QueryRow("SELECT count(*) FROM original_preparation_history_exclusions e JOIN reservations r ON r.request_key=e.request_key").Scan(&result.LegacySourcePreparationCount); err != nil {
			return err
		}
		result.RecentCancellations, result.CancellationCount, err = sqliteRecentCancellations(tx)
		if err != nil {
			return err
		}
		result.Inventory, err = sqliteInventory(tx)
		if err != nil {
			return err
		}
		result.LegacyUnboundHosts, err = sqliteLegacyUnboundHosts(tx, result.Config)
		if err != nil {
			return err
		}
		result.HostBindings, err = sqliteHostBindings(tx, result.Config)
		if err != nil {
			return err
		}
		released, err := sqliteReleasedKeys(tx)
		if err != nil {
			return err
		}
		result.Allocated, err = sqliteAllocationsWithGrants(tx, result.Config, result.Reservations, result.Inventory, released)
		if err != nil {
			return err
		}
		s.populateFleetSnapshot(tx, &result, released)
		rows, err := tx.Query("SELECT sequence,kind,request_key,recorded_at FROM audit ORDER BY sequence DESC LIMIT 100")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var event AuditEvent
			var at string
			if err := rows.Scan(&event.Sequence, &event.Kind, &event.RequestKey, &at); err != nil {
				return err
			}
			if strings.HasPrefix(event.Kind, "host_mode_") || event.Kind == "host_draft_removed" || event.Kind == "host_decommissioned" {
				event.Host = event.RequestKey
				event.RequestKey = ""
			}
			event.RecordedAt, err = time.Parse(time.RFC3339Nano, at)
			if err != nil {
				return err
			}
			result.Audit = append(result.Audit, event)
		}
		return rows.Err()
	})
	if err != nil {
		return SQLiteSnapshot{}, err
	}
	return result, nil
}

func (s *SQLiteStore) DatabaseHealth(ctx context.Context) dbhealth.Values {
	if s.runtimePathCheck() != nil || s.poisoned.Load() {
		return dbhealth.Values{}
	}
	v := s.timings.Sample(ctx, s.path, s.db)
	s.timings.Writes(v)
	return v
}
