//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"os"
)

var errOfflineNativeDeleteAttemptSchema = errors.New("exact offline guarded DELETE attempt schema required")

const sqliteOfflineDeleteAttemptTable = `CREATE TABLE offline_native_delete_attempts (
 permit_id TEXT PRIMARY KEY NOT NULL REFERENCES native_retirement_intents(permit_id),
 lineage_id TEXT NOT NULL CHECK(length(lineage_id)=64),
 domain_binding_sequence INTEGER NOT NULL REFERENCES guarded_native_owner_epochs(domain_binding_sequence),
 owner_incarnation TEXT NOT NULL CHECK(length(owner_incarnation)=64),
 intent_digest TEXT NOT NULL CHECK(length(intent_digest)=64),
 request_digest TEXT NOT NULL CHECK(length(request_digest)=64),
 record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)
) STRICT`

const sqliteOfflineDeleteAttemptImmutable = `CREATE TRIGGER offline_native_delete_attempt_immutable BEFORE UPDATE ON offline_native_delete_attempts
BEGIN SELECT RAISE(ABORT,'offline native DELETE attempt is immutable'); END`

const sqliteOfflineDeleteAttemptPermanent = `CREATE TRIGGER offline_native_delete_attempt_permanent BEFORE DELETE ON offline_native_delete_attempts
BEGIN SELECT RAISE(ABORT,'offline native DELETE attempt is permanent'); END`

func offlineNativeDeleteAttemptCatalog(tx *sql.Tx) (int, bool) {
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM main.sqlite_schema
WHERE (tbl_name='offline_native_delete_attempts' AND (type!='index' OR sql IS NOT NULL))
 OR name IN ('offline_native_delete_attempts','offline_native_delete_attempt_immutable','offline_native_delete_attempt_permanent')`).Scan(&count); err != nil {
		return -1, false
	}
	for _, object := range []struct{ kind, name, ddl string }{
		{"table", "offline_native_delete_attempts", sqliteOfflineDeleteAttemptTable},
		{"trigger", "offline_native_delete_attempt_immutable", sqliteOfflineDeleteAttemptImmutable},
		{"trigger", "offline_native_delete_attempt_permanent", sqliteOfflineDeleteAttemptPermanent},
	} {
		var actual string
		if err := tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE type=? AND name=? AND tbl_name='offline_native_delete_attempts'", object.kind, object.name).Scan(&actual); err != nil || actual != object.ddl {
			return count, false
		}
	}
	return count, count == 3
}

// prepareOfflineNativeDeleteAttemptCatalog is an explicit qualification-only
// schema install; it never admits a dispatch and is not invoked by any opener.
func (s *SQLiteStore) prepareOfflineNativeDeleteAttemptCatalog(ctx context.Context, expectedLineage string) error {
	if s == nil || !s.initialized || s.runtimeFile == nil || s.RuntimeLineageBound() || s.expectedSchemaVersion() != sqliteCurrentVersion || ctx == nil || ctx.Err() != nil || !bindingFingerprint(expectedLineage) {
		return errOfflineNativeDeleteAttemptSchema
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		info, err := os.Lstat(s.path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || !os.SameFile(info, s.runtimeFile) {
			return errOfflineNativeDeleteAttemptSchema
		}
		var application int
		var runtimeKind, lineage string
		if tx.QueryRow("PRAGMA application_id").Scan(&application) != nil || application != 0x47434331 ||
			tx.QueryRow("SELECT lineage_id,runtime_kind FROM ledger_lineage WHERE id=1").Scan(&lineage, &runtimeKind) != nil ||
			runtimeKind != "offline" || lineage != expectedLineage || !preparedGuardedStockTier1(tx) {
			return errOfflineNativeDeleteAttemptSchema
		}
		count, exact := offlineNativeDeleteAttemptCatalog(tx)
		if exact {
			return nil
		}
		if count != 0 {
			return errOfflineNativeDeleteAttemptSchema
		}
		for _, ddl := range []string{sqliteOfflineDeleteAttemptTable, sqliteOfflineDeleteAttemptImmutable, sqliteOfflineDeleteAttemptPermanent} {
			if _, err := tx.Exec(ddl); err != nil {
				return err
			}
		}
		if _, exact := offlineNativeDeleteAttemptCatalog(tx); !exact {
			return errOfflineNativeDeleteAttemptSchema
		}
		return nil
	})
}
