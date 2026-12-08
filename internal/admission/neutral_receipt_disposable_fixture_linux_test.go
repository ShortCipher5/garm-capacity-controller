//go:build linux && garm_disposable_qualification

package admission

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// disposableNeutralReceiptSchema is the two receipt tables and immutable
// triggers from #508 at 3d67add. The runtime user_version migration is not part
// of this fixture. This file is unavailable to application builds.
const disposableNeutralReceiptSchema = `
CREATE TABLE IF NOT EXISTS native_neutral_launches (
 permit_id TEXT PRIMARY KEY NOT NULL REFERENCES native_runner_bindings(permit_id),
 payload TEXT NOT NULL CHECK(length(payload)<=16384),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)
) STRICT;
CREATE TABLE IF NOT EXISTS native_neutral_consumptions (
 permit_id TEXT PRIMARY KEY NOT NULL REFERENCES native_neutral_launches(permit_id),
 launch_hash TEXT NOT NULL CHECK(length(launch_hash)=64),
 stop_claim_id TEXT NOT NULL UNIQUE REFERENCES native_retirement_claims(claim_id),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 65536),
 record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)
) STRICT;
CREATE TRIGGER IF NOT EXISTS native_neutral_launch_immutable BEFORE UPDATE ON native_neutral_launches BEGIN SELECT RAISE(ABORT,'neutral launch immutable'); END;
CREATE TRIGGER IF NOT EXISTS native_neutral_launch_permanent BEFORE DELETE ON native_neutral_launches BEGIN SELECT RAISE(ABORT,'neutral launch permanent'); END;
CREATE TRIGGER IF NOT EXISTS native_neutral_consume_immutable BEFORE UPDATE ON native_neutral_consumptions BEGIN SELECT RAISE(ABORT,'neutral slot immutable'); END;
CREATE TRIGGER IF NOT EXISTS native_neutral_consume_permanent BEFORE DELETE ON native_neutral_consumptions BEGIN SELECT RAISE(ABORT,'neutral slot permanent'); END;
`

const disposableNeutralOriginSchema = `
CREATE TABLE native_neutral_fixture_origin (
 id INTEGER PRIMARY KEY CHECK(id=1),
 lineage_id TEXT NOT NULL CHECK(length(lineage_id)=64)
) STRICT;
CREATE TRIGGER native_neutral_fixture_origin_immutable
 BEFORE UPDATE ON native_neutral_fixture_origin BEGIN SELECT RAISE(ABORT,'fixture origin immutable'); END;
CREATE TRIGGER native_neutral_fixture_origin_permanent
 BEFORE DELETE ON native_neutral_fixture_origin BEGIN SELECT RAISE(ABORT,'fixture origin permanent'); END;
`

var errDisposableNeutralLedger = errors.New("neutral receipt fixture requires a fresh offline ledger")

type disposableNeutralLedger struct {
	store   *SQLiteStore
	lineage string
}

// newDisposableNeutralLedger cannot adopt a path, a store, or a database
// snapshot. Testing allocates and cleans up the new directory. The ordinary
// initializer opens its own fresh v32 file; fixture installation starts only
// after the persisted offline lineage is checked under the same write lock.
func newDisposableNeutralLedger(t testing.TB, initial Config) (*disposableNeutralLedger, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, err
	}
	s, err := OpenSQLite(filepath.Join(dir, "neutral-receipt-fixture.sqlite"), initial)
	if err != nil {
		return nil, err
	}
	f := &disposableNeutralLedger{store: s}
	err = s.transaction(context.Background(), func(tx *sql.Tx) error {
		var err error
		f.lineage, err = disposableNeutralOfflineLineage(tx)
		if err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(`SELECT count(*) FROM sqlite_schema
WHERE name GLOB 'native_neutral_*' OR tbl_name GLOB 'native_neutral_*'`).Scan(&count); err != nil || count != 0 {
			return errDisposableNeutralLedger
		}
		if _, err := tx.Exec(disposableNeutralReceiptSchema + disposableNeutralOriginSchema); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO native_neutral_fixture_origin(id,lineage_id) VALUES(1,?)", f.lineage); err != nil {
			return err
		}
		return f.checkOrigin(tx)
	})
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	t.Cleanup(func() { _ = s.Close() })
	return f, nil
}

func disposableNeutralOfflineLineage(tx *sql.Tx) (string, error) {
	if tx == nil {
		return "", errDisposableNeutralLedger
	}
	var role, lineage string
	var version int
	if tx.QueryRow("PRAGMA user_version").Scan(&version) != nil || version != 32 ||
		tx.QueryRow("SELECT lineage_id,runtime_kind FROM ledger_lineage WHERE id=1").Scan(&lineage, &role) != nil ||
		role != "offline" || !bindingFingerprint(lineage) {
		return "", errDisposableNeutralLedger
	}
	return lineage, nil
}

func (f *disposableNeutralLedger) checkOrigin(tx *sql.Tx) error {
	if f == nil || f.store == nil || f.store.RuntimeLineageBound() {
		return errDisposableNeutralLedger
	}
	id, err := disposableNeutralOfflineLineage(tx)
	var installed string
	if err != nil || id != f.lineage ||
		tx.QueryRow("SELECT lineage_id FROM native_neutral_fixture_origin WHERE id=1").Scan(&installed) != nil ||
		installed != id {
		return errDisposableNeutralLedger
	}
	return nil
}

// transaction keeps provenance checks inside the transaction instead of
// interpreting a non-runtime handle as proof that its backing file is offline.
func (f *disposableNeutralLedger) transaction(ctx context.Context, callback func(*sql.Tx) error) error {
	if ctx == nil || ctx.Err() != nil || f == nil || f.store == nil || callback == nil {
		return errDisposableNeutralLedger
	}
	return f.store.transaction(ctx, func(tx *sql.Tx) error {
		if err := f.checkOrigin(tx); err != nil {
			return err
		}
		if err := callback(tx); err != nil {
			return err
		}
		return f.checkOrigin(tx)
	})
}
