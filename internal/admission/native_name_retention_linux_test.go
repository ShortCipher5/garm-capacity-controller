//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/mattn/go-sqlite3"
)

func TestPermanentNativeNameAfterLossAndReopen(t *testing.T) {
	f := nativeExecutionFixture(t)
	ctx := context.Background()
	first, host := stockPlan(t, f.store, "permanent-name-first")
	var predecessor NativeExecutionEnvelope
	_, err := f.store.ExecuteStockProviderDispatch(ctx, first, host, stockAuthority(), stockDigest(), func(ctx context.Context, d DispatchPermit) (DispatchReceipt, error) {
		var digest string
		predecessor, digest = nativeEnvelope(t, f, d)
		claim, err := f.store.ConsumeNativeExecution(ctx, f.owner, d.ID(), digest)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.ClaimNativeCreate(ctx, f.owner, d.ID(), digest, claim.ClaimID); err != nil {
			t.Fatal(err)
		}
		return DispatchReceipt{}, errors.New("first native response lost")
	})
	if !errors.Is(err, ErrDispatchUnknown) {
		t.Fatal(err)
	}
	reopened, err := OpenSQLite(f.store.path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()

	second, secondHost := stockPlan(t, reopened, "permanent-name-new-claim")
	_, err = reopened.ExecuteStockProviderDispatch(ctx, second, secondHost, stockAuthority(), stockDigest(), func(ctx context.Context, successor DispatchPermit) (DispatchReceipt, error) {
		if successor.ID() == predecessor.PermitID || successor.key == predecessor.RequestKey {
			t.Fatal("fixture has not constructed a distinct permit and request")
		}
		var sqliteErr sqlite3.Error
		err := reopened.transaction(ctx, func(tx *sql.Tx) error {
			seq, err := nativeAuditSequence(tx, "native_execution_bound", successor.ID(), reopened.now())
			if err != nil {
				return err
			}
			// Fault injection at the authoritative storage boundary: the real
			// API derives the name from the plan; test that even a second valid
			// permit cannot reserve an existing enrolled-domain/name pair.
			_, err = tx.Exec(`INSERT INTO native_executions
			 (permit_id,request_key,domain_id,native_name,payload,payload_hash,record_sequence)
			 VALUES(?,?,?,?,?,?,?)`, successor.ID(), successor.key, predecessor.DomainID,
				predecessor.NativeName, "{}", strings.Repeat("f", 64), seq)
			return err
		})
		if !errors.As(err, &sqliteErr) || sqliteErr.ExtendedCode != sqlite3.ErrConstraintUnique ||
			!strings.Contains(err.Error(), "native_executions.domain_id, native_executions.native_name") {
			t.Fatalf("not rejected by exact enrolled name reservation: %v", err)
		}
		return DispatchReceipt{}, errors.New("test did not dispatch candidate")
	})
	if !errors.Is(err, ErrDispatchUnknown) {
		t.Fatal(err)
	}
	for _, statement := range []string{
		"UPDATE native_executions SET native_name='replacement' WHERE permit_id=?",
		"DELETE FROM native_executions WHERE permit_id=?",
	} {
		err := reopened.transaction(ctx, func(tx *sql.Tx) error {
			_, err := tx.Exec(statement, predecessor.PermitID)
			return err
		})
		var sqliteErr sqlite3.Error
		if !errors.As(err, &sqliteErr) || sqliteErr.ExtendedCode != sqlite3.ErrConstraintTrigger {
			t.Fatalf("immutable reservation not enforced: %v", err)
		}
	}
	if err := reopened.readTransaction(ctx, func(tx *sql.Tx) error {
		record, _, err := nativeEnvelopeRecord(tx, predecessor.PermitID)
		if err != nil {
			return err
		}
		if record.PermitID != predecessor.PermitID || record.DomainID != predecessor.DomainID || record.NativeName != predecessor.NativeName {
			return errors.New("original reservation lost after reopen")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
