//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// The versioned identity receipt commits atomically with the original result,
// replays idempotently, conflicts on a changed attestation, and is recoverable
// exactly after a lost reply or restart. It never enables DELETE or release.
func TestNativeIdentityReceiptChainAndRecovery(t *testing.T) {
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, nil, nativeJobRetirementFollowUp{
		afterIdentity: func(t *testing.T, f nativeFixture, s *SQLiteStore, create, start NativeOperationClaim, env NativeExecutionEnvelope, observation nativeidentity.IdentityObservation) {
			ctx := context.Background()
			// Exact replay is idempotent; a changed attestation conflicts; a
			// record that contradicts the durable chain refuses outright.
			if err := s.RecordNativeIdentity(ctx, observation); err != nil {
				t.Fatal("exact identity replay refused", err)
			}
			doctored := func(mutate func(*nativeidentity.IdentityRecord)) nativeidentity.IdentityObservation {
				t.Helper()
				record := observation.Record()
				mutate(&record)
				f.setEvidence("/v1/native/identities/"+start.ID, record)
				got, err := nativeidentity.ObserveIdentity(ctx, f.evidenceConfig, start.ID)
				if err != nil {
					t.Fatal(err)
				}
				f.setEvidence("/v1/native/identities/"+start.ID, observation.Record())
				return got
			}
			if err := s.RecordNativeIdentity(ctx, doctored(func(r *nativeidentity.IdentityRecord) { r.Generation = "55555555-5555-4555-8555-555555555555" })); !errors.Is(err, ErrConflict) {
				t.Fatal("changed generation attestation did not conflict", err)
			}
			for name, mutate := range map[string]func(*nativeidentity.IdentityRecord){
				"replacement resource": func(r *nativeidentity.IdentityRecord) { r.ResourceID = "55555555-5555-4555-8555-555555555555" },
				"wrong create op":      func(r *nativeidentity.IdentityRecord) { r.CreateOperationID = "55555555-5555-4555-8555-555555555555" },
				"wrong start op":       func(r *nativeidentity.IdentityRecord) { r.StartOperationID = "55555555-5555-4555-8555-555555555555" },
				"wrong dataset":        func(r *nativeidentity.IdentityRecord) { r.DatasetGUID = "99999" },
			} {
				if err := s.RecordNativeIdentity(ctx, doctored(mutate)); !errors.Is(err, ErrStockIdentityReceipt) {
					t.Fatal("chain-contradicting identity accepted", name, err)
				}
			}
		},
		dispatchOriginalOnly: func(t *testing.T, s *SQLiteStore, plan ExecutionPlan, host HostBinding,
			authority StockProviderAuthority, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) {
			ctx := context.Background()
			if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
				t.Fatal(err)
			}
			created, err := s.ExecuteOfflineProtectedStockDispatch(ctx, plan, host, authority, stockDigest(), execute)
			if err != nil || created.Handle.String() == "" {
				t.Fatalf("protected dispatch failed: %v", err)
			}
			receipt, err := s.LookupStockIdentityReceipt(ctx, authority, created.Handle)
			if err != nil || receipt.Handle != created.Handle || receipt.Record.ResourceID != nativeResource ||
				receipt.Record.Generation != nativeGeneration || receipt.Record.CreateOperationID != nativeCreateOp ||
				receipt.Record.StartOperationID != nativeStartOp || receipt.RecordedAt != created.RecordedAt {
				t.Fatalf("committed identity receipt is not the original evidence: %+v %v", receipt, err)
			}
			// Wrong scope and unknown handles never resolve the receipt.
			foreign := authority
			foreign.ClientFingerprint = "0000000000000000000000000000000000000000000000000000000000000000"
			if _, err := s.LookupStockIdentityReceipt(ctx, foreign, created.Handle); !errors.Is(err, ErrStockIdentityReceipt) {
				t.Fatal("foreign scope read the identity receipt", err)
			}
			unknown, err := stockhandle.New()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.LookupStockIdentityReceipt(ctx, authority, unknown); !errors.Is(err, ErrStockIdentityReceipt) {
				t.Fatal("unknown handle read the identity receipt", err)
			}
			// A lost reply or restart returns exactly the committed receipt.
			reopened, err := OpenSQLite(s.path, Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			again, err := reopened.LookupStockIdentityReceipt(ctx, authority, created.Handle)
			if err != nil || again != receipt {
				t.Fatalf("restart changed the identity receipt: %+v %v", again, err)
			}
			if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
				t.Fatal("identity evidence changed the retained charge")
			}
		},
	})
}

// A failed identity-receipt commit retains the charge and produces no usable
// handle or receipt, even though the owner-attested identity row is durable.
func TestNativeIdentityReceiptCommitFailureRetainsCharge(t *testing.T) {
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, nil, nativeJobRetirementFollowUp{
		dispatchOriginalOnly: func(t *testing.T, s *SQLiteStore, plan ExecutionPlan, host HostBinding,
			authority StockProviderAuthority, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) {
			ctx := context.Background()
			if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(`CREATE TRIGGER fail_identity_receipt_publish BEFORE INSERT ON audit
WHEN NEW.kind='offline_stock_identity_receipt_recorded' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
				t.Fatal(err)
			}
			created, err := s.ExecuteOfflineProtectedStockDispatch(ctx, plan, host, authority, stockDigest(), execute)
			if !errors.Is(err, ErrDispatchUnknown) || created.Handle.String() != "" {
				t.Fatalf("failed identity commit produced a result: %+v %v", created, err)
			}
			var handles, receipts int
			if err := s.db.QueryRow("SELECT COUNT(*) FROM offline_stock_create_handles").Scan(&handles); err != nil || handles != 0 {
				t.Fatal("failed commit left a handle", err)
			}
			if err := s.db.QueryRow("SELECT COUNT(*) FROM offline_stock_identity_receipts").Scan(&receipts); err != nil || receipts != 0 {
				t.Fatal("failed commit left a receipt", err)
			}
			var identities int
			if err := s.db.QueryRow("SELECT COUNT(*) FROM offline_native_identities").Scan(&identities); err != nil || identities != 1 {
				t.Fatal("owner-attested identity row missing", err)
			}
			if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
				t.Fatal("failed identity commit changed the retained charge")
			}
		},
	})
}

// A pre-v2 journal is never migrated in place and never reaches a side effect:
// the protected claim refuses before the callback, v1 handle bytes stay
// recoverable through the v1 read, and preparation demands a reviewed upgrade.
func TestOfflineStockJournalV1LegacyRecoveryAndPreSideEffectRefusal(t *testing.T) {
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, nil, nativeJobRetirementFollowUp{
		skipIdentity: true,
		dispatchOriginalOnly: func(t *testing.T, s *SQLiteStore, plan ExecutionPlan, host HostBinding,
			authority StockProviderAuthority, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) {
			ctx := context.Background()
			// A v1 journal: only the original handle table and its two triggers,
			// byte-identical to the original definitions.
			for _, object := range sqliteOfflineStockJournalObjects[:3] {
				if _, err := s.db.Exec(object.sql); err != nil {
					t.Fatal(err)
				}
			}
			// The ordinary confirmed chain still completes against a v1 journal.
			if _, err := s.ExecuteStockProviderDispatch(ctx, plan, host, authority, stockDigest(), execute); err != nil {
				t.Fatal(err)
			}
			// Hand-commit the exact v1 handle row the original code wrote, using
			// the same derivation, payload encoding, digest domain and audit kind.
			var handle stockhandle.Handle
			err := s.transaction(ctx, func(tx *sql.Tx) error {
				_, permit, err := dispatchRecord(tx, plan.Request.Key)
				if err != nil {
					return err
				}
				facts, err := originalStockCreate(tx, permit, plan.Request.Key, authority)
				if err != nil {
					return err
				}
				handle, err = stockhandle.New()
				if err != nil {
					return err
				}
				facts.Handle = handle
				facts.RecordedAt = s.now().UTC()
				raw, _, err := nativeJSON(facts)
				if err != nil {
					return err
				}
				sequence, err := nativeAuditSequence(tx, stockCreateHandleAudit, permit, facts.RecordedAt)
				if err != nil {
					return err
				}
				_, err = tx.Exec(`INSERT INTO offline_stock_create_handles
(handle,permit_id,stock_source,stock_instance,domain_id,resource_id,create_operation_id,payload,payload_hash,record_sequence)
VALUES(?,?,?,?,?,?,?,?,?,?)`, handle.String(), permit, facts.StockSourceIdentity, facts.StockInstanceID, facts.DomainID, facts.ResourceID, facts.CreateOperationID, raw, stockCreateHandleDigest(handle, raw), sequence)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			// v1 recovery stays intact: the exact original handle resolves.
			record, err := s.LookupStockCreateHandle(ctx, authority, handle)
			if err != nil || record.Handle != handle || record.ResourceID != nativeResource {
				t.Fatalf("v1 handle recovery broke: %+v %v", record, err)
			}
			// v2 reads require the exact v2 journal and never retrofit v1 history.
			if _, err := s.LookupStockIdentityReceipt(ctx, authority, handle); !errors.Is(err, ErrStockIdentityReceipt) {
				t.Fatal("v1 journal served a v2 identity receipt", err)
			}
			if _, err := s.RecoverOfflineProtectedStockCreate(ctx, plan, host, authority, stockDigest()); !errors.Is(err, ErrStockCreateHandle) {
				t.Fatal("v1 journal served protected recovery", err)
			}
			// A protected dispatch refuses before any side effect on a v1 journal.
			calls := 0
			counting := func(ctx context.Context, p DispatchPermit) (DispatchReceipt, error) {
				calls++
				return execute(ctx, p)
			}
			if _, err := s.ExecuteOfflineProtectedStockDispatch(ctx, plan, host, authority, stockDigest(), counting); !errors.Is(err, ErrStockCreateHandle) || calls != 0 {
				t.Fatalf("v1 journal reached a side effect: %v, calls=%d", err, calls)
			}
			// Preparation refuses a clean upgrade path instead of migrating.
			if err := s.PrepareOfflineStockCreateHandleJournal(ctx); !errors.Is(err, ErrStockJournalUpgrade) {
				t.Fatal("v1 journal accepted in-place preparation", err)
			}
			var partial int
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM main.sqlite_schema
WHERE name IN ('offline_native_identities','offline_stock_identity_receipts')`).Scan(&partial); err != nil || partial != 0 {
				t.Fatal("refused preparation left partial v2 objects", err)
			}
			if record, err := s.LookupStockCreateHandle(ctx, authority, handle); err != nil || record.Handle != handle {
				t.Fatal("refused preparation disturbed the v1 handle", err)
			}
			if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
				t.Fatal("v1 legacy handling changed the retained charge")
			}
			// A partial newer journal must not silently downgrade to the v1 read.
			if _, err := s.db.Exec(sqliteOfflineStockJournalObjects[3].sql); err != nil {
				t.Fatal(err)
			}
			if _, err := s.LookupStockCreateHandle(ctx, authority, handle); !errors.Is(err, ErrStockCreateHandle) {
				t.Fatal("partial v2 journal served legacy history", err)
			}
			if _, err := s.db.Exec("DROP TABLE offline_native_identities"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec("DROP TRIGGER offline_stock_create_handle_immutable"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.LookupStockCreateHandle(ctx, authority, handle); !errors.Is(err, ErrStockCreateHandle) {
				t.Fatal("v1 journal without immutable trigger served legacy history", err)
			}
			if _, err := s.db.Exec(sqliteOfflineStockHandleImmutableSQL); err != nil {
				t.Fatal(err)
			}
			if record, err := s.LookupStockCreateHandle(ctx, authority, handle); err != nil || record.Handle != handle {
				t.Fatal("restoring exact v1 schema failed to restore read-only history", err)
			}
		},
	})
}

// v2 preparation is explicit and idempotent: a clean ledger gains the exact
// journal once, and re-preparation is a verified no-op.
func TestOfflineStockJournalV2PreparationIsIdempotent(t *testing.T) {
	s := placementFixture(t)
	ctx := context.Background()
	if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckOfflineStockCreateHandleJournal(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
		t.Fatal("exact v2 journal refused re-preparation", err)
	}
	if err := s.CheckOfflineStockCreateHandleJournal(ctx); err != nil {
		t.Fatal(err)
	}
}
