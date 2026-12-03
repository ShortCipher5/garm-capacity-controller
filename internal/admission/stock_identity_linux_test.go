//go:build linux

package admission

import (
	"context"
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
