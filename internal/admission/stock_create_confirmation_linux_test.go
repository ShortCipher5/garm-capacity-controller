//go:build linux

package admission

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestNativeStockCreateConfirmationIsAtomic(t *testing.T) {
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, ignoreStockCreateConfirmation, nativeJobRetirementFollowUp{
		outcome: "unknown",
		confirmOriginal: func(t *testing.T, s *SQLiteStore, authority StockProviderAuthority, permit DispatchPermit, receipt DispatchReceipt) {
			ctx := context.Background()
			check := func(state string, confirmed, handles, markers int) {
				t.Helper()
				assertOfflineOriginalConfirmationRows(t, s, permit, state, confirmed, handles, markers)
			}
			check("intent", 0, 0, 0)
			bad := authority
			bad.ClientFingerprint = strings.Repeat("f", 64)
			if got, err := s.confirmOfflineStockDispatchWithHandle(ctx, bad, permit, receipt); !errors.Is(err, ErrStockCreateHandle) || got != (StockCreateHandleRecord{}) {
				t.Fatal("wrong authenticated scope reached confirmation", err)
			}
			wrongOperation := receipt
			wrongOperation.OperationID = nativeCreateOp
			if got, err := s.confirmOfflineStockDispatchWithHandle(ctx, authority, permit, wrongOperation); err == nil || got != (StockCreateHandleRecord{}) {
				t.Fatal("a different terminal operation acquired a handle", err)
			}
			check("intent", 0, 0, 0)

			// Fail after the dispatch, handle and first two audit writes have
			// all run, just before committing the independent offline marker.
			if _, err := s.db.Exec(`CREATE TRIGGER refuse_atomic_stock_confirmation BEFORE INSERT ON audit
WHEN NEW.kind='offline_stock_dispatch_confirmed_with_handle' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
				t.Fatal(err)
			}
			if got, err := s.confirmOfflineStockDispatchWithHandle(ctx, authority, permit, receipt); err == nil || got != (StockCreateHandleRecord{}) {
				t.Fatal("rolled-back stock transaction returned confirmation", err)
			}
			check("intent", 0, 0, 0)
			if _, err := s.db.Exec("DROP TRIGGER refuse_atomic_stock_confirmation"); err != nil {
				t.Fatal(err)
			}

			other, err := OpenSQLite(s.path, Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			var wg sync.WaitGroup
			var outputs [8]StockCreateHandleRecord
			var errs [8]error
			for i := range outputs {
				store := s
				if i%2 != 0 {
					store = other
				}
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					outputs[i], errs[i] = store.confirmOfflineStockDispatchWithHandle(ctx, authority, permit, receipt)
				}(i)
			}
			wg.Wait()
			first := outputs[0]
			for i, got := range outputs {
				if errs[i] != nil || got != first {
					t.Fatalf("concurrent exact original outcome disagreed: %d, %v", i, errs[i])
				}
			}
			if first.Handle.String() == "" || first.PermitID != permit.ID() || first.StartOperationID != receipt.OperationID ||
				first.ResourceID != receipt.ResourceID || first.CreateOperationID != nativeCreateOp || first.Authority != authority {
				t.Fatal("missing original facts after confirmation")
			}
			check("confirmed", 1, 1, 1)
			before, err := s.LookupDispatch(ctx, permit.ReservationKey())
			if err != nil {
				t.Fatal(err)
			}
			lookup, err := other.LookupStockCreateHandle(ctx, authority, first.Handle)
			if err != nil || lookup != first {
				t.Fatal("reopened exact history disagreed", err)
			}
			if got, err := other.confirmOfflineStockDispatchWithHandle(ctx, authority, permit, wrongOperation); !errors.Is(err, ErrStockCreateHandle) || got != (StockCreateHandleRecord{}) {
				t.Fatal("a changed operation replay produced a handle", err)
			}
			again, err := other.confirmOfflineStockDispatchWithHandle(ctx, authority, permit, receipt)
			if err != nil || again != first {
				t.Fatal("exact retry was not the original", err)
			}
			after, err := s.LookupDispatch(ctx, permit.ReservationKey())
			if err != nil || before != after {
				t.Fatal("idempotent replay changed the existing dispatch", err)
			}
			check("confirmed", 1, 1, 1)
		},
	})
}

func TestNativeStockCreateConfirmationRefusesRetrofit(t *testing.T) {
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, ignoreStockCreateConfirmation, nativeJobRetirementFollowUp{
		outcome: "unknown",
		confirmOriginal: func(t *testing.T, s *SQLiteStore, authority StockProviderAuthority, permit DispatchPermit, receipt DispatchReceipt) {
			ctx := context.Background()
			unknown := receipt
			unknown.State = "unknown"
			if err := s.RecordDispatchOutcome(ctx, permit, unknown); err != nil {
				t.Fatal(err)
			}
			refuse := func() {
				t.Helper()
				if got, err := s.confirmOfflineStockDispatchWithHandle(ctx, authority, permit, receipt); !errors.Is(err, ErrStockCreateHandle) || got != (StockCreateHandleRecord{}) {
					t.Fatal("non-atomic history retrofitted to atomic acceptance", err)
				}
			}
			refuse()
			assertOfflineOriginalConfirmationRows(t, s, permit, "unknown", 0, 0, 0)
			// Ordinary confirmation retains its current semantics; it cannot
			// establish that this opt-in transaction ever issued a handle.
			if err := s.RecordDispatchOutcome(ctx, permit, receipt); err != nil {
				t.Fatal(err)
			}
			refuse()
			assertOfflineOriginalConfirmationRows(t, s, permit, "confirmed", 1, 0, 0)
			got, err := s.RecordStockCreateHandle(ctx, authority, permit)
			if err != nil || got.Handle.String() == "" {
				t.Fatal("existing offline history control failed", err)
			}
			refuse()
			assertOfflineOriginalConfirmationRows(t, s, permit, "confirmed", 1, 1, 0)
		},
	})
}

func ignoreStockCreateConfirmation(*testing.T, *SQLiteStore, StockProviderAuthority, DispatchPermit) {
}

func assertOfflineOriginalConfirmationRows(t *testing.T, s *SQLiteStore, permit DispatchPermit, state string, confirmed, handles, markers int) {
	t.Helper()
	var gotState string
	var gotConfirmed, gotHandles, gotIssue, gotMarkers, charged, releases int
	err := s.db.QueryRow(`SELECT state,
(SELECT COUNT(*) FROM audit WHERE kind='dispatch_confirmed' AND request_key=dispatches.reservation_key),
(SELECT COUNT(*) FROM offline_stock_create_handles WHERE permit_id=dispatches.permit_id),
(SELECT COUNT(*) FROM audit WHERE kind=? AND request_key=dispatches.permit_id),
(SELECT COUNT(*) FROM audit WHERE kind=? AND request_key=dispatches.permit_id),
(SELECT COUNT(*) FROM reservations WHERE request_key=dispatches.reservation_key),
(SELECT COUNT(*) FROM releases WHERE request_key=dispatches.reservation_key)
FROM dispatches WHERE permit_id=? AND reservation_key=?`, stockCreateHandleAudit, offlineStockConfirmationAudit, permit.ID(), permit.ReservationKey()).
		Scan(&gotState, &gotConfirmed, &gotHandles, &gotIssue, &gotMarkers, &charged, &releases)
	if err != nil || gotState != state || gotConfirmed != confirmed || gotHandles != handles || gotIssue != handles ||
		gotMarkers != markers || charged != 1 || releases != 0 {
		t.Fatalf("incorrect dispatch/handle/audit/charge: %s %d %d %d %d %d %d, %v", gotState, gotConfirmed, gotHandles, gotIssue, gotMarkers, charged, releases, err)
	}
}
