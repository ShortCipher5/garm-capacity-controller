//go:build linux

package admission

import (
	"context"
	"errors"
	"testing"
)

func TestOfflineProtectedStockDispatchCommitsOriginalBeforeResponse(t *testing.T) {
	for _, mode := range []string{"success", "caller-gone", "commit-failed", "journal-drift"} {
		t.Run(mode, func(t *testing.T) {
			nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, nil, nativeJobRetirementFollowUp{
				dispatchOriginalOnly: func(t *testing.T, s *SQLiteStore, plan ExecutionPlan, host HostBinding,
					authority StockProviderAuthority, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					var permit DispatchPermit
					var immutableSQL string
					calls := 0
					run := func(ctx context.Context, p DispatchPermit) (DispatchReceipt, error) {
						calls++
						permit = p
						result, err := execute(ctx, p)
						if mode == "caller-gone" {
							cancel()
						}
						if mode == "journal-drift" {
							if err != nil || result.State != "confirmed" || result.OperationID != nativeStartOp {
								t.Fatalf("fixture did not observe successful original START before drift: %+v %v", result, err)
							}
							if _, err := s.db.Exec("DROP TRIGGER offline_stock_create_handle_immutable"); err != nil {
								t.Fatal(err)
							}
						}
						return result, err
					}
					attempt := func(ctx context.Context) (StockCreateHandleRecord, error) {
						return s.executeOfflineProtectedStockDispatch(ctx, plan, host, authority, stockDigest(), run)
					}
					if empty, err := attempt(ctx); !errors.Is(err, ErrStockCreateHandle) || empty.Handle.String() != "" || calls != 0 {
						t.Fatalf("unprepared journal claimed or dispatched: %+v %v, calls=%d", empty, err, calls)
					}
					if err := s.prepareOfflineStockCreateHandleJournal(ctx); err != nil {
						t.Fatal(err)
					}
					if mode == "journal-drift" {
						if err := s.db.QueryRow("SELECT sql FROM main.sqlite_schema WHERE name='offline_stock_create_handle_immutable'").Scan(&immutableSQL); err != nil {
							t.Fatal(err)
						}
					}
					if mode == "commit-failed" {
						if _, err := s.db.Exec(`CREATE TRIGGER fail_protected_stock_publish BEFORE INSERT ON audit
WHEN NEW.kind='offline_stock_dispatch_confirmed_with_handle' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
							t.Fatal(err)
						}
					}
					created, err := attempt(ctx)
					if calls != 1 {
						t.Fatalf("expected one protected callback, got %d", calls)
					}
					switch mode {
					case "success":
						if err != nil || created.PermitID != permit.ID() || created.Handle.String() == "" {
							t.Fatalf("missing exact first result: %+v %v", created, err)
						}
						prior, err := s.LookupStockCreateHandle(t.Context(), authority, created.Handle)
						if err != nil || prior != created {
							t.Fatalf("response did not have its exact durable handle: %+v %v", prior, err)
						}
						assertOfflineOriginalConfirmationRows(t, s, permit, "confirmed", 1, 1, 1)
					case "caller-gone":
						if !errors.Is(err, ErrDispatchUnknown) || created.Handle.String() != "" {
							t.Fatalf("a canceled caller received a first result: %+v %v", created, err)
						}
						assertOfflineOriginalConfirmationRows(t, s, permit, "confirmed", 1, 1, 1)
					case "commit-failed", "journal-drift":
						if !errors.Is(err, ErrDispatchUnknown) || created.Handle.String() != "" {
							t.Fatalf("uncommitted result escaped: %+v %v", created, err)
						}
						assertOfflineOriginalConfirmationRows(t, s, permit, "intent", 0, 0, 0)
					}
					if mode == "journal-drift" {
						// Repairing the disposable catalog never authorizes a
						// second callback for the already charged original.
						if _, err := s.db.Exec(immutableSQL); err != nil {
							t.Fatal(err)
						}
					}
					if repeat, err := attempt(t.Context()); !errors.Is(err, ErrDispatchClaimed) || repeat.Handle.String() != "" || calls != 1 {
						t.Fatalf("an original claim replayed the callback or result: %+v %v, calls=%d", repeat, err, calls)
					}
					if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
						t.Fatal("first result or replay changed the retained charge")
					}
				},
			})
		})
	}
}
