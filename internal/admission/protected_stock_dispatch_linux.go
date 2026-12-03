//go:build linux

package admission

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// preparedOfflineStockDispatch is checked in the same transaction that would
// claim dispatch, before the callback can submit anything. A runtime,
// restored/archive or partially prepared ledger is not a qualification ledger.
// It does not create or migrate storage.
func preparedOfflineStockDispatch(tx *sql.Tx) bool {
	if requireOfflineBroker(tx) != nil {
		return false
	}
	var objects int
	// Automatic indexes for the exact table constraints have NULL SQL.
	// Any additional user-defined object on this table changes the catalog.
	if err := tx.QueryRow(`SELECT COUNT(*) FROM main.sqlite_schema
WHERE tbl_name='offline_stock_create_handles' AND (type!='index' OR sql IS NOT NULL)`).Scan(&objects); err != nil || objects != 3 {
		return false
	}
	stmts := strings.Split(strings.TrimSuffix(strings.TrimSpace(sqliteOfflineStockCreateHandleSchema), ";"), ";\nCREATE TRIGGER ")
	if len(stmts) != 3 {
		return false
	}
	for i, name := range []string{"offline_stock_create_handles", "offline_stock_create_handle_immutable", "offline_stock_create_handle_permanent"} {
		kind, want := "table", stmts[i]
		if i != 0 {
			kind, want = "trigger", "CREATE TRIGGER "+want
		}
		var got string
		if err := tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE type=? AND name=? AND tbl_name='offline_stock_create_handles'", kind, name).Scan(&got); err != nil || got != want {
			return false
		}
	}
	return true
}

// executeOfflineProtectedStockDispatch connects the original one-shot stock
// dispatch and protected callback to its atomic offline confirmation. The
// caller must have explicitly prepared the offline handle journal. No stock
// wire response, installed writer admission, or replay path is registered.
func (s *SQLiteStore) executeOfflineProtectedStockDispatch(ctx context.Context, plan ExecutionPlan, binding HostBinding, authority StockProviderAuthority, commandDigest string, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) (StockCreateHandleRecord, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || s.RuntimeLineageBound() {
		return StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	origin := stockProviderOrigin{Authority: authority, CommandDigest: commandDigest}
	if !validStockOrigin(origin, PlacementRequest{Execution: plan.Execution, Pool: plan.Request.Pool}) {
		return StockCreateHandleRecord{}, ErrStockProviderOrigin
	}
	if !validHostBinding(binding) || binding.Sequence <= 0 || binding.Host != plan.Request.Host || plan.HostBindingSequence != binding.Sequence {
		return StockCreateHandleRecord{}, ErrHostBinding
	}
	var handle StockCreateHandleRecord
	if _, err := s.executeDispatchMode(ctx, plan.Request, &binding, &plan, nil, &origin, execute, &handle); err != nil {
		return StockCreateHandleRecord{}, err
	}
	return handle, nil
}
