//go:build linux

package admission

import (
	"context"
	"database/sql"
)

const offlineStockConfirmationAudit = "offline_stock_dispatch_confirmed_with_handle"

// confirmOfflineStockDispatchWithHandle is the private qualification
// composition with an explicitly prepared offline ledger. It does not submit
// a provider operation, change runtime state, mint authority or expose an ID.
// The existing original CREATE/verified bootstrap/START checks still supply
// the identity; an accepted or ambiguous dispatch outcome is not sufficient.
func (s *SQLiteStore) confirmOfflineStockDispatchWithHandle(ctx context.Context, authority StockProviderAuthority, permit DispatchPermit, receipt DispatchReceipt) (StockCreateHandleRecord, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || s.RuntimeLineageBound() ||
		receipt.State != "confirmed" || !validDispatchOutcome(permit, receipt) {
		return StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	var out StockCreateHandleRecord
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		if requireOfflineBroker(tx) != nil {
			return ErrStockCreateHandle
		}
		current, id, err := dispatchRecord(tx, permit.key)
		if err != nil || id != permit.id {
			return ErrStockCreateHandle
		}
		var markers, boundMarkers int
		// The confirmation marker belongs to this handle's commit: exactly one
		// marker, recorded after the handle's audit row with the same commit
		// timestamp. The versioned identity receipt audit row may sit between
		// the handle audit row and the marker within that same commit.
		if err := tx.QueryRow(`SELECT COUNT(*),
COALESCE(SUM(CASE WHEN mark.sequence>initial.sequence AND mark.recorded_at=initial.recorded_at THEN 1 ELSE 0 END),0)
FROM audit AS mark
LEFT JOIN offline_stock_create_handles AS h ON h.permit_id=mark.request_key
LEFT JOIN audit AS initial ON initial.sequence=h.record_sequence
WHERE mark.kind=? AND mark.request_key=?`, offlineStockConfirmationAudit, permit.id).Scan(&markers, &boundMarkers); err != nil {
			return err
		}
		switch current.State {
		case "intent":
			var priorHandle bool
			if markers != 0 || tx.QueryRow("SELECT EXISTS(SELECT 1 FROM offline_stock_create_handles WHERE permit_id=?)", permit.id).Scan(&priorHandle) != nil || priorHandle {
				return ErrStockCreateHandle
			}
			if err := s.recordDispatchOutcomeTx(tx, permit, receipt); err != nil {
				return err
			}
			if err := s.recordOfflineStockCreateHandleTx(tx, authority, permit, false, &out); err != nil {
				return err
			}
			return sqliteAudit(tx, offlineStockConfirmationAudit, permit.id, out.RecordedAt)
		case "confirmed":
			// Do not retry a physical action or retrofit ordinary confirmed
			// history. The exact original handle must already be committed.
			if markers != 1 || boundMarkers != 1 || current.OperationID != receipt.OperationID || current.ResourceID != receipt.ResourceID {
				return ErrStockCreateHandle
			}
			return s.recordOfflineStockCreateHandleTx(tx, authority, permit, true, &out)
		default:
			return ErrStockCreateHandle
		}
	})
	if err != nil {
		return StockCreateHandleRecord{}, err
	}
	return out, nil
}
