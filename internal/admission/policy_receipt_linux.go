//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// PolicyChangeReceipt records the exact approved action in the same transaction
// as its effects. Reading an old receipt does not authorize another change.
type PolicyChangeReceipt struct {
	Change         PolicyChange `json:"change"`
	ResultRevision string       `json:"result_revision"`
	RecordedAt     time.Time    `json:"recorded_at"`
}

func recordPolicyChangeReceipt(tx *sql.Tx, change PolicyChange, after string, at time.Time) error {
	if change.RequestID == "" {
		return nil
	}
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS admin_policy_change_receipts (
		request_id TEXT PRIMARY KEY NOT NULL, receipt BLOB NOT NULL) STRICT`); err != nil {
		return err
	}
	receipt, err := json.Marshal(PolicyChangeReceipt{Change: change, ResultRevision: after, RecordedAt: at.UTC()})
	if err != nil {
		return err
	}
	result, err := tx.Exec("INSERT INTO admin_policy_change_receipts VALUES (?,?) ON CONFLICT(request_id) DO NOTHING", change.RequestID, receipt)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrPolicyConflict
	}
	return nil
}

func (s *SQLiteStore) ReadPolicyChangeReceipt(ctx context.Context, id string) (PolicyChangeReceipt, error) {
	var receipt PolicyChangeReceipt
	if !ValidOnboardingRequestID(id) {
		return receipt, ErrDenied
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='admin_policy_change_receipts')").Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrDenied
		}
		var raw []byte
		if err := tx.QueryRow("SELECT receipt FROM admin_policy_change_receipts WHERE request_id=?", id).Scan(&raw); errors.Is(err, sql.ErrNoRows) {
			return ErrDenied
		} else if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &receipt); err != nil {
			return err
		}
		if receipt.Change.RequestID != id || !bindingFingerprint(receipt.ResultRevision) || receipt.RecordedAt.IsZero() {
			return ErrConflict
		}
		return nil
	})
	return receipt, err
}
