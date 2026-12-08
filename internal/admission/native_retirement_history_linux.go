//go:build linux

package admission

import (
	"context"
	"database/sql"
)

// LookupNativeRetirementHistory returns the exact original terminal DELETE
// from one read snapshot after validating the job and both native phases.
// The record can support historical diagnostics. It carries no physical
// retirement authority.
func (s *SQLiteStore) LookupNativeRetirementHistory(ctx context.Context, permit, requestKey string) (NativeRetirementReceipt, error) {
	if s == nil || ctx == nil || !bindingFingerprint(requestKey) || len(permit) != 32 {
		return NativeRetirementReceipt{}, ErrRetirementAuthority
	}
	var deleted NativeRetirementReceipt
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		intent, _, err := nativeRetirementIntent(tx, permit)
		if err != nil || intent.RequestKey != requestKey {
			return ErrRetirementAuthority
		}
		if _, err := nativeJobRecord(tx, permit, "completed"); err != nil {
			return err
		}
		for _, name := range []string{NativeRetireStop, NativeRetireDelete} {
			claim, err := nativeRetirementClaimByStep(tx, permit, name)
			if err != nil {
				return err
			}
			receipt, err := nativeRetirementReceipt(tx, claim.ID, "succeeded")
			if err != nil {
				return err
			}
			if name == NativeRetireDelete {
				deleted = receipt
			}
		}
		// Commit sequence establishes order even when observed timestamps tie.
		var ordered int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM native_job_observations j
		JOIN native_retirement_intents i ON i.permit_id=j.permit_id
		JOIN native_retirement_claims s ON s.permit_id=i.permit_id AND s.step='stop'
		JOIN native_retirement_receipts sa ON sa.claim_id=s.claim_id AND sa.kind='accepted'
		JOIN native_retirement_receipts st ON st.claim_id=s.claim_id AND st.kind='succeeded'
		JOIN native_retirement_claims d ON d.permit_id=i.permit_id AND d.step='delete'
		JOIN native_retirement_receipts da ON da.claim_id=d.claim_id AND da.kind='accepted'
		JOIN native_retirement_receipts dt ON dt.claim_id=d.claim_id AND dt.kind='succeeded'
		WHERE j.permit_id=? AND j.state='completed' AND j.record_sequence<i.record_sequence
		AND i.record_sequence<s.record_sequence AND s.record_sequence<sa.record_sequence
		AND sa.record_sequence<st.record_sequence AND st.record_sequence<d.record_sequence
		AND d.record_sequence<da.record_sequence AND da.record_sequence<dt.record_sequence`, permit).Scan(&ordered); err != nil {
			return err
		}
		if ordered != 1 {
			return ErrRetirementAuthority
		}
		return nil
	})
	if err != nil {
		return NativeRetirementReceipt{}, err
	}
	return deleted, nil
}
