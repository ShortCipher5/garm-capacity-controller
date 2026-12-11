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
		intent, intentDigest, err := nativeRetirementIntent(tx, permit)
		if err != nil || intent.RequestKey != requestKey {
			return ErrRetirementAuthority
		}
		deleted, err = validatedRetirementHistory(ctx, tx, intent, intentDigest)
		return err
	})
	if err != nil {
		return NativeRetirementReceipt{}, err
	}
	return deleted, nil
}

// validatedRetirementHistory verifies the entire ordered STOP/DELETE chain for
// an intent already validated in this transaction. Both the read-only
// diagnostics and atomic release use this same canonical evidence.
func validatedRetirementHistory(ctx context.Context, tx *sql.Tx, intent NativeRetirementIntent, intentDigest string) (NativeRetirementReceipt, error) {
	if _, err := nativeJobRecord(tx, intent.PermitID, "completed"); err != nil {
		return NativeRetirementReceipt{}, err
	}
	// The intent recursively verifies the original allocation and job. All
	// four receipts share it and its domain within this read transaction.
	// Validate each phase once in order, including the STOP predecessor
	// of DELETE, so repeated provenance reads do not consume the live
	// owner's evidence window.
	env, _, err := nativeEnvelopeRecord(tx, intent.PermitID)
	if err != nil {
		return NativeRetirementReceipt{}, err
	}
	binding, err := nativeDomainRecord(tx, env.DomainBindingSequence)
	if err != nil {
		return NativeRetirementReceipt{}, err
	}
	var prior NativeRetirementReceipt
	for _, step := range []string{NativeRetireStop, NativeRetireDelete} {
		var id string
		if err := tx.QueryRowContext(ctx, "SELECT claim_id FROM native_retirement_claims WHERE permit_id=? AND step=?", intent.PermitID, step).Scan(&id); err != nil {
			return NativeRetirementReceipt{}, err
		}
		claim, err := nativeRetirementClaimRow(tx, id)
		if err != nil {
			return NativeRetirementReceipt{}, err
		}
		if claim.Step != step || validateRetirementClaimIntent(claim, intent, intentDigest) != nil || step == NativeRetireDelete && claim.ClaimedAt.Before(prior.ObservedAt) {
			return NativeRetirementReceipt{}, ErrRetirementAuthority
		}
		row, err := nativeRetirementReceiptRow(tx, claim.ID, "succeeded")
		if err != nil {
			return NativeRetirementReceipt{}, err
		}
		prior, err = validateNativeRetirementReceipt(tx, row, claim, intent, binding, "succeeded")
		if err != nil {
			return NativeRetirementReceipt{}, err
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
		AND d.record_sequence<da.record_sequence AND da.record_sequence<dt.record_sequence`, intent.PermitID).Scan(&ordered); err != nil {
		return NativeRetirementReceipt{}, err
	}
	if ordered != 1 {
		return NativeRetirementReceipt{}, ErrRetirementAuthority
	}
	return prior, nil
}
