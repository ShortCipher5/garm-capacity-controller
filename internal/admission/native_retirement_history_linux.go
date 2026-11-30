//go:build linux

package admission

import (
	"context"
	"database/sql"
)

// NativeRetirementHistory is a historical correlation only. It says nothing
// about current guest processes, surviving storage, assignment closure or
// independent writer fencing. It cannot be passed to ReleaseRetiredSlot.
type NativeRetirementHistory struct {
	digest  string
	deleted NativeRetirementReceipt
}

// Digest identifies the exact durable observations, not a fresh permission.
func (h NativeRetirementHistory) Digest() string { return h.digest }

// DeleteReceipt identifies the immutable terminal record for the existing retained-
// observations reader. It is not a new claim or current absence evidence.
func (h NativeRetirementHistory) DeleteReceipt() NativeRetirementReceipt { return h.deleted }

// LookupNativeRetirementHistory requires the caller's original hold and
// permit together. No input from GARM's current inventory, operator flags,
// name lookups or synthetic DELETE acknowledgements is accepted.
func (s *SQLiteStore) LookupNativeRetirementHistory(ctx context.Context, permit, requestKey string) (NativeRetirementHistory, error) {
	if s == nil || ctx == nil || !bindingFingerprint(requestKey) || len(permit) != 32 {
		return NativeRetirementHistory{}, ErrRetirementAuthority
	}
	var history NativeRetirementHistory
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		history, err = nativeRetirementHistory(tx, permit, requestKey)
		return err
	})
	if err != nil {
		return NativeRetirementHistory{}, err
	}
	return history, nil
}

func nativeRetirementHistory(tx *sql.Tx, permit, requestKey string) (NativeRetirementHistory, error) {
	intent, ih, err := nativeRetirementIntent(tx, permit)
	if err != nil || intent.RequestKey != requestKey {
		return NativeRetirementHistory{}, ErrRetirementAuthority
	}
	job, err := nativeJobRecord(tx, permit, "completed")
	if err != nil {
		return NativeRetirementHistory{}, err
	}
	type step struct {
		Accepted NativeRetirementReceipt
		Terminal NativeRetirementReceipt
	}
	var chain [2]step
	for i, name := range []string{NativeRetireStop, NativeRetireDelete} {
		c, err := nativeRetirementClaimByStep(tx, permit, name)
		if err != nil {
			return NativeRetirementHistory{}, err
		}
		chain[i].Accepted, err = nativeRetirementReceipt(tx, c.ID, "accepted")
		if err != nil {
			return NativeRetirementHistory{}, err
		}
		chain[i].Terminal, err = nativeRetirementReceipt(tx, c.ID, "succeeded")
		if err != nil {
			return NativeRetirementHistory{}, err
		}
	}

	// Sequences prove commit order even when observations have equal wall
	// clocks. They are read from the same SQLite snapshot as the validated
	// records above; no caller-supplied timestamp can establish this order.
	var ordered int
	err = tx.QueryRow(`SELECT count(*) FROM native_job_observations j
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
		AND d.record_sequence<da.record_sequence AND da.record_sequence<dt.record_sequence`, permit).Scan(&ordered)
	if err != nil {
		return NativeRetirementHistory{}, err
	}
	if ordered != 1 {
		return NativeRetirementHistory{}, ErrRetirementAuthority
	}
	_, digest, err := nativeJSON(struct {
		Version, IntentDigest string
		Job                   NativeJobRecord
		Operations            [2]step
	}{"native-retirement-history/v1", ih, job, chain})
	if err != nil {
		return NativeRetirementHistory{}, err
	}
	return NativeRetirementHistory{digest: digest, deleted: chain[1].Terminal}, nil
}
