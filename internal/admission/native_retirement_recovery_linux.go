//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
)

// ClaimedNativeRetirementPhase is historical evidence for one already known
// original step claim. An empty Accepted or Terminal field means no matching
// saved receipt was found in this snapshot; it is never proof a request was
// not sent, permission to replay it, current physical absence, or release.
type ClaimedNativeRetirementPhase struct {
	Accepted NativeRetirementReceipt
	Terminal NativeRetirementReceipt
}

// LookupClaimedNativeRetirementPhase ties a known intent, claim, and all its
// accepted and terminal receipts together in one read-only ledger snapshot.
// Neither a missing claim nor a substituted original identity is accepted.
func (s *SQLiteStore) LookupClaimedNativeRetirementPhase(ctx context.Context, expectedIntent NativeRetirementIntent, expectedClaim NativeRetirementClaim) (ClaimedNativeRetirementPhase, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || expectedIntent.PermitID == "" ||
		expectedIntent.PermitID != expectedClaim.PermitID || !bindingFingerprint(expectedClaim.ID) ||
		(expectedClaim.Step != NativeRetireStop && expectedClaim.Step != NativeRetireDelete) {
		return ClaimedNativeRetirementPhase{}, ErrRetirementAuthority
	}
	_, wantedIntentHash, e := nativeJSON(expectedIntent)
	if e != nil || wantedIntentHash != expectedClaim.IntentDigest {
		return ClaimedNativeRetirementPhase{}, ErrRetirementAuthority
	}
	_, wantedClaimHash, e := nativeJSON(expectedClaim)
	if e != nil {
		return ClaimedNativeRetirementPhase{}, ErrRetirementAuthority
	}
	var out ClaimedNativeRetirementPhase
	e = s.readTransaction(ctx, func(tx *sql.Tx) error {
		_, intentHash, err := nativeRetirementIntent(tx, expectedIntent.PermitID)
		if err != nil || intentHash != wantedIntentHash {
			return ErrRetirementAuthority
		}
		claim, err := nativeRetirementClaimByStep(tx, expectedIntent.PermitID, expectedClaim.Step)
		if err != nil || claim.ID != expectedClaim.ID || claim.IntentDigest != intentHash {
			return ErrRetirementAuthority
		}
		_, gotClaimHash, err := nativeJSON(claim)
		if err != nil || gotClaimHash != wantedClaimHash {
			return ErrRetirementAuthority
		}
		for _, kind := range []string{"accepted", "succeeded", "failed", "unknown"} {
			receipt, err := nativeRetirementReceipt(tx, claim.ID, kind)
			if errors.Is(err, sql.ErrNoRows) {
				var audited bool
				if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit
 WHERE kind='native_retirement_recorded' AND request_key=?)`, claim.ID+":"+kind).Scan(&audited); err != nil || audited {
					return ErrRetirementAuthority
				}
				continue
			}
			if err != nil || receipt.Record.Outcome != kind || receipt.ObservedAt.IsZero() {
				return ErrRetirementAuthority
			}
			if kind == "accepted" {
				out.Accepted = receipt
			} else {
				if out.Terminal.Record.Outcome != "" {
					return ErrRetirementAuthority
				}
				out.Terminal = receipt
			}
		}
		return nil
	})
	if e != nil {
		return ClaimedNativeRetirementPhase{}, e
	}
	if ctx.Err() != nil {
		return ClaimedNativeRetirementPhase{}, ctx.Err()
	}
	return out, nil
}
