//go:build linux

package admission

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
)

// NeutralStopProof is an in-process read of canonical, committed STOP evidence.
// It grants no mutation or release authority and is not a transport token.
type NeutralStopProof struct {
	evidence neutralCaptureExpectation
}

func (p NeutralStopProof) Facts() (envelopeDigest, parentClaimID string, receipt NativeRetirementReceipt, sequence int64, ok bool) {
	e := p.evidence
	return e.EnvelopeDigest, e.ParentClaimID, e.Settlement, e.settlementSeq, e.settlementSeq > 0
}

// ReadNeutralStopProof is a private-stack building block, not an HTTP route.
// Supply TLS state from the actual authenticated owner connection, never JSON.
// The only pending result is a known original STOP with no terminal receipt.
func (s *SQLiteStore) ReadNeutralStopProof(ctx context.Context, state *tls.ConnectionState, permit, claimID string) (NeutralStopProof, bool, error) {
	var out NeutralStopProof
	if s == nil || ctx == nil || ctx.Err() != nil || state == nil || len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return out, false, errNeutralPermit
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) != 0 && chain[0] == nil {
			return out, false, errNeutralPermit
		}
	}
	owner, err := AuthenticateNativeOwner(state)
	if err != nil {
		return out, false, errNeutralPermit
	}
	err = s.readTransaction(ctx, func(tx *sql.Tx) error {
		now := s.now().UTC()
		env, _, err := nativeEnvelopeRecord(tx, permit)
		if err != nil || now.Before(state.PeerCertificates[0].NotBefore) || !now.Before(owner.expires) {
			return errNeutralPermit
		}
		domain, err := nativeDomainRecord(tx, env.DomainBindingSequence)
		if err != nil || owner.leaf != domain.Spec.OwnerClientLeaf {
			return errNeutralPermit
		}
		_, ready, epoch, _, err := sqliteMetadata(tx)
		if err != nil || !ready || epoch != env.ReconciliationEpoch {
			return errNeutralPermit
		}
		if _, _, _, err := neutralLaunchRead(tx, permit); err != nil {
			return errNeutralPermit
		}
		stop, err := nativeRetirementClaimByStep(tx, permit, NativeRetireStop)
		if err != nil || stop.ID != claimID {
			return errNeutralPermit
		}
		var fenced bool
		if tx.QueryRow(`SELECT EXISTS(
 SELECT 1 FROM native_retirement_claims WHERE permit_id=? AND step='delete'
 UNION ALL SELECT 1 FROM audit WHERE kind='native_retirement_claimed' AND request_key=?
 UNION ALL SELECT 1 FROM native_retirement_receipts WHERE claim_id=? AND kind IN ('unknown','failed'))`, permit, permit+":"+NativeRetireDelete, claimID).Scan(&fenced) != nil || fenced {
			return errNeutralPermit
		}
		var terminal bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM native_retirement_receipts WHERE claim_id=? AND kind='succeeded')", claimID).Scan(&terminal) != nil {
			return errNeutralPermit
		}
		if !terminal {
			// An immutable audit witness without its row is not pending.
			var prior bool
			if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE kind='native_retirement_recorded' AND request_key IN (?,?,?))", claimID+":succeeded", claimID+":failed", claimID+":unknown").Scan(&prior) != nil || prior {
				return errNeutralPermit
			}
			return nil
		}
		e, _, err := neutralExpected(tx, permit)
		if err != nil || e.Stop.ID != claimID || e.Settlement.ObservedAt.After(now) {
			return errNeutralPermit
		}
		out.evidence = e
		return nil
	})
	if err != nil {
		return NeutralStopProof{}, false, errors.Join(errNeutralPermit, err)
	}
	return out, out.evidence.settlementSeq > 0, nil
}
