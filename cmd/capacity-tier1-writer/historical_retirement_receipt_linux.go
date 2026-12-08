//go:build linux

package main

import (
	"context"
	"errors"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

var errHistoricalRetirementMismatch = errors.New("historical retirement does not match the writer's original DELETE claim")

// readOriginalRetirementAcceptance queries the separately enrolled, pinned
// receipt reader, never the executing owner. original and claim must come
// from verified immutable records in the canonical writer ledger. The reader
// verifies both transition commitments against the independently anchored
// committed history; a caller-provided receipt/epoch cannot replace it.
// The result proves accepted DELETE only; it grants no release authority.
func readOriginalRetirementAcceptance(ctx context.Context, reader *writeranchor.RetirementReceiptReader, original nativeidentity.PhysicalIdentityRecord, claim admission.NativeRetirementClaim) (writeranchor.RetirementHistoricalReceipt, error) {
	if ctx == nil || reader == nil || claim.Step != "delete" || claim.PermitID != original.PermitID ||
		!isHex32(claim.IntentDigest) || !isHex32(claim.RequestDigest) {
		return writeranchor.RetirementHistoricalReceipt{}, errHistoricalRetirementMismatch
	}
	id, err := nativecontrol.DeriveRetirementLookupIdentity(original, claim.ID)
	if err != nil {
		return writeranchor.RetirementHistoricalReceipt{}, errHistoricalRetirementMismatch
	}
	receipt, err := reader.Lookup(ctx, id)
	if err != nil {
		return writeranchor.RetirementHistoricalReceipt{}, err
	}
	if !matchesAnchoredRetirementAcceptance(receipt, original, claim) {
		return writeranchor.RetirementHistoricalReceipt{}, errHistoricalRetirementMismatch
	}
	return receipt, nil
}

// matchesAnchoredRetirementAcceptance is only a ledger-coordinate comparison
// after authenticated Lookup. An interleaved chain is allowed: the first and
// last transitions are each verified by Lookup, even if other operations lie
// between them. This helper alone does not verify ancestry.
func matchesAnchoredRetirementAcceptance(receipt writeranchor.RetirementHistoricalReceipt, original nativeidentity.PhysicalIdentityRecord, claim admission.NativeRetirementClaim) bool {
	op := receipt.Operation
	return claim.Step == "delete" && op.Step == claim.Step && op.Outcome == "accepted" &&
		op.ClaimID == claim.ID && op.PermitID == original.PermitID && op.PermitID == claim.PermitID &&
		op.IntentDigest == claim.IntentDigest && op.RequestDigest == claim.RequestDigest &&
		op.DomainID == original.DomainID && op.PolicyDigest == original.PolicyDigest &&
		op.NativeName == original.NativeName && op.ResourceID == original.ResourceID &&
		op.Dataset == original.Dataset && op.DatasetGUID == original.DatasetGUID &&
		op.OperationID != "" && op.OperationID != original.CreateOperationID && op.OperationID != original.StartOperationID
}
