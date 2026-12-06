//go:build linux

package main

import (
	"errors"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

var errRetirementReceiptMismatch = errors.New("installed Tier 1 retirement receipt does not match expected original execution")

// retirementReceiptExpectation takes the full original physical record from
// authoritative CREATE/START evidence and the exact accepted DELETE record
// from the expected claim. The three heads must be independently authenticated
// for those same records and lineage before calling the verifier, never
// copied from the receipt under comparison.
type retirementReceiptExpectation struct {
	Original nativeidentity.PhysicalIdentityRecord
	Accepted nativeidentity.RetirementOperationRecord
	Prior    writeranchor.Head
	Spent    writeranchor.Head
	Recorded writeranchor.Head
}

// verifyRetirementReceipt verifies equality and chronology only. It does not
// perform the independent custody read, prove physical absence, or release a
// reservation. An accepted operation is not a completed retirement.
func verifyRetirementReceipt(receipt nativecontrol.AcceptedRetirementSpend, expected retirementReceiptExpectation) error {
	op := expected.Accepted
	if op.Step != "delete" || op.Outcome != "accepted" || op.PermitID != expected.Original.PermitID ||
		op.DomainID != expected.Original.DomainID || op.PolicyDigest != expected.Original.PolicyDigest ||
		op.NativeName != expected.Original.NativeName || op.ResourceID != expected.Original.ResourceID ||
		op.Dataset != expected.Original.Dataset || op.DatasetGUID != expected.Original.DatasetGUID ||
		op.OperationID == "" || len(op.OperationID) > 128 || !isHex32(op.ClaimID) || !isHex32(op.IntentDigest) || !isHex32(op.RequestDigest) ||
		receipt.Operation != op {
		return errRetirementReceiptMismatch
	}
	checkpoint := func(h writeranchor.Head) bool {
		return h.Epoch != 0 && h.Epoch <= 1<<53-1 && isHex32(h.CheckpointSHA256) &&
			h.CheckpointSHA256 != strings.Repeat("0", 64)
	}
	if !checkpoint(expected.Prior) || !checkpoint(expected.Spent) || !checkpoint(expected.Recorded) ||
		expected.Spent.Epoch != expected.Prior.Epoch+1 || expected.Recorded.Epoch != expected.Spent.Epoch+1 ||
		expected.Prior.CheckpointSHA256 == expected.Spent.CheckpointSHA256 ||
		expected.Spent.CheckpointSHA256 == expected.Recorded.CheckpointSHA256 ||
		expected.Prior.CheckpointSHA256 == expected.Recorded.CheckpointSHA256 ||
		receipt.Checkpoint != expected.Spent || receipt.AcceptanceCheckpoint != expected.Recorded {
		return errRetirementReceiptMismatch
	}
	spend, err := nativecontrol.DeriveRetirementSpend(expected.Original, expected.Prior)
	if err != nil || receipt.Spend != spend {
		return errRetirementReceiptMismatch
	}
	return nil
}
