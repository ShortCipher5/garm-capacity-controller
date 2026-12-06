//go:build linux

package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestVerifyRetirementReceipt(t *testing.T) {
	d := func(s string) string { return strings.Repeat(s, 64) }
	original := nativeidentity.PhysicalIdentityRecord{
		PermitID: d("1"), EnvelopeDigest: d("2"), ParentClaimID: d("3"),
		DomainID: d("4"), PolicyDigest: d("5"), OwnerIncarnation: d("6"), OwnerScopeSHA256: d("7"),
		NativeName: "runner-fixture", CreateStepClaimID: d("8"), StartStepClaimID: d("9"),
		CreateOperationID: "11111111-1111-4111-8111-111111111111",
		StartOperationID: "22222222-2222-4222-8222-222222222222",
		ResourceID: "33333333-3333-4333-8333-333333333333",
		Generation: "44444444-4444-4444-8444-444444444444",
		StorageBackend: "zfs", Dataset: "fixture/runner", DatasetGUID: "12",
		PIDNamespaceInode: 21, CgroupInode: 22,
	}
	accept := nativeidentity.RetirementOperationRecord{
		PermitID: original.PermitID, ClaimID: d("a"), IntentDigest: d("b"), RequestDigest: d("c"),
		DomainID: original.DomainID, PolicyDigest: original.PolicyDigest, NativeName: original.NativeName,
		ResourceID: original.ResourceID, Dataset: original.Dataset, DatasetGUID: original.DatasetGUID,
		Step: "delete", Outcome: "accepted", OperationID: "55555555-5555-4555-8555-555555555555",
	}
	pin := retirementReceiptExpectation{
		Original: original, Accepted: accept,
		Prior: writeranchor.Head{Epoch: 11, CheckpointSHA256: d("d")},
		Spent: writeranchor.Head{Epoch: 12, CheckpointSHA256: d("e")},
		Recorded: writeranchor.Head{Epoch: 13, CheckpointSHA256: d("f")},
	}
	spend, err := nativecontrol.DeriveRetirementSpend(original, pin.Prior)
	if err != nil {
		t.Fatalf("derive fixture spend: %v", err)
	}
	receipt := nativecontrol.AcceptedRetirementSpend{
		Spend: spend, Operation: accept, Checkpoint: pin.Spent, AcceptanceCheckpoint: pin.Recorded,
	}
	if err := verifyRetirementReceipt(receipt, pin); err != nil {
		t.Fatalf("exact receipt refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*nativecontrol.AcceptedRetirementSpend, *retirementReceiptExpectation)
	}{
		{"different claim", func(r *nativecontrol.AcceptedRetirementSpend, _ *retirementReceiptExpectation) { r.Operation.ClaimID = d("b") }},
		{"different allocation", func(r *nativecontrol.AcceptedRetirementSpend, _ *retirementReceiptExpectation) { r.Spend.Allocation = d("b") }},
		{"different owner generation", func(r *nativecontrol.AcceptedRetirementSpend, _ *retirementReceiptExpectation) { r.Spend.Generation = d("b") }},
		{"different anchored spend", func(r *nativecontrol.AcceptedRetirementSpend, _ *retirementReceiptExpectation) { r.Checkpoint.CheckpointSHA256 = d("1") }},
		{"different anchored acceptance", func(r *nativecontrol.AcceptedRetirementSpend, _ *retirementReceiptExpectation) { r.AcceptanceCheckpoint.CheckpointSHA256 = d("1") }},
		{"operation not bound to original", func(r *nativecontrol.AcceptedRetirementSpend, p *retirementReceiptExpectation) {
			p.Accepted.DatasetGUID = "47"
			r.Operation = p.Accepted
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, p := receipt, pin
			tc.edit(&r, &p)
			if err := verifyRetirementReceipt(r, p); !errors.Is(err, errRetirementReceiptMismatch) {
				t.Fatalf("expected mismatch, got %v", err)
			}
		})
	}
}
