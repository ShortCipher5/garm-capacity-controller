//go:build linux

package main

import (
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestMatchesAnchoredRetirementAcceptance(t *testing.T) {
	original := nativeidentity.PhysicalIdentityRecord{
		PermitID: "permit", DomainID: "domain", PolicyDigest: "policy", NativeName: "fixture",
		ResourceID: "resource", Dataset: "fixture/root", DatasetGUID: "42",
		CreateOperationID: "create-op", StartOperationID: "start-op",
	}
	claim := admission.NativeRetirementClaim{
		ID: "claim", PermitID: original.PermitID, IntentDigest: "intent", Step: "delete", RequestDigest: "request",
	}
	r := writeranchor.RetirementHistoricalReceipt{
		Spent:              writeranchor.Head{Epoch: 2},
		AcceptancePrevious: writeranchor.Head{Epoch: 5},
		AcceptanceHead:     writeranchor.Head{Epoch: 6},
		Operation: nativeidentity.RetirementOperationRecord{
			ClaimID: claim.ID, PermitID: claim.PermitID, IntentDigest: claim.IntentDigest, RequestDigest: claim.RequestDigest,
			DomainID: original.DomainID, PolicyDigest: original.PolicyDigest, NativeName: original.NativeName,
			ResourceID: original.ResourceID, Dataset: original.Dataset, DatasetGUID: original.DatasetGUID,
			Step: "delete", Outcome: "accepted", OperationID: "delete-op",
		},
	}
	// Fixtures represent the already authenticated output of Lookup: this test
	// checks ledger matching, not the validity of fabricated head numbers.
	if !matchesAnchoredRetirementAcceptance(r, original, claim) {
		t.Fatal("exact operation refused solely because other operations intervened")
	}
	for _, tc := range []struct {
		name string
		edit func(*nativeidentity.RetirementOperationRecord)
	}{
		{"another claim", func(op *nativeidentity.RetirementOperationRecord) { op.ClaimID = "other" }},
		{"another permit", func(op *nativeidentity.RetirementOperationRecord) { op.PermitID = "other" }},
		{"another request", func(op *nativeidentity.RetirementOperationRecord) { op.RequestDigest = "other" }},
		{"another dataset", func(op *nativeidentity.RetirementOperationRecord) { op.DatasetGUID = "64" }},
		{"reused start operation", func(op *nativeidentity.RetirementOperationRecord) { op.OperationID = original.StartOperationID }},
		{"not accepted", func(op *nativeidentity.RetirementOperationRecord) { op.Outcome = "unknown" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receipt := r
			tc.edit(&receipt.Operation)
			if matchesAnchoredRetirementAcceptance(receipt, original, claim) {
				t.Fatal("mismatched operation accepted")
			}
		})
	}
}
