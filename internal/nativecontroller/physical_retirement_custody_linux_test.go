//go:build linux

package nativecontroller

import (
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestAcceptedMatchesSucceededDelete(t *testing.T) {
	claim := admission.NativeRetirementClaim{
		ID: "claim", PermitID: "permit", IntentDigest: "intent", RequestDigest: "request", Step: admission.NativeRetireDelete,
	}
	accepted := nativeidentity.RetirementOperationRecord{
		ClaimID: claim.ID, PermitID: claim.PermitID, IntentDigest: claim.IntentDigest, RequestDigest: claim.RequestDigest,
		DomainID: "domain", PolicyDigest: "policy", NativeName: "runner", ResourceID: "uuid",
		Dataset: "pool/runner", DatasetGUID: "42", Step: claim.Step, OperationID: "delete-op", Outcome: "accepted",
	}
	terminal := accepted
	terminal.Outcome = "succeeded"
	if !acceptedMatchesSucceededDelete(claim, accepted, terminal) {
		t.Fatal("accepted and succeeded receipts of the same exact operation did not match")
	}
	for _, tc := range []struct {
		name string
		edit func(*nativeidentity.RetirementOperationRecord)
	}{
		{"mismatched claim", func(r *nativeidentity.RetirementOperationRecord) { r.ClaimID = "other" }},
		{"mismatched operation", func(r *nativeidentity.RetirementOperationRecord) { r.OperationID = "other" }},
		{"mismatched storage birth", func(r *nativeidentity.RetirementOperationRecord) { r.DatasetGUID = "43" }},
		{"not accepted", func(r *nativeidentity.RetirementOperationRecord) { r.Outcome = "succeeded" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := accepted
			tc.edit(&r)
			if acceptedMatchesSucceededDelete(claim, r, terminal) {
				t.Fatal("invalid acceptance matched the terminal operation")
			}
		})
	}
	both := terminal
	both.IntentDigest = "mismatched"
	r := both
	r.Outcome = "accepted"
	if acceptedMatchesSucceededDelete(claim, r, both) {
		t.Fatal("agreement of both receipts cannot replace the writer's exact claim")
	}
}
