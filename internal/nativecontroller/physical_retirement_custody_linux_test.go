//go:build linux

package nativecontroller

import (
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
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

func TestFreezeRetirementArmedRequiresExactOwnerScopeAndDistinctKeys(t *testing.T) {
	pin := func(v string) string { return strings.Repeat(v, 64) }
	owner := nativeidentity.Configuration{ExpectedOwnerEpoch: pin("1"), ExpectedOwnerScope: pin("2")}
	expected := nativecontrol.RetirementArmedExpectation{
		Binding:         writeranchor.Binding{Authority: pin("3"), Scope: pin("2"), Lineage: pin("4")},
		OwnerSPKISHA256: pin("5"), CustodianSPKISHA256: pin("6"), CustodianEndpoint: "https://127.0.0.1:9931",
	}
	if got, err := freezeRetirementArmed(owner, nil); got != nil || err != nil {
		t.Fatalf("offline configuration: %v %v", got, err)
	}
	for _, bad := range []nativecontrol.RetirementArmedExpectation{
		{},
		{Binding: writeranchor.Binding{Authority: pin("3"), Scope: pin("7"), Lineage: pin("4")}, OwnerSPKISHA256: pin("5"), CustodianSPKISHA256: pin("6"), CustodianEndpoint: expected.CustodianEndpoint},
		{Binding: expected.Binding, OwnerSPKISHA256: pin("5"), CustodianSPKISHA256: pin("5"), CustodianEndpoint: expected.CustodianEndpoint},
	} {
		if got, err := freezeRetirementArmed(owner, &bad); got != nil || err != ErrConfiguration {
			t.Fatalf("invalid installed pins accepted: %v %v", got, err)
		}
	}
	frozen, err := freezeRetirementArmed(owner, &expected)
	if err != nil {
		t.Fatal(err)
	}
	expected.Binding.Scope = pin("7")
	if frozen.Binding.Scope != owner.ExpectedOwnerScope {
		t.Fatal("caller changed a frozen owner arming expectation")
	}
}
