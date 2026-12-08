//go:build linux

package nativecontrol

import (
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestRetainedOriginalForDeleteRequiresSameOwnerHeldNamespace(t *testing.T) {
	step := &ownerRetirementStep{}
	for _, owner := range []*ownerExecution{
		nil,
		{},
		{retirement: &ownerRetirement{}},
		{retirement: &ownerRetirement{deleted: step}},
	} {
		if got, ok := owner.retainedOriginalForDelete(step, nativeapi.RetirementEvidence{}); ok || got != (nativeidentity.IdentityRecord{}) {
			t.Fatal("owner without both retained namespace observations furnished a result")
		}
	}
}

func TestRetainedOriginalDeleteLinkRequiresExactSubject(t *testing.T) {
	original := nativeidentity.IdentityRecord{
		PermitID: "permit-one", EnvelopeDigest: strings.Repeat("1", 64), ParentClaimID: strings.Repeat("2", 64),
		DomainID: strings.Repeat("3", 64), PolicyDigest: strings.Repeat("4", 64), NativeName: "runner-one",
		CreateStepClaimID: strings.Repeat("5", 64), StartStepClaimID: strings.Repeat("6", 64),
		CreateOperationID: "11111111-1111-4111-8111-111111111111", StartOperationID: "22222222-2222-4222-8222-222222222222",
		ResourceID: "33333333-3333-4333-8333-333333333333", Generation: "44444444-4444-4444-8444-444444444444", DatasetGUID: "5",
	}
	deleted := nativeidentity.RetirementOperationRecord{
		PermitID: original.PermitID, DomainID: original.DomainID, PolicyDigest: original.PolicyDigest,
		NativeName: original.NativeName, ResourceID: original.ResourceID, DatasetGUID: original.DatasetGUID,
		Step: "delete", Outcome: "succeeded",
	}
	if !originalMatchesRetiredDelete(original, original.Generation, deleted) {
		t.Fatal("exact original CREATE/START identity did not match the completed DELETE subject")
	}
	if originalMatchesRetiredDelete(original, "55555555-5555-4555-8555-555555555555", deleted) {
		t.Fatal("same UUID with a changed held generation matched")
	}
	for _, edit := range []func(*nativeidentity.RetirementOperationRecord){
		func(d *nativeidentity.RetirementOperationRecord) { d.PermitID += "-other" },
		func(d *nativeidentity.RetirementOperationRecord) { d.DomainID = strings.Repeat("7", 64) },
		func(d *nativeidentity.RetirementOperationRecord) { d.PolicyDigest = strings.Repeat("8", 64) },
		func(d *nativeidentity.RetirementOperationRecord) { d.NativeName += "-other" },
		func(d *nativeidentity.RetirementOperationRecord) { d.ResourceID = original.CreateOperationID },
		func(d *nativeidentity.RetirementOperationRecord) { d.DatasetGUID += "1" },
		func(d *nativeidentity.RetirementOperationRecord) { d.Step = "stop" },
		func(d *nativeidentity.RetirementOperationRecord) { d.Outcome = "unknown" },
	} {
		copy := deleted
		edit(&copy)
		if originalMatchesRetiredDelete(original, original.Generation, copy) {
			t.Fatal("unrelated or incomplete retirement matched", copy)
		}
	}
}
