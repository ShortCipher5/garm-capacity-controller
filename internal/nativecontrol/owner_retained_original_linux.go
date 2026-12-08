//go:build linux

package nativecontrol

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// retainedOriginalForDelete provides all extra inputs needed by a future
// read-only original diagnostic. Both observations must be of the namespace
// still held by this exact owner: one captured before the DELETE claim, one
// after terminal DELETE. The caller must hold x.mu. Neither a name-absence
// reply nor reconstruction from an old operation can replace these facts.
func (x *ownerExecution) retainedOriginalForDelete(step *ownerRetirementStep, evidence nativeapi.RetirementEvidence) (nativeidentity.IdentityRecord, bool) {
	if x == nil || x.retirement == nil || step == nil || step != x.retirement.deleted ||
		!retirementMatches(x, x.retirement.intent) || x.retirement.stop == nil || x.retirement.stop.current.Outcome != "succeeded" || !evidence.Fresh() {
		return nativeidentity.IdentityRecord{}, false
	}
	before, after, d := step.beforeDeleteExit, evidence.Namespace(), step.current
	deleteEvidence := evidence.Deletion()
	if deleteEvidence.OperationID() != d.OperationID || deleteEvidence.ResourceID() != d.ResourceID ||
		deleteEvidence.Dataset() != d.Dataset || deleteEvidence.DatasetGUID() != d.DatasetGUID ||
		step.claim.ID != d.ClaimID || step.claim.IntentDigest != d.IntentDigest || step.claim.RequestDigest != d.RequestDigest ||
		!originalMatchesRetiredDelete(x.originalIdentity, x.guest.Generation(), d) ||
		!before.Terminated() || !after.Terminated() ||
		before.NamespaceInode() == 0 || before.NamespaceInode() != after.NamespaceInode() ||
		before.ObservedAt().IsZero() || after.ObservedAt().IsZero() || after.ObservedAt().Before(before.ObservedAt()) {
		return nativeidentity.IdentityRecord{}, false
	}
	for _, phase := range []nativeapi.PIDNamespaceTerminationObservation{before, after} {
		if phase.ResourceID() != d.ResourceID || phase.DomainID() != d.DomainID ||
			phase.PolicyDigest() != d.PolicyDigest || phase.Name() != d.NativeName {
			return nativeidentity.IdentityRecord{}, false
		}
	}
	return x.originalIdentity, true
}

// This is only a subject cross-check; it does not validate the DELETE
// transcript or create any observation or authority.
func originalMatchesRetiredDelete(original nativeidentity.IdentityRecord, generation string, d nativeidentity.RetirementOperationRecord) bool {
	return original.Valid() && original.Generation == generation &&
		d.Step == "delete" && d.Outcome == "succeeded" && original.PermitID == d.PermitID &&
		original.DomainID == d.DomainID && original.PolicyDigest == d.PolicyDigest && original.NativeName == d.NativeName &&
		original.ResourceID == d.ResourceID && original.DatasetGUID == d.DatasetGUID
}
