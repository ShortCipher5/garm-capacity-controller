//go:build linux

package nativecontroller

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeretained"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// ErrRetirementCustodyHold retains the active runner charge when independently
// anchored original DELETE acceptance cannot be verified.
var ErrRetirementCustodyHold = errors.New("installed DELETE custody unverified; hold original runner charge")

// ErrRetirementProofPending means the original DELETE succeeded and its
// custody was verified, but fresh physical disappearance remains unproved.
var ErrRetirementProofPending = errors.New("original DELETE verified; physical retirement proof unavailable")

// ObservePhysicalRetirement reads the challenge-bound physical retirement proof
// (held cgroup removal, held PID-namespace termination, post-DELETE 404 absence,
// and ZFS dataset/GUID absence with Freeing==0) from the pinned owner after
// canonical DELETE succeeds. Non-ZFS backends remain unqualified.
func (c *Coordinator) ObservePhysicalRetirement(ctx context.Context, authority admission.StockProviderAuthority, handle stockhandle.Handle) (nativeretained.PhysicalProofObservation, error) {
	if c == nil || c.store == nil || c.ownerEpoch == nil || ctx == nil || ctx.Err() != nil || handle.String() == "" {
		return nativeretained.PhysicalProofObservation{}, ErrConfiguration
	}
	if storeRefusedForNative(c.store) {
		return nativeretained.PhysicalProofObservation{}, ErrUnqualified
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	liveEpoch, err := c.VerifyOwnerReconnect(ctx)
	if err != nil {
		return nativeretained.PhysicalProofObservation{}, err
	}
	physical, err := c.store.LookupGuardedStockPhysicalBinding(ctx, authority, handle)
	if err != nil {
		return nativeretained.PhysicalProofObservation{}, err
	}
	if physical.StorageBackend != "zfs" {
		return nativeretained.PhysicalProofObservation{}, admission.ErrUnqualifiedStorageBackend
	}
	if physical.DomainBindingSequence != c.binding.Sequence ||
		physical.OwnerIncarnation != liveEpoch.OwnerIncarnation ||
		physical.OwnerScopeSHA256 != liveEpoch.OwnerScopeSHA256 {
		return nativeretained.PhysicalProofObservation{}, admission.ErrNativeOwnerFence
	}
	identityReceipt, err := c.store.LookupStockIdentityReceipt(ctx, authority, handle)
	if err != nil {
		return nativeretained.PhysicalProofObservation{}, err
	}
	intent, _, err := c.store.LookupNativeRetirement(ctx, physical.PermitID)
	if err != nil || intent.DomainID != c.owner.DomainID || intent.PolicyDigest != c.policy.Digest() || intent.ResourceID != physical.ResourceID {
		return nativeretained.PhysicalProofObservation{}, ErrUnknown
	}
	deleteClaim, err := c.store.LookupNativeRetirementClaim(ctx, physical.PermitID, admission.NativeRetireDelete)
	if err != nil {
		return nativeretained.PhysicalProofObservation{}, ErrUnknown
	}
	deleteReceipt, err := c.store.LookupNativeRetirementReceipt(ctx, deleteClaim.ID, "succeeded")
	if err != nil || deleteReceipt.OwnerServerLeaf != c.owner.OwnerServerLeaf {
		return nativeretained.PhysicalProofObservation{}, ErrUnknown
	}
	ownerDescObs, err := nativeidentity.Observe(ctx, c.owner)
	if err != nil {
		return nativeretained.PhysicalProofObservation{}, ErrUnknown
	}
	measuredHost, err := admission.ObservedNativeHostBinding(c.binding.Spec.Host, ownerDescObs)
	if err != nil {
		return nativeretained.PhysicalProofObservation{}, ErrUnknown
	}
	hostBinding, err := c.store.LookupHostBinding(ctx, c.binding.Spec.Host)
	if err != nil || hostBinding.Sequence != c.binding.Spec.HostBindingSequence || !hostBinding.Matches(measuredHost) {
		return nativeretained.PhysicalProofObservation{}, ErrUnknown
	}

	originalRecord := nativeidentity.PhysicalIdentityRecord{
		PermitID:          physical.PermitID,
		EnvelopeDigest:    identityReceipt.Record.EnvelopeDigest,
		ParentClaimID:     identityReceipt.Record.ParentClaimID,
		DomainID:          physical.DomainID,
		PolicyDigest:      physical.PolicyDigest,
		OwnerIncarnation:  physical.OwnerIncarnation,
		OwnerScopeSHA256:  physical.OwnerScopeSHA256,
		NativeName:        physical.NativeName,
		CreateStepClaimID: physical.CreateStepClaimID,
		CreateOperationID: physical.CreateOperationID,
		StartStepClaimID:  physical.StartStepClaimID,
		StartOperationID:  physical.StartOperationID,
		ResourceID:        physical.ResourceID,
		Generation:        physical.Generation,
		StorageBackend:    physical.StorageBackend,
		Dataset:           physical.Dataset,
		DatasetGUID:       physical.DatasetGUID,
		PIDNamespaceInode: physical.PIDNamespaceInode,
		CgroupInode:       physical.CgroupInode,
	}
	if err := c.verifyInstalledDeleteCustody(ctx, originalRecord, deleteClaim, deleteReceipt.Record); err != nil {
		return nativeretained.PhysicalProofObservation{}, err
	}
	proofObs, err := nativeretained.ObservePhysicalProof(ctx, nativeretained.PhysicalProofConfiguration{
		Endpoint:           c.owner.Endpoint,
		TLS:                c.owner.TLS,
		Expected:           ownerDescObs.Record(),
		ExpectedOwnerEpoch: liveEpoch.OwnerIncarnation,
		ExpectedOwnerScope: liveEpoch.OwnerScopeSHA256,
		Original:           originalRecord,
		Delete:             deleteReceipt.Record,
	})
	if err != nil {
		if errors.Is(err, nativeretained.ErrUnqualifiedBackend) {
			return nativeretained.PhysicalProofObservation{}, admission.ErrUnqualifiedStorageBackend
		}
		return nativeretained.PhysicalProofObservation{}, ErrRetirementProofPending
	}
	recheckHost, err := c.store.LookupHostBinding(ctx, c.binding.Spec.Host)
	if err != nil || recheckHost.Sequence != hostBinding.Sequence || !recheckHost.Matches(measuredHost) || ctx.Err() != nil || !proofObs.Valid() {
		return nativeretained.PhysicalProofObservation{}, ErrUnknown
	}
	return proofObs, nil
}

// ReleaseGuardedRetired obtains fresh authenticated ZFS physical retirement
// proof from the pinned owner and executes the one-time transactional ledger
// release for (authority, handle, expectedGroupID). A verified existing release
// converges from the durable record even when the owner can no longer prove
// physical disappearance.
func (c *Coordinator) ReleaseGuardedRetired(ctx context.Context, authority admission.StockProviderAuthority, handle stockhandle.Handle, expectedGroupID ...string) (admission.GuardedStockReleaseResult, error) {
	if c == nil || c.store == nil || c.ownerEpoch == nil || ctx == nil || ctx.Err() != nil || handle.String() == "" {
		return admission.GuardedStockReleaseResult{}, ErrConfiguration
	}
	if storeRefusedForNative(c.store) {
		return admission.GuardedStockReleaseResult{}, ErrUnqualified
	}
	if len(expectedGroupID) > 1 {
		return admission.GuardedStockReleaseResult{}, admission.ErrStockRelease
	}
	tombstone, released, err := c.store.LookupGuardedOriginalStockRelease(ctx, authority, handle)
	if err != nil {
		return admission.GuardedStockReleaseResult{}, err
	}
	if released {
		if tombstone.OwnerIncarnation != c.ownerEpoch.OwnerIncarnation {
			return admission.GuardedStockReleaseResult{}, admission.ErrNativeOwnerFence
		}
		if len(expectedGroupID) == 1 && expectedGroupID[0] != "" && expectedGroupID[0] != tombstone.GroupID {
			return admission.GuardedStockReleaseResult{}, admission.ErrStockRelease
		}
		return admission.GuardedStockReleaseResult{}, admission.ErrStockAlreadyReleased
	}
	proof, err := c.ObservePhysicalRetirement(ctx, authority, handle)
	if err != nil {
		return admission.GuardedStockReleaseResult{}, err
	}
	if err := c.verifyCustodianReadOnly(ctx); err != nil {
		return admission.GuardedStockReleaseResult{}, err
	}
	return c.store.ReleaseGuardedOriginalStockRunner(ctx, authority, handle, proof, expectedGroupID...)
}

func (c *Coordinator) verifyInstalledDeleteCustody(ctx context.Context, original nativeidentity.PhysicalIdentityRecord, claim admission.NativeRetirementClaim, terminal nativeidentity.RetirementOperationRecord) error {
	if !c.store.ActiveTier1WriterBound() {
		return nil
	}
	if c.retirementCustody == nil || ctx.Err() != nil || !original.Valid() ||
		claim.Step != admission.NativeRetireDelete || claim.PermitID != original.PermitID ||
		terminal.PermitID != original.PermitID || terminal.DomainID != original.DomainID ||
		terminal.PolicyDigest != original.PolicyDigest || terminal.NativeName != original.NativeName ||
		terminal.ResourceID != original.ResourceID || terminal.Dataset != original.Dataset ||
		terminal.DatasetGUID != original.DatasetGUID || terminal.OperationID == original.StartOperationID ||
		terminal.OperationID == original.CreateOperationID {
		return ErrRetirementCustodyHold
	}
	id, err := nativecontrol.DeriveRetirementLookupIdentity(original, claim.ID)
	if err != nil {
		return ErrRetirementCustodyHold
	}
	historical, err := c.retirementCustody.Lookup(ctx, id)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRetirementCustodyHold, err)
	}
	if ctx.Err() != nil || !acceptedMatchesSucceededDelete(claim, historical.Operation, terminal) {
		return ErrRetirementCustodyHold
	}
	return nil
}

func acceptedMatchesSucceededDelete(claim admission.NativeRetirementClaim, accepted, terminal nativeidentity.RetirementOperationRecord) bool {
	if claim.Step != admission.NativeRetireDelete || terminal.Step != claim.Step ||
		terminal.ClaimID != claim.ID || terminal.PermitID != claim.PermitID ||
		terminal.IntentDigest != claim.IntentDigest || terminal.RequestDigest != claim.RequestDigest ||
		terminal.OperationID == "" || terminal.Outcome != "succeeded" || accepted.Outcome != "accepted" {
		return false
	}
	accepted.Outcome = terminal.Outcome
	return accepted == terminal
}
