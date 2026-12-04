//go:build linux

package nativecontroller

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// FencedRetirementResult records completion of drained, owner-fenced STOP and
// DELETE for one original stock handle. ReleaseAuthorized is always false here:
// capacity release requires authenticated physical retirement proof in Slice 4.
type FencedRetirementResult struct {
	Handle            stockhandle.Handle
	PermitID          string
	RequestKey        string
	DeleteClaimID     string
	StopState         string
	DeleteState       string
	ReleaseAuthorized bool
}

// StockDeleteCurrentRead returns the concrete live StockDeleteCurrentRead
// implementation backed by challenge-bound mTLS owner observation of the held
// kernel incarnation, Incus UUID + Generation, and ZFS Dataset + DatasetGUID.
// ResourceID, Generation, CreateOperationID, StartOperationID, DomainID, and
// NativeName are populated strictly from the fresh live owner read, never
// copied from durable history or matched by runner name.
func (c *Coordinator) StockDeleteCurrentRead() admission.StockDeleteCurrentRead {
	return func(ctx context.Context, authority admission.StockProviderAuthority, handle stockhandle.Handle) (admission.StockDeleteCurrentObservation, error) {
		if c == nil || c.store == nil || c.ownerEpoch == nil || ctx == nil || ctx.Err() != nil || handle.String() == "" {
			return admission.StockDeleteCurrentObservation{}, admission.ErrStockDeleteIdentity
		}
		if storeRefusedForNative(c.store) {
			return admission.StockDeleteCurrentObservation{}, ErrUnqualified
		}
		if err := c.verifyCustodianReadOnly(ctx); err != nil {
			return admission.StockDeleteCurrentObservation{}, admission.ErrNativeOwnerFence
		}
		epoch, err := c.store.LookupNativeOwnerEpoch(ctx, c.binding.Sequence)
		if err != nil || epoch.OwnerIncarnation != c.owner.ExpectedOwnerEpoch || epoch.OwnerScopeSHA256 != c.owner.ExpectedOwnerScope {
			return admission.StockDeleteCurrentObservation{}, admission.ErrNativeOwnerFence
		}
		physical, err := c.store.LookupGuardedStockPhysicalBinding(ctx, authority, handle)
		if err != nil || physical.DomainBindingSequence != c.binding.Sequence ||
			physical.OwnerIncarnation != epoch.OwnerIncarnation || physical.OwnerScopeSHA256 != epoch.OwnerScopeSHA256 {
			return admission.StockDeleteCurrentObservation{}, admission.ErrStockDeleteIdentity
		}
		liveObs, err := nativeidentity.ObserveCurrentIncarnation(ctx, c.owner, physical.PermitID)
		if err != nil || !liveObs.Valid() {
			return admission.StockDeleteCurrentObservation{}, admission.ErrStockDeleteIdentity
		}
		live := liveObs.Record()
		if live.OwnerIncarnation != physical.OwnerIncarnation ||
			live.OwnerScopeSHA256 != physical.OwnerScopeSHA256 ||
			live.StorageBackend != "zfs" ||
			live.Dataset != physical.Dataset ||
			live.DatasetGUID != physical.DatasetGUID ||
			live.PIDNamespaceInode != physical.PIDNamespaceInode ||
			live.CgroupInode != physical.CgroupInode {
			return admission.StockDeleteCurrentObservation{}, admission.ErrStockDeleteIdentity
		}
		return admission.StockDeleteCurrentObservation{
			Subject: admission.StockDeleteReadSubject{
				Authority:           authority,
				PermitID:            live.PermitID,
				RequestKey:          physical.RequestKey,
				Host:                physical.Host,
				HostBindingSequence: physical.HostBindingSequence,
				DomainID:            live.DomainID,
				NativeName:          live.NativeName,
				ResourceID:          live.ResourceID,
				Generation:          live.Generation,
				CreateOperationID:   live.CreateOperationID,
				StartOperationID:    live.StartOperationID,
				StockInstanceID:     physical.StockInstanceID,
				StockSourceIdentity: physical.StockSourceIdentity,
			},
			ObservedAt: liveObs.ObservedAt(),
		}, nil
	}
}

// CheckGuardedDeleteHandle validates rawHandle (refusing empty or runner-name
// fallback IDs), verifies live owner-epoch continuity, and executes the full
// admission.CheckStockDeleteHandle read-fence join over StockDeleteCurrentRead.
func (c *Coordinator) CheckGuardedDeleteHandle(ctx context.Context, authority admission.StockProviderAuthority, rawHandle string) error {
	if c == nil || c.store == nil || c.ownerEpoch == nil {
		return admission.ErrStockDeleteIdentity
	}
	if _, err := stockhandle.Parse(rawHandle); err != nil {
		return admission.ErrStockDeleteIdentity
	}
	if _, err := c.VerifyOwnerReconnect(ctx); err != nil {
		return err
	}
	return admission.CheckStockDeleteHandle(ctx, authority, rawHandle, c.store.StockDeleteBindingRead(c.StockDeleteCurrentRead()))
}

// ObserveGuardedInstance verifies live owner-epoch continuity and live physical
// incarnation identity for one opaque stock handle, refusing stale owners or
// same-name replacements rather than reporting a replacement as the original.
func (c *Coordinator) ObserveGuardedInstance(ctx context.Context, authority admission.StockProviderAuthority, handle stockhandle.Handle) (nativeidentity.CurrentIncarnationRecord, error) {
	if c == nil || c.store == nil || c.ownerEpoch == nil || handle.String() == "" {
		return nativeidentity.CurrentIncarnationRecord{}, admission.ErrStockDeleteIdentity
	}
	liveEpoch, err := c.VerifyOwnerReconnect(ctx)
	if err != nil {
		return nativeidentity.CurrentIncarnationRecord{}, err
	}
	physical, err := c.store.LookupGuardedStockPhysicalBinding(ctx, authority, handle)
	if err != nil {
		return nativeidentity.CurrentIncarnationRecord{}, err
	}
	if physical.DomainBindingSequence != c.binding.Sequence ||
		physical.OwnerIncarnation != liveEpoch.OwnerIncarnation ||
		physical.OwnerScopeSHA256 != liveEpoch.OwnerScopeSHA256 {
		return nativeidentity.CurrentIncarnationRecord{}, admission.ErrNativeOwnerFence
	}
	obs, err := nativeidentity.ObserveCurrentIncarnation(ctx, c.owner, physical.PermitID)
	if err != nil || !obs.Valid() {
		return nativeidentity.CurrentIncarnationRecord{}, admission.ErrStockDeleteIdentity
	}
	rec := obs.Record()
	if rec.ResourceID != physical.ResourceID || rec.Generation != physical.Generation ||
		rec.StorageBackend != "zfs" || rec.Dataset != physical.Dataset ||
		rec.DatasetGUID != physical.DatasetGUID || rec.PIDNamespaceInode != physical.PIDNamespaceInode ||
		rec.CgroupInode != physical.CgroupInode {
		return nativeidentity.CurrentIncarnationRecord{}, admission.ErrStockDeleteIdentity
	}
	return rec, nil
}

// RetireFenced enforces real job drain, live owner-epoch continuity, and
// StockDeleteCurrentRead original-incarnation verification before issuing
// one-use STOP and DELETE against the original owner. Lost acknowledgments on
// retry reconcile against the existing retirement intent and step claims
// without repeating destructive actions or touching same-name replacements.
func (c *Coordinator) RetireFenced(ctx context.Context, authority admission.StockProviderAuthority, rawHandle string) (FencedRetirementResult, error) {
	if c == nil || c.store == nil || c.ownerEpoch == nil {
		return FencedRetirementResult{}, ErrConfiguration
	}
	if storeRefusedForNative(c.store) {
		return FencedRetirementResult{}, ErrUnqualified
	}
	handle, err := stockhandle.Parse(rawHandle)
	if err != nil {
		return FencedRetirementResult{}, admission.ErrStockDeleteIdentity
	}
	liveEpoch, err := c.VerifyOwnerReconnect(ctx)
	if err != nil {
		return FencedRetirementResult{}, err
	}
	drain, err := c.store.InspectGuardedRunnerDrain(ctx, authority, handle)
	if err != nil {
		return FencedRetirementResult{}, err
	}
	if drain.Physical.DomainBindingSequence != c.binding.Sequence ||
		drain.Physical.OwnerIncarnation != liveEpoch.OwnerIncarnation ||
		drain.Physical.OwnerScopeSHA256 != liveEpoch.OwnerScopeSHA256 {
		return FencedRetirementResult{}, admission.ErrNativeOwnerFence
	}

	if drain.State == admission.GuardedRunnerDrainBusy {
		return FencedRetirementResult{}, admission.ErrRunnerBusy
	}
	if drain.State == admission.GuardedRunnerDrainUndrained {
		journalObs, jErr := nativeidentity.ObserveProtectedJournal(ctx, c.owner, drain.Physical.PermitID)
		if jErr != nil || c.store.RecordNativeRootFence(ctx, journalObs, c.policy) != nil {
			return FencedRetirementResult{}, admission.ErrRunnerNotDrained
		}
		drain, err = c.store.InspectGuardedRunnerDrain(ctx, authority, handle)
		if err != nil {
			return FencedRetirementResult{}, err
		}
		if drain.State == admission.GuardedRunnerDrainBusy {
			return FencedRetirementResult{}, admission.ErrRunnerBusy
		}
		if drain.State == admission.GuardedRunnerDrainUndrained {
			return FencedRetirementResult{}, admission.ErrRunnerNotDrained
		}
	}

	var intent admission.NativeRetirementIntent
	switch drain.State {
	case admission.GuardedRunnerDrainReady:
		if err := admission.CheckStockDeleteHandle(ctx, authority, rawHandle, c.store.StockDeleteBindingRead(c.StockDeleteCurrentRead())); err != nil {
			return FencedRetirementResult{}, err
		}
		journalObs, err := nativeidentity.ObserveProtectedJournal(ctx, c.owner, drain.Physical.PermitID)
		if err != nil {
			return FencedRetirementResult{}, ErrUnknown
		}
		intent, err = c.store.RequestNativeRetirement(ctx, drain.Physical.PermitID, journalObs, c.policy)
		if err != nil {
			return FencedRetirementResult{}, ErrUnknown
		}
	case admission.GuardedRunnerDrainAlreadyRetiring:
		intent = drain.Retirement
	default:
		return FencedRetirementResult{}, admission.ErrRunnerNotDrained
	}

	if intent.DomainID != c.owner.DomainID || intent.PolicyDigest != c.policy.Digest() ||
		intent.PermitID != drain.Physical.PermitID || intent.ResourceID != drain.Physical.ResourceID {
		return FencedRetirementResult{}, ErrUnknown
	}
	out := FencedRetirementResult{
		Handle:     handle,
		PermitID:   drain.Physical.PermitID,
		RequestKey: drain.Physical.RequestKey,
	}
	out.StopState, err = c.retireStep(ctx, intent, admission.NativeRetireStop)
	if err != nil {
		return out, err
	}
	out.DeleteState, err = c.retireStep(ctx, intent, admission.NativeRetireDelete)
	if err != nil {
		return out, err
	}
	deleteClaim, err := c.store.LookupNativeRetirementClaim(ctx, intent.PermitID, admission.NativeRetireDelete)
	if err != nil {
		return out, ErrUnknown
	}
	out.DeleteClaimID = deleteClaim.ID
	return out, nil
}
