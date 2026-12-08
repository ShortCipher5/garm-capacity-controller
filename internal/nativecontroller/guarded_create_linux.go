//go:build linux

package nativecontroller

import (
	"context"
	"encoding/json"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
)

// ExecuteGuardedOriginal runs the Tier 1 guarded CREATE -> Quota -> Bootstrap ->
// START -> PhysicalIdentity sequence under the pinned owner epoch. It persists
// GuardedStockCreateIntent BEFORE POST /v1/native/executions and commits the
// opaque handle, versioned identity receipt, and physical kernel/storage binding
// atomically on completion.
func (c *Coordinator) ExecuteGuardedOriginal(ctx context.Context, plan admission.ExecutionPlan, host admission.HostBinding, authority admission.StockProviderAuthority, commandDigest string, source stockjit.ProtectedBootstrap) (admission.GuardedStockCreateRecord, error) {
	if c == nil || c.store == nil || c.ownerEpoch == nil || !source.Valid() {
		return admission.GuardedStockCreateRecord{}, ErrConfiguration
	}
	if storeRefusedForNative(c.store) {
		return admission.GuardedStockCreateRecord{}, ErrUnqualified
	}
	if host.Host != c.binding.Spec.Host || host.Sequence != c.binding.Spec.HostBindingSequence ||
		plan.Request.Host != host.Host || plan.HostBindingSequence != host.Sequence {
		return admission.GuardedStockCreateRecord{}, ErrConfiguration
	}
	if err := c.store.CheckGuardedStockTier1Journal(ctx); err != nil {
		return admission.GuardedStockCreateRecord{}, err
	}
	userData := source.Payload()
	x := plan.Execution
	r := plan.Request.Resources
	prepared, err := c.policy.Compile(nativeapi.Allocation{
		Controller: x.Controller, Host: plan.Request.Host, Pool: plan.Request.Pool,
		Name: x.Name, RequestKey: plan.Request.Key,
		CPU: r.CPU, RAM: r.RAM, Disk: r.Disk, Runners: r.Runners,
		Flavor: x.Flavor, Image: x.Image, Fingerprint: x.Fingerprint,
		Type: x.Type, Arch: x.Arch, Profiles: x.Profiles,
	}, userData)
	if err != nil {
		return admission.GuardedStockCreateRecord{}, ErrConfiguration
	}

	callback := func(ctx context.Context, permit admission.DispatchPermit) (admission.GuardedDispatchOutcome, error) {
		liveEpoch, err := c.VerifyOwnerReconnect(ctx)
		if err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		envelope, err := c.store.BindNativeExecution(ctx, permit, c.binding.Sequence, prepared.Digest())
		if err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		intent, err := c.store.BindGuardedStockCreateIntent(
			ctx,
			permit,
			c.binding.Sequence,
			authority,
			commandDigest,
			source.Instance().SourceIdentity(),
			source.Instance().Facts().ID,
			source.Observation().Record().RunnerID,
		)
		if err != nil || intent.OwnerIncarnation != liveEpoch.OwnerIncarnation || intent.OwnerScopeSHA256 != liveEpoch.OwnerScopeSHA256 {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		in := struct {
			Envelope admission.NativeExecutionEnvelope `json:"envelope"`
			UserData string                            `json:"user_data"`
		}{Envelope: envelope, UserData: userData}
		body, err := json.Marshal(in)
		if err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		createClaimID, err := c.post(ctx, "/v1/native/executions", body, "create_step_claim_id")
		if err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		created, err := c.capture(ctx, createClaimID, envelope, admission.NativeCreateStopped)
		if err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		quota, err := nativeidentity.ObserveQuota(ctx, c.owner, createClaimID)
		if err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		if err := c.store.RecordNativeQuota(ctx, quota); err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		if quota.Record().ResourceID != created.ResourceID {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		bootstrapPlan, err := c.store.BindNativeBootstrap(ctx, permit.ID(), userData, c.policy)
		if err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		if _, err := c.store.BindNativeRunner(ctx, permit.ID(), source, c.policy); err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		bootstrapClaimID, err := c.post(ctx, "/v1/native/executions/"+permit.ID()+"/bootstrap", []byte("{}"), "bootstrap_claim_id")
		if err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		proof, err := nativeidentity.ObserveBootstrap(ctx, c.owner, bootstrapClaimID)
		if err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		if err := c.store.RecordNativeBootstrap(ctx, proof); err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		if proof.Record().ResourceID != created.ResourceID || proof.Record().PermitID != bootstrapPlan.PermitID || proof.Record().Outcome != "verified" {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		startClaimID, err := c.post(ctx, "/v1/native/executions/"+permit.ID()+"/start", []byte("{}"), "start_step_claim_id")
		if err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		started, err := c.capture(ctx, startClaimID, envelope, admission.NativeStart)
		if err != nil || started.ResourceID != created.ResourceID {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		identity, err := nativeidentity.ObserveIdentity(ctx, c.owner, startClaimID)
		if err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		if err := c.store.RecordNativeIdentity(ctx, identity); err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		physical, err := nativeidentity.ObservePhysicalIdentity(ctx, c.owner, startClaimID)
		if err != nil {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		pr := physical.Record()
		if pr.IdentityRecord() != identity.Record() ||
			pr.ResourceID != started.ResourceID || pr.StartOperationID != started.OperationID ||
			pr.CreateOperationID != created.OperationID || pr.OwnerIncarnation != intent.OwnerIncarnation ||
			pr.OwnerScopeSHA256 != intent.OwnerScopeSHA256 {
			return admission.GuardedDispatchOutcome{}, ErrUnknown
		}
		return admission.GuardedDispatchOutcome{
			Receipt:  admission.DispatchReceipt{State: "confirmed", OperationID: started.OperationID, ResourceID: started.ResourceID},
			Physical: physical,
		}, nil
	}
	return c.store.ExecuteGuardedStockDispatch(ctx, plan, host, authority, commandDigest, callback)
}

// RecoverGuardedOriginal reconciles a previously admitted guarded CREATE after
// an ambiguous acknowledgment or controller restart using ONLY read-only owner
// observations under the exact bound owner incarnation. It never issues a
// second CREATE, bootstrap, or START, and preserves a charged, blocked state
// whenever the original execution cannot be reconciled to completion.
func (c *Coordinator) RecoverGuardedOriginal(ctx context.Context, requestKey string, authority admission.StockProviderAuthority, commandDigest string) (admission.GuardedStockCreateRecord, error) {
	if c == nil || c.store == nil || c.ownerEpoch == nil {
		return admission.GuardedStockCreateRecord{}, ErrConfiguration
	}
	if storeRefusedForNative(c.store) {
		return admission.GuardedStockCreateRecord{}, ErrUnqualified
	}
	liveEpoch, err := c.VerifyOwnerReconnect(ctx)
	if err != nil {
		return admission.GuardedStockCreateRecord{}, err
	}
	attempt, committed, intent, err := c.store.ClassifyGuardedStockCreate(ctx, requestKey, authority, commandDigest)
	if err != nil {
		return admission.GuardedStockCreateRecord{}, err
	}
	switch attempt {
	case admission.GuardedStockCreateCommitted:
		if _, err := c.observeGuardedPhysical(ctx, committed.Physical, liveEpoch); err != nil {
			return admission.GuardedStockCreateRecord{}, err
		}
		return committed, nil
	case admission.GuardedStockCreateInFlight:
		if intent.OwnerIncarnation != liveEpoch.OwnerIncarnation || intent.OwnerScopeSHA256 != liveEpoch.OwnerScopeSHA256 ||
			intent.DomainBindingSequence != c.binding.Sequence {
			_ = c.store.MarkGuardedStockCreateUnresolved(ctx, requestKey)
			return admission.GuardedStockCreateRecord{}, admission.ErrNativeOwnerFence
		}
		plan, envelope, err := c.store.LookupGuardedExecutionPlan(ctx, requestKey, authority, commandDigest)
		if err != nil {
			_ = c.store.MarkGuardedStockCreateUnresolved(ctx, requestKey)
			return admission.GuardedStockCreateRecord{}, admission.ErrGuardedStockCreateUnresolved
		}
		host, err := c.store.LookupHostBinding(ctx, plan.Request.Host)
		if err != nil || host.Host != c.binding.Spec.Host || host.Sequence != c.binding.Spec.HostBindingSequence || plan.HostBindingSequence != host.Sequence {
			_ = c.store.MarkGuardedStockCreateUnresolved(ctx, requestKey)
			return admission.GuardedStockCreateRecord{}, admission.ErrGuardedStockCreateUnresolved
		}
		progressObs, err := nativeidentity.ObserveExecutionRecovery(ctx, c.owner, intent.PermitID)
		if err != nil {
			_ = c.store.MarkGuardedStockCreateUnresolved(ctx, requestKey)
			return admission.GuardedStockCreateRecord{}, admission.ErrGuardedStockCreateUnresolved
		}
		progress := progressObs.Record()
		if progress.CreateStepClaimID != "" {
			if _, err := c.capture(ctx, progress.CreateStepClaimID, envelope, admission.NativeCreateStopped); err != nil {
				_ = c.store.MarkGuardedStockCreateUnresolved(ctx, requestKey)
				return admission.GuardedStockCreateRecord{}, admission.ErrGuardedStockCreateUnresolved
			}
		}
		if progress.CreateStepClaimID == "" || progress.BootstrapClaimID == "" || progress.BootstrapOutcome != "verified" || progress.StartStepClaimID == "" {
			_ = c.store.MarkGuardedStockCreateUnresolved(ctx, requestKey)
			return admission.GuardedStockCreateRecord{}, admission.ErrGuardedStockCreateUnresolved
		}
		quota, err := nativeidentity.ObserveQuota(ctx, c.owner, progress.CreateStepClaimID)
		if err != nil || c.store.RecordNativeQuota(ctx, quota) != nil {
			_ = c.store.MarkGuardedStockCreateUnresolved(ctx, requestKey)
			return admission.GuardedStockCreateRecord{}, admission.ErrGuardedStockCreateUnresolved
		}
		proof, err := nativeidentity.ObserveBootstrap(ctx, c.owner, progress.BootstrapClaimID)
		if err != nil || proof.Record().Outcome != "verified" || c.store.RecordNativeBootstrap(ctx, proof) != nil {
			_ = c.store.MarkGuardedStockCreateUnresolved(ctx, requestKey)
			return admission.GuardedStockCreateRecord{}, admission.ErrGuardedStockCreateUnresolved
		}
		started, err := c.capture(ctx, progress.StartStepClaimID, envelope, admission.NativeStart)
		if err != nil || started.ResourceID != quota.Record().ResourceID {
			_ = c.store.MarkGuardedStockCreateUnresolved(ctx, requestKey)
			return admission.GuardedStockCreateRecord{}, admission.ErrGuardedStockCreateUnresolved
		}
		identity, err := nativeidentity.ObserveIdentity(ctx, c.owner, progress.StartStepClaimID)
		if err != nil || c.store.RecordNativeIdentity(ctx, identity) != nil {
			_ = c.store.MarkGuardedStockCreateUnresolved(ctx, requestKey)
			return admission.GuardedStockCreateRecord{}, admission.ErrGuardedStockCreateUnresolved
		}
		physical, err := nativeidentity.ObservePhysicalIdentity(ctx, c.owner, progress.StartStepClaimID)
		if err != nil || physical.Record().IdentityRecord() != identity.Record() {
			_ = c.store.MarkGuardedStockCreateUnresolved(ctx, requestKey)
			return admission.GuardedStockCreateRecord{}, admission.ErrGuardedStockCreateUnresolved
		}
		current, err := nativeidentity.ObserveCurrentIncarnation(ctx, c.owner, intent.PermitID)
		if err != nil {
			_ = c.store.MarkGuardedStockCreateUnresolved(ctx, requestKey)
			return admission.GuardedStockCreateRecord{}, admission.ErrGuardedStockCreateUnresolved
		}
		recovered, err := c.store.ConfirmRecoveredGuardedStockCreate(ctx, plan, host, authority, commandDigest, physical, current)
		if err != nil {
			_ = c.store.MarkGuardedStockCreateUnresolved(ctx, requestKey)
			return admission.GuardedStockCreateRecord{}, admission.ErrGuardedStockCreateUnresolved
		}
		return recovered, nil
	default:
		return admission.GuardedStockCreateRecord{}, admission.ErrGuardedStockCreateUnresolved
	}
}
