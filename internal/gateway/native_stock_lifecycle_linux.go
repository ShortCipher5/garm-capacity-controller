//go:build linux

package gateway

import (
	"context"
	"errors"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
	common "github.com/cloudbase/garm-provider-common/params"
)

// NativeStockBlockedReason classifies why a guarded Tier 1 operation refused to
// proceed while preserving existing reservations.
type NativeStockBlockedReason string

const (
	NativeStockNotBlocked               NativeStockBlockedReason = ""
	NativeStockBlockedNameFallback      NativeStockBlockedReason = "blocked_missing_or_name_fallback_handle"
	NativeStockBlockedOwnerFence        NativeStockBlockedReason = "blocked_owner_epoch_unavailable_or_replaced"
	NativeStockBlockedBusyJob           NativeStockBlockedReason = "blocked_runner_job_in_progress"
	NativeStockBlockedUndrained         NativeStockBlockedReason = "blocked_runner_not_drained"
	NativeStockBlockedReplacement       NativeStockBlockedReason = "blocked_same_name_replacement_or_identity_drift"
	NativeStockBlockedUnqualifiedDisk   NativeStockBlockedReason = "blocked_unqualified_storage_backend"
	NativeStockBlockedRetirementOutcome NativeStockBlockedReason = "blocked_retirement_outcome_unknown"
	NativeStockBlockedPhysicalProof     NativeStockBlockedReason = "blocked_awaiting_zfs_physical_retirement_proof"
	NativeStockBlockedReconciliation    NativeStockBlockedReason = "blocked_controller_reconciliation_required"
	NativeStockBlockedDirIntake         NativeStockBlockedReason = "blocked_dir_original_intake_or_job_unsettled"
	NativeStockBlockedDirRetirement     NativeStockBlockedReason = "blocked_dir_original_retirement_evidence"
	NativeStockBlockedRetirementCustody NativeStockBlockedReason = "blocked_original_retirement_custody"
)

// OperatorAction supplies fixed guidance suitable for the authenticated stock
// response. Unknown remote codes have no displayable text.
func (reason NativeStockBlockedReason) OperatorAction() string {
	switch reason {
	case NativeStockBlockedNameFallback:
		return "Recover the opaque handle from the exact original allocation."
	case NativeStockBlockedOwnerFence:
		return "Keep the charge and reconcile the original owner generation and independent custody before resuming writes."
	case NativeStockBlockedBusyJob, NativeStockBlockedUndrained:
		return "Keep the charge until the original runner has authenticated job completion and drain evidence."
	case NativeStockBlockedReplacement:
		return "Keep the charge and reconcile the original allocation by its permit and physical identity. Leave the replacement untouched."
	case NativeStockBlockedUnqualifiedDisk:
		return "Keep the charge and review the allocation's ZFS qualification with the owner."
	case NativeStockBlockedRetirementOutcome:
		return "Keep the charge and reconcile the original STOP or DELETE from authenticated owner and custody records."
	case NativeStockBlockedPhysicalProof:
		return "Keep the charge and read back the original accepted DELETE and fresh ZFS retirement proof from the owner."
	case NativeStockBlockedDirIntake:
		return "Keep the original charge. Verify the assigned job settled and establish independent, enforced closure of the original runner's intake."
	case NativeStockBlockedDirRetirement:
		return "Keep the original charge. Recover the exact original process and independent storage retirement receipts."
	case NativeStockBlockedRetirementCustody:
		return "Keep the charge. Check exact owner arming and independently retained retirement evidence before retrying readback. Do not redispatch DELETE."
	case NativeStockBlockedReconciliation:
		return "Keep the charge. Establish a fresh durable reconciliation barrier before collecting complete authoritative inventory."
	default:
		return ""
	}
}

func classifyGuardedLifecycleError(err error) NativeStockBlockedReason {
	switch {
	case err == nil:
		return NativeStockNotBlocked
	case errors.Is(err, nativecontroller.ErrRetirementCustodyHold):
		return NativeStockBlockedRetirementCustody
	case errors.Is(err, nativecontroller.ErrRetirementProofPending):
		return NativeStockBlockedPhysicalProof
	case errors.Is(err, admission.ErrNativeOwnerFence), errors.Is(err, admission.ErrTier1NotActivated):
		return NativeStockBlockedOwnerFence
	case errors.Is(err, admission.ErrRunnerBusy):
		return NativeStockBlockedBusyJob
	case errors.Is(err, admission.ErrRunnerNotDrained):
		return NativeStockBlockedUndrained
	case errors.Is(err, admission.ErrUnqualifiedStorageBackend):
		return NativeStockBlockedUnqualifiedDisk
	case errors.Is(err, admission.ErrStockDeleteIdentity):
		return NativeStockBlockedReplacement
	case errors.Is(err, admission.ErrReconciliation):
		return NativeStockBlockedReconciliation
	default:
		return NativeStockBlockedRetirementOutcome
	}
}

// GetStockProvider authenticates the opaque original handle against the live
// owner incarnation and physical runner identity. Missing or runner-name
// fallback handles fail closed with ErrPolicy; owner loss or same-name
// replacements fail closed with ErrUnavailable (never ErrNotFound).
func (f *NativeStock) GetStockProvider(ctx context.Context, rawHandle string, authority admission.StockProviderAuthority) (common.ProviderInstance, error) {
	if f == nil || !f.guarded || f.checkAuthority(ctx) != nil || f.store.CheckGuardedStockTier1Journal(ctx) != nil {
		return common.ProviderInstance{}, ErrUnavailable
	}
	route, ok := f.pools[authority.PoolID]
	if !ok || authority != route.authority || authority.Controller != f.controller {
		return common.ProviderInstance{}, ErrPolicy
	}
	handle, err := stockhandle.Parse(rawHandle)
	if err != nil {
		return common.ProviderInstance{}, ErrPolicy
	}
	if _, released, err := f.store.LookupGuardedOriginalStockRelease(ctx, authority, handle); err != nil {
		return common.ProviderInstance{}, ErrUnavailable
	} else if released {
		return common.ProviderInstance{}, ErrNotFound
	}
	physical, err := f.store.LookupGuardedStockPhysicalBinding(ctx, authority, handle)
	if err != nil {
		return common.ProviderInstance{}, ErrUnavailable
	}
	host, ok := route.hosts[physical.Host]
	if !ok || host.coordinator == nil {
		return common.ProviderInstance{}, ErrUnavailable
	}
	state, err := f.store.ReadBrokerGrantState(ctx)
	if err != nil {
		return common.ProviderInstance{}, ErrUnavailable
	}
	profile, ok := state.PoolProfiles[authority.PoolID]
	if !ok {
		return common.ProviderInstance{}, ErrPolicy
	}
	live, err := host.coordinator.ObserveGuardedInstance(ctx, authority, handle)
	if err != nil {
		return common.ProviderInstance{}, ErrUnavailable
	}
	status := common.InstanceRunning
	if live.ContainerState == "stopped_exited" {
		status = common.InstanceStopped
	}
	return common.ProviderInstance{
		ProviderID: handle.String(),
		Name:       physical.NativeName,
		OSType:     common.Linux,
		OSArch:     common.OSArch(profile.Execution.Arch),
		Status:     status,
	}, nil
}

// ListStockProvider returns all active guarded runners for authority after
// verifying live owner continuity and physical identity on every enrolled host.
// If any host owner or active runner cannot be authenticated, ListStockProvider
// fails closed with ErrUnavailable rather than returning a partial or empty list.
func (f *NativeStock) ListStockProvider(ctx context.Context, authority admission.StockProviderAuthority) ([]common.ProviderInstance, error) {
	if f == nil || !f.guarded || f.checkAuthority(ctx) != nil || f.store.CheckGuardedStockTier1Journal(ctx) != nil {
		return nil, ErrUnavailable
	}
	route, ok := f.pools[authority.PoolID]
	if !ok || authority != route.authority || authority.Controller != f.controller {
		return nil, ErrPolicy
	}
	for _, host := range route.hosts {
		if host.coordinator == nil {
			return nil, ErrUnavailable
		}
		if _, err := host.coordinator.VerifyOwnerReconnect(ctx); err != nil {
			return nil, ErrUnavailable
		}
	}
	state, err := f.store.ReadBrokerGrantState(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	profile, ok := state.PoolProfiles[authority.PoolID]
	if !ok {
		return nil, ErrPolicy
	}
	bindings, err := f.store.ListActiveGuardedStockBindings(ctx, authority)
	if err != nil {
		return nil, ErrUnavailable
	}
	out := make([]common.ProviderInstance, 0, len(bindings))
	for _, b := range bindings {
		host, ok := route.hosts[b.Host]
		if !ok || host.coordinator == nil {
			return nil, ErrUnavailable
		}
		live, err := host.coordinator.ObserveGuardedInstance(ctx, authority, b.Handle)
		if err != nil {
			return nil, ErrUnavailable
		}
		status := common.InstanceRunning
		if live.ContainerState == "stopped_exited" {
			status = common.InstanceStopped
		}
		out = append(out, common.ProviderInstance{
			ProviderID: b.Handle.String(),
			Name:       b.NativeName,
			OSType:     common.Linux,
			OSArch:     common.OSArch(profile.Execution.Arch),
			Status:     status,
		})
	}
	return out, nil
}

// DeleteStockProviderWithReason executes drained, owner-fenced STOP/DELETE
// followed by authenticated ZFS physical retirement proof and one-time ledger
// release, returning an explicit operator-facing blocked reason whenever it
// refuses to release the slot.
func (f *NativeStock) DeleteStockProviderWithReason(ctx context.Context, rawHandle string, authority admission.StockProviderAuthority) (DeletionReceipt, NativeStockBlockedReason, error) {
	if f == nil || !f.guarded || f.checkAuthority(ctx) != nil || f.store.CheckGuardedStockTier1Journal(ctx) != nil {
		return DeletionReceipt{}, NativeStockBlockedReconciliation, ErrUnavailable
	}
	route, ok := f.pools[authority.PoolID]
	if !ok || authority != route.authority || authority.Controller != f.controller {
		return DeletionReceipt{}, NativeStockBlockedNameFallback, ErrPolicy
	}
	handle, err := stockhandle.Parse(rawHandle)
	if err != nil {
		return DeletionReceipt{}, NativeStockBlockedNameFallback, ErrPolicy
	}
	// Idempotent convergence for post-release lost ACK retries: returns
	// DeletionAlreadyReleased (mapped to provider-common NotFound) without
	// releasing a second slot or touching any replacement.
	if tombstone, released, err := f.store.LookupGuardedOriginalStockRelease(ctx, authority, handle); err != nil {
		return DeletionReceipt{}, NativeStockBlockedReconciliation, ErrUnavailable
	} else if released {
		return DeletionReceipt{
			Outcome:    DeletionAlreadyReleased,
			Request:    tombstone.Release.Request,
			ReleasedAt: tombstone.Release.ReleasedAt,
		}, NativeStockNotBlocked, nil
	}

	physical, err := f.store.LookupGuardedStockPhysicalBinding(ctx, authority, handle)
	if err != nil {
		return DeletionReceipt{}, NativeStockBlockedReplacement, ErrUnavailable
	}
	host, ok := route.hosts[physical.Host]
	if !ok || host.coordinator == nil {
		return DeletionReceipt{}, NativeStockBlockedOwnerFence, ErrUnavailable
	}
	if _, err := host.coordinator.RetireFenced(ctx, authority, rawHandle); err != nil {
		return DeletionReceipt{}, classifyGuardedLifecycleError(err), ErrUnavailable
	}
	released, err := host.coordinator.ReleaseGuardedRetired(ctx, authority, handle)
	if err != nil {
		if errors.Is(err, admission.ErrStockAlreadyReleased) {
			if tombstone, found, lErr := f.store.LookupGuardedOriginalStockRelease(ctx, authority, handle); lErr == nil && found {
				return DeletionReceipt{
					Outcome:    DeletionAlreadyReleased,
					Request:    tombstone.Release.Request,
					ReleasedAt: tombstone.Release.ReleasedAt,
				}, NativeStockNotBlocked, nil
			}
		}
		return DeletionReceipt{}, classifyGuardedLifecycleError(err), ErrUnavailable
	}
	return DeletionReceipt{
		Outcome:    DeletionReleased,
		Request:    released.Release.Request,
		ReleasedAt: released.Release.ReleasedAt,
	}, NativeStockNotBlocked, nil
}

func (f *NativeStock) DeleteStockProvider(ctx context.Context, rawHandle string, authority admission.StockProviderAuthority) (DeletionReceipt, error) {
	receipt, _, err := f.DeleteStockProviderWithReason(ctx, rawHandle, authority)
	return receipt, err
}
