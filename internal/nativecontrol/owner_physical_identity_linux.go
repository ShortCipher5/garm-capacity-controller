//go:build linux

package nativecontrol

import (
	"context"
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func (o *executionOwner) serveExecutionRecovery(w http.ResponseWriter, r *http.Request, permit string) {
	if o == nil || r == nil || r.Method != http.MethodGet || !permitID(permit) {
		http.NotFound(w, r)
		return
	}
	if o.isFenced() || !o.epoch.scope.valid() || !hash(o.epoch.incarnation) || !hash(o.epoch.scope.scopeHash()) {
		http.Error(w, "owner epoch unavailable", http.StatusConflict)
		return
	}
	if o.api != nil {
		if _, err := o.verifyLiveOwnerSurface(r.Context()); err != nil {
			http.Error(w, "owner boundary unavailable", http.StatusConflict)
			return
		}
	}
	o.mu.Lock()
	execution := o.permits[permit]
	o.mu.Unlock()
	if execution == nil {
		http.NotFound(w, r)
		return
	}
	execution.mu.Lock()
	defer execution.mu.Unlock()
	if execution.parent.ClaimID == "" || execution.parent.Envelope.PermitID != permit {
		http.Error(w, "execution parent claim incomplete", http.StatusConflict)
		return
	}
	rec := nativeidentity.ExecutionRecoveryRecord{
		PermitID:         execution.parent.Envelope.PermitID,
		EnvelopeDigest:   execution.parent.EnvelopeDigest,
		ParentClaimID:    execution.parent.ClaimID,
		DomainID:         execution.parent.Envelope.DomainID,
		PolicyDigest:     execution.parent.Envelope.PolicyDigest,
		OwnerIncarnation: o.epoch.incarnation,
		OwnerScopeSHA256: o.epoch.scope.scopeHash(),
		NativeName:       execution.parent.Envelope.NativeName,
		CreateOutcome:    "absent",
		BootstrapOutcome: "absent",
		StartOutcome:     "absent",
	}
	if execution.create != nil && hash(execution.create.claim.ID) {
		if err := o.observe(r.Context(), execution, execution.create); err != nil && o.isFenced() {
			http.Error(w, "owner surface fenced during recovery read", http.StatusConflict)
			return
		}
		rec.CreateStepClaimID = execution.create.claim.ID
		rec.CreateOutcome = execution.create.current.Outcome
	}
	if hash(execution.bootstrapClaim.ID) && (execution.bootstrapRecord.Outcome == "verified" || execution.bootstrapRecord.Outcome == "unknown") {
		rec.BootstrapClaimID = execution.bootstrapClaim.ID
		rec.BootstrapOutcome = execution.bootstrapRecord.Outcome
	}
	if execution.start != nil && hash(execution.start.claim.ID) {
		if err := o.observe(r.Context(), execution, execution.start); err != nil && o.isFenced() {
			http.Error(w, "owner surface fenced during recovery read", http.StatusConflict)
			return
		}
		rec.StartStepClaimID = execution.start.claim.ID
		rec.StartOutcome = execution.start.current.Outcome
	}
	if o.isFenced() {
		http.Error(w, "owner surface fenced", http.StatusConflict)
		return
	}
	if !rec.Valid() {
		http.Error(w, "execution recovery record invalid", http.StatusConflict)
		return
	}
	respond(w, http.StatusOK, rec)
}

// mintPhysicalIdentity constructs and verifies the physical-incarnation receipt
// strictly from the owner's held in-memory execution chain under the live owner
// epoch. Caller holds execution.mu.
func (o *executionOwner) mintPhysicalIdentity(ctx context.Context, execution *ownerExecution, step *ownerStep) (nativeidentity.PhysicalIdentityRecord, error) {
	if o == nil || execution == nil || step == nil || step != execution.start || o.isFenced() ||
		!o.epoch.scope.valid() || !hash(o.epoch.incarnation) || !hash(o.epoch.scope.scopeHash()) {
		return nativeidentity.PhysicalIdentityRecord{}, ErrControl
	}
	if step.current.Outcome != "succeeded" || execution.create == nil || execution.create.current.Outcome != "succeeded" ||
		!execution.quota.Valid() || execution.quota.ResourceID() != step.current.ResourceID ||
		execution.guest.ResourceID() != step.current.ResourceID || execution.guest.Generation() == "" ||
		execution.guest.PIDNamespaceInode() == 0 || execution.guest.CgroupInode() == 0 {
		return nativeidentity.PhysicalIdentityRecord{}, ErrControl
	}
	if err := o.withManagedSurface(ctx, func() error {
		return o.api.VerifyRunningStorage(ctx, execution.prepared, o.quota, execution.quota, execution.guest)
	}); err != nil {
		return nativeidentity.PhysicalIdentityRecord{}, ErrControl
	}
	pidnsIno := execution.guest.PIDNamespaceInode()
	cgroupIno := execution.guest.CgroupInode()
	if pidnsIno == 0 || cgroupIno == 0 {
		return nativeidentity.PhysicalIdentityRecord{}, ErrControl
	}
	p := execution.parent
	physical := nativeidentity.PhysicalIdentityRecord{
		PermitID:          p.Envelope.PermitID,
		EnvelopeDigest:    p.EnvelopeDigest,
		ParentClaimID:     p.ClaimID,
		DomainID:          p.Envelope.DomainID,
		PolicyDigest:      p.Envelope.PolicyDigest,
		OwnerIncarnation:  o.epoch.incarnation,
		OwnerScopeSHA256:  o.epoch.scope.scopeHash(),
		NativeName:        p.Envelope.NativeName,
		CreateStepClaimID: execution.create.claim.ID,
		CreateOperationID: execution.create.current.OperationID,
		StartStepClaimID:  step.claim.ID,
		StartOperationID:  step.current.OperationID,
		ResourceID:        step.current.ResourceID,
		Generation:        execution.guest.Generation(),
		StorageBackend:    "zfs",
		Dataset:           execution.quota.Dataset(),
		DatasetGUID:       execution.quota.DatasetGUID(),
		PIDNamespaceInode: pidnsIno,
		CgroupInode:       cgroupIno,
	}
	if !physical.Valid() {
		return nativeidentity.PhysicalIdentityRecord{}, ErrControl
	}
	original := physical.IdentityRecord()
	if !original.Valid() || (execution.originalIdentity.Valid() && execution.originalIdentity != original) ||
		(execution.physicalIdentity.Valid() && execution.physicalIdentity != physical) {
		return nativeidentity.PhysicalIdentityRecord{}, ErrControl
	}
	execution.originalIdentity = original
	execution.physicalIdentity = physical
	return physical, nil
}
