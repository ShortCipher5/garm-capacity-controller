//go:build linux

package nativecontrol

import (
	"context"
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func (o *executionOwner) serveCurrentIncarnation(w http.ResponseWriter, r *http.Request, permit string) {
	if o == nil || r == nil || r.Method != http.MethodGet || !permitID(permit) {
		http.NotFound(w, r)
		return
	}
	rawChallenge := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
	challenge, ok := o.takeEpochChallenge(rawChallenge)
	if !ok {
		http.Error(w, "fresh challenge required", http.StatusBadRequest)
		return
	}
	if o.isFenced() || !o.epoch.scope.valid() || !hash(o.epoch.incarnation) || !hash(o.epoch.scope.scopeHash()) {
		http.Error(w, "owner epoch unavailable", http.StatusConflict)
		return
	}
	if _, err := o.snapshotOwnerEpoch(r.Context(), o.epoch.scope, o.epoch.incarnation, challenge); err != nil {
		http.Error(w, "owner surface unavailable", http.StatusConflict)
		return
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
	if execution.create == nil || execution.create.current.Outcome != "succeeded" ||
		execution.start == nil || execution.start.current.Outcome != "succeeded" ||
		!execution.quota.Valid() || execution.guest.ResourceID() == "" || execution.guest.Generation() == "" ||
		execution.guest.PIDNamespaceInode() == 0 || execution.guest.CgroupInode() == 0 {
		http.Error(w, "held incarnation incomplete", http.StatusConflict)
		return
	}
	var live nativeapi.LiveIncarnationStorage
	var containerState string
	err := o.withManagedSurface(r.Context(), func() error {
		ctx := r.Context()
		runningStorage, runErr := o.api.ObserveLiveRunningStorage(ctx, execution.prepared, o.quota, execution.quota, execution.guest)
		if runErr == nil {
			live = runningStorage
			containerState = "running"
			return nil
		}
		stoppedStorage, stopErr := o.api.ObserveLiveStoppedStorage(ctx, execution.prepared, o.quota, execution.quota, execution.guest)
		if stopErr != nil {
			return stopErr
		}
		live = stoppedStorage
		containerState = "stopped_exited"
		return nil
	})
	if err != nil {
		http.Error(w, "live incarnation drifted or unavailable", http.StatusConflict)
		return
	}
	if _, err := o.snapshotOwnerEpoch(context.Background(), o.epoch.scope, o.epoch.incarnation, challenge); err != nil {
		http.Error(w, "owner epoch drifted", http.StatusConflict)
		return
	}
	pidnsIno := execution.guest.PIDNamespaceInode()
	cgroupIno := execution.guest.CgroupInode()
	p := execution.parent
	rec := nativeidentity.CurrentIncarnationRecord{
		PermitID:          p.Envelope.PermitID,
		DomainID:          p.Envelope.DomainID,
		PolicyDigest:      p.Envelope.PolicyDigest,
		OwnerIncarnation:  o.epoch.incarnation,
		OwnerScopeSHA256:  o.epoch.scope.scopeHash(),
		NativeName:        p.Envelope.NativeName,
		CreateOperationID: execution.create.op.ID(),
		StartOperationID:  execution.start.op.ID(),
		ResourceID:        live.ResourceID(),
		Generation:        live.Generation(),
		StorageBackend:    "zfs",
		Dataset:           live.Dataset(),
		DatasetGUID:       live.DatasetGUID(),
		PIDNamespaceInode: pidnsIno,
		CgroupInode:       cgroupIno,
		ContainerState:    containerState,
		Challenge:         rawChallenge,
	}
	if !rec.Valid() || (execution.physicalIdentity.Valid() &&
		(rec.ResourceID != execution.physicalIdentity.ResourceID ||
			rec.Generation != execution.physicalIdentity.Generation ||
			rec.Dataset != execution.physicalIdentity.Dataset ||
			rec.DatasetGUID != execution.physicalIdentity.DatasetGUID ||
			rec.PIDNamespaceInode != execution.physicalIdentity.PIDNamespaceInode ||
			rec.CgroupInode != execution.physicalIdentity.CgroupInode)) {
		http.Error(w, "live incarnation conflicts with held original", http.StatusConflict)
		return
	}
	respond(w, http.StatusOK, rec)
}
