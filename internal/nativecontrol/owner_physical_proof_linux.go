//go:build linux

package nativecontrol

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeretained"
)

func (o *executionOwner) servePhysicalProof(w http.ResponseWriter, r *http.Request, serverLeaf, ownerLeaf string) bool {
	if !strings.HasPrefix(r.URL.Path, nativeretained.PathPrefix) || !strings.HasSuffix(r.URL.Path, "/physical-proof") {
		return false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, nativeretained.PathPrefix), "/physical-proof")
	rawChallenge := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
	if r.Method != http.MethodGet || !hash(id) || r.URL.RawQuery != "" {
		http.Error(w, "exact physical-proof GET required", http.StatusBadRequest)
		return true
	}
	challenge, ok := o.takeEpochChallenge(rawChallenge)
	if !ok {
		http.Error(w, "fresh challenge required", http.StatusBadRequest)
		return true
	}
	if o == nil || o.api == nil || o.isFenced() || !o.epoch.scope.valid() || !hash(o.epoch.incarnation) || !hash(o.epoch.scope.scopeHash()) {
		http.Error(w, "owner physical proof unavailable; retain charges", http.StatusConflict)
		return true
	}
	began := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	joined, err := o.observeRetainedCgroupOriginal(ctx, o.epoch.scope, o.epoch.incarnation, challenge, id)
	if err != nil || !joined.proof.Fresh() {
		http.Error(w, "retained cgroup/retirement proof unavailable; retain charges", http.StatusConflict)
		return true
	}

	o.mu.Lock()
	x := o.retirementSteps[id]
	o.mu.Unlock()
	if x == nil {
		http.NotFound(w, r)
		return true
	}
	x.mu.Lock()
	defer x.mu.Unlock()

	if !x.physicalIdentity.Valid() || x.physicalIdentity.StorageBackend != "zfs" ||
		x.physicalIdentity.IdentityRecord() != joined.original ||
		x.retirement == nil || x.retirement.deleted == nil || x.retirement.deleted.claim.ID != id {
		http.Error(w, "physical identity chain unavailable; retain charges", http.StatusConflict)
		return true
	}
	step := x.retirement.deleted
	datasetAbsence, err := o.api.ConfirmReclaimedDatasetAbsence(ctx, x.prepared, x.datasetLife, x.reclamation)
	if err != nil || !datasetAbsence.Identity().Valid() ||
		datasetAbsence.ResourceID() != x.physicalIdentity.ResourceID ||
		datasetAbsence.Identity().Dataset() != x.physicalIdentity.Dataset ||
		datasetAbsence.Identity().GUID() != x.physicalIdentity.DatasetGUID {
		http.Error(w, "ZFS dataset absence proof unavailable; retain charges", http.StatusConflict)
		return true
	}
	nativeID, err := o.verifyLiveOwnerSurface(ctx)
	if err != nil {
		http.Error(w, "owner surface unavailable; retain charges", http.StatusConflict)
		return true
	}
	if err := o.checkManagedSurface(ctx); err != nil || o.isFenced() {
		http.Error(w, "owner surface fenced; retain charges", http.StatusConflict)
		return true
	}
	if _, err := o.snapshotOwnerEpoch(ctx, o.epoch.scope, o.epoch.incarnation, challenge); err != nil || time.Since(began) > 5*time.Second || !joined.proof.Fresh() {
		http.Error(w, "owner epoch drifted during physical proof; retain charges", http.StatusConflict)
		return true
	}
	ret := joined.proof.Retirement()
	ns := ret.Namespace()
	absent := ret.InstanceAbsence()
	storage := ret.Storage()
	root, pool := storage.Accounting().RootAccounting(), storage.Accounting().PoolAccounting()
	if joined.proof.CgroupInode() != x.physicalIdentity.CgroupInode ||
		ns.NamespaceInode() != x.physicalIdentity.PIDNamespaceInode ||
		datasetAbsence.Identity().Root() != root.Dataset() || datasetAbsence.Identity().RootGUID() != root.GUID() ||
		pool.Freeing() != 0 {
		http.Error(w, "physical kernel or pool freeing state incomplete; retain charges", http.StatusConflict)
		return true
	}

	d := nativeretained.PhysicalProofDescriptor{
		Version:               nativeretained.PhysicalProofVersion,
		Challenge:             rawChallenge,
		IssuedAt:              began.UTC(),
		OwnerIncarnation:      o.epoch.incarnation,
		OwnerScopeSHA256:      o.epoch.scope.scopeHash(),
		Owner:                 nativeidentity.Descriptor{DomainID: nativeID.DomainID(), PolicyDigest: o.api.PolicyDigest(), OwnerClientLeaf: ownerLeaf, OwnerServerLeaf: serverLeaf, NativeServerKey: nativeID.ServerKey(), NativeOrigin: nativeID.Origin(), NativeScope: nativeID.Scope(), NativeServerName: nativeID.ServerName(), NativeServerVersion: nativeID.ServerVersion()},
		Original:              x.physicalIdentity,
		Delete:                step.current,
		StorageBackend:        "zfs",
		CgroupInode:           joined.proof.CgroupInode(),
		CgroupRemoved:         true,
		CgroupObservedAt:      joined.proof.CgroupObservedAt(),
		NamespaceInode:        ns.NamespaceInode(),
		NamespaceTerminated:   ns.Terminated(),
		NamespaceObservedAt:   ns.ObservedAt(),
		InstanceAbsent:        absent.Valid(),
		InstanceObservedAt:    absent.ObservedAt(),
		DatasetIdentityAbsent: datasetAbsence.Identity().Valid(),
		DatasetObservedAt:     datasetAbsence.Identity().ObservedAt(),
		StorageObservedAt:     storage.ObservedAt(),
		RootGUID:              root.GUID(),
		RootQuotaBytes:        root.Quota(),
		RootUsedBytes:         root.Used(),
		RootAvailableBytes:    root.Available(),
		PoolGUID:              pool.GUID(),
		PoolLoadGUID:          pool.LoadGUID(),
		PoolFreeingBytes:      pool.Freeing(),
		PoolAllocatedBytes:    pool.Allocated(),
		PoolFreeBytes:         pool.Free(),
		PoolSizeBytes:         pool.Size(),
	}
	if nativeretained.ValidatePhysicalProofDescriptor(d) != nil || !joined.proof.Fresh() {
		http.Error(w, "physical proof descriptor invalid; retain charges", http.StatusConflict)
		return true
	}
	respond(w, http.StatusOK, d)
	return true
}
