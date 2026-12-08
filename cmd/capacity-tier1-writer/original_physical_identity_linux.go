//go:build linux

package main

import (
	"errors"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

var errOriginalPhysicalIdentityMismatch = errors.New("guarded CREATE record does not match the original physical identity")

// reconstructOriginalPhysicalIdentity consumes only a GuardedStockCreateRecord
// returned by the canonical admission ledger. It does not authenticate an
// arbitrary record, query current Incus state, or prove physical disappearance.
func reconstructOriginalPhysicalIdentity(r admission.GuardedStockCreateRecord) (nativeidentity.PhysicalIdentityRecord, error) {
	i, b, h, id := r.Intent, r.Physical, r.Handle, r.Identity.Record
	if i.Host == "" || i.HostBindingSequence <= 0 || i.DomainBindingSequence <= 0 ||
		i.RequestKey == "" || i.RunnerID <= 0 || i.StockSourceIdentity == "" || i.StockInstanceID == "" ||
		h.Handle.String() == "" || b.Handle != h.Handle || h.Authority != i.Authority || b.Authority != i.Authority ||
		i.RequestKey != b.RequestKey || i.RequestKey != h.RequestKey ||
		i.Host != b.Host || i.HostBindingSequence != b.HostBindingSequence ||
		i.DomainBindingSequence != b.DomainBindingSequence || i.DomainID != b.DomainID ||
		i.OwnerIncarnation != b.OwnerIncarnation || i.OwnerScopeSHA256 != b.OwnerScopeSHA256 ||
		i.StockSourceIdentity != b.StockSourceIdentity || i.StockInstanceID != b.StockInstanceID || i.RunnerID != b.RunnerID ||
		i.PermitID != b.PermitID || i.PermitID != h.PermitID || i.NativeName != b.NativeName || i.NativeName != h.NativeName ||
		i.EnvelopeDigest != id.EnvelopeDigest || b.ResourceID != h.ResourceID ||
		b.CreateOperationID != h.CreateOperationID || b.StartOperationID != h.StartOperationID ||
		i.StockSourceIdentity != h.StockSourceIdentity || i.StockInstanceID != h.StockInstanceID {
		return nativeidentity.PhysicalIdentityRecord{}, errOriginalPhysicalIdentityMismatch
	}
	p := nativeidentity.PhysicalIdentityRecord{
		PermitID: b.PermitID, EnvelopeDigest: id.EnvelopeDigest, ParentClaimID: id.ParentClaimID,
		DomainID: b.DomainID, PolicyDigest: b.PolicyDigest, OwnerIncarnation: b.OwnerIncarnation,
		OwnerScopeSHA256: b.OwnerScopeSHA256, NativeName: b.NativeName,
		CreateStepClaimID: b.CreateStepClaimID, CreateOperationID: b.CreateOperationID,
		StartStepClaimID: b.StartStepClaimID, StartOperationID: b.StartOperationID,
		ResourceID: b.ResourceID, Generation: b.Generation, StorageBackend: b.StorageBackend,
		Dataset: b.Dataset, DatasetGUID: b.DatasetGUID, PIDNamespaceInode: b.PIDNamespaceInode, CgroupInode: b.CgroupInode,
	}
	if !p.Valid() || p.IdentityRecord() != id {
		return nativeidentity.PhysicalIdentityRecord{}, errOriginalPhysicalIdentityMismatch
	}
	return p, nil
}
