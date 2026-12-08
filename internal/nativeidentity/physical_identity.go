package nativeidentity

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// PhysicalIdentityRecord binds the exact CREATE and START operations of one
// guarded execution to the live owner incarnation, authoritative Incus UUID,
// root-disk generation, ZFS dataset + GUID, and held PID-namespace and cgroup
// kernel object inodes. It is minted only from the owner's in-memory held chain
// after VerifyRunningStorage succeeds, never from a name-based read or listing.
type PhysicalIdentityRecord struct {
	PermitID          string `json:"permit_id"`
	EnvelopeDigest    string `json:"envelope_digest"`
	ParentClaimID     string `json:"parent_claim_id"`
	DomainID          string `json:"domain_id"`
	PolicyDigest      string `json:"policy_digest"`
	OwnerIncarnation  string `json:"owner_incarnation"`
	OwnerScopeSHA256  string `json:"owner_scope_sha256"`
	NativeName        string `json:"native_name"`
	CreateStepClaimID string `json:"create_step_claim_id"`
	CreateOperationID string `json:"create_operation_id"`
	StartStepClaimID  string `json:"start_step_claim_id"`
	StartOperationID  string `json:"start_operation_id"`
	ResourceID        string `json:"resource_id"`
	Generation        string `json:"generation"`
	StorageBackend    string `json:"storage_backend"`
	Dataset           string `json:"dataset"`
	DatasetGUID       string `json:"dataset_guid"`
	PIDNamespaceInode uint64 `json:"pid_namespace_inode"`
	CgroupInode       uint64 `json:"cgroup_inode"`
}

type PhysicalIdentityObservation struct {
	record     PhysicalIdentityRecord
	serverLeaf string
	at         time.Time
	valid      bool
}

func (o PhysicalIdentityObservation) Valid() bool { return o.valid && !o.at.IsZero() }
func (o PhysicalIdentityObservation) Record() PhysicalIdentityRecord {
	if !o.Valid() {
		return PhysicalIdentityRecord{}
	}
	return o.record
}
func (o PhysicalIdentityObservation) ObservedAt() time.Time   { return o.at }
func (o PhysicalIdentityObservation) OwnerServerLeaf() string { return o.serverLeaf }

func (r PhysicalIdentityRecord) Valid() bool {
	zero64 := strings.Repeat("0", 64)
	guid, e := strconv.ParseUint(r.DatasetGUID, 10, 64)
	return e == nil && guid > 0 && strconv.FormatUint(guid, 10) == r.DatasetGUID &&
		validPermit(r.PermitID) && validHash(r.EnvelopeDigest) && validHash(r.ParentClaimID) &&
		validHash(r.DomainID) && validHash(r.PolicyDigest) &&
		validHash(r.OwnerIncarnation) && r.OwnerIncarnation != zero64 &&
		validHash(r.OwnerScopeSHA256) && r.OwnerScopeSHA256 != zero64 &&
		validName(r.NativeName) &&
		validHash(r.CreateStepClaimID) && validHash(r.StartStepClaimID) && r.CreateStepClaimID != r.StartStepClaimID &&
		validOperationID(r.CreateOperationID) && validOperationID(r.StartOperationID) && r.CreateOperationID != r.StartOperationID &&
		validOperationID(r.ResourceID) && r.ResourceID != "00000000-0000-0000-0000-000000000000" &&
		validOperationID(r.Generation) && r.Generation != "00000000-0000-0000-0000-000000000000" &&
		r.StorageBackend == "zfs" && validName(r.Dataset) && len(r.Dataset) <= 240 &&
		r.PIDNamespaceInode > 0 && r.CgroupInode > 0
}

func (r PhysicalIdentityRecord) IdentityRecord() IdentityRecord {
	return IdentityRecord{
		PermitID:          r.PermitID,
		EnvelopeDigest:    r.EnvelopeDigest,
		ParentClaimID:     r.ParentClaimID,
		DomainID:          r.DomainID,
		PolicyDigest:      r.PolicyDigest,
		NativeName:        r.NativeName,
		CreateStepClaimID: r.CreateStepClaimID,
		CreateOperationID: r.CreateOperationID,
		StartStepClaimID:  r.StartStepClaimID,
		StartOperationID:  r.StartOperationID,
		ResourceID:        r.ResourceID,
		Generation:        r.Generation,
		DatasetGUID:       r.DatasetGUID,
	}
}

var physicalIdentityFields = []string{
	"permit_id", "envelope_digest", "parent_claim_id",
	"domain_id", "policy_digest", "owner_incarnation", "owner_scope_sha256",
	"native_name", "create_step_claim_id", "create_operation_id",
	"start_step_claim_id", "start_operation_id",
	"resource_id", "generation", "storage_backend", "dataset", "dataset_guid",
	"pid_namespace_inode", "cgroup_inode",
}

// ObservePhysicalIdentity reads the owner's held physical-incarnation receipt
// for one exact START step claim under the pinned owner epoch.
func ObservePhysicalIdentity(ctx context.Context, c Configuration, startStepClaimID string) (PhysicalIdentityObservation, error) {
	if !validHash(startStepClaimID) || !validHash(c.ExpectedOwnerEpoch) || !validHash(c.ExpectedOwnerScope) {
		return PhysicalIdentityObservation{}, ErrObservation
	}
	data, at, e := readOwnerEvidence(ctx, c, "/v1/native/physical-identities/"+startStepClaimID)
	if e != nil {
		return PhysicalIdentityObservation{}, e
	}
	var r PhysicalIdentityRecord
	if strictEvidence(data, &r, physicalIdentityFields) != nil || !r.Valid() ||
		r.StartStepClaimID != startStepClaimID || r.DomainID != c.DomainID || r.PolicyDigest != c.PolicyDigest ||
		r.OwnerIncarnation != c.ExpectedOwnerEpoch || r.OwnerScopeSHA256 != c.ExpectedOwnerScope {
		return PhysicalIdentityObservation{}, ErrObservation
	}
	return PhysicalIdentityObservation{record: r, serverLeaf: c.OwnerServerLeaf, at: at, valid: true}, nil
}

// ExecutionRecoveryRecord reports the read-only claim progress held in memory by
// the pinned owner for one permit_id so a reconnected controller can reconcile
// an interrupted operation without ever issuing a second CREATE or START.
type ExecutionRecoveryRecord struct {
	PermitID          string `json:"permit_id"`
	EnvelopeDigest    string `json:"envelope_digest"`
	ParentClaimID     string `json:"parent_claim_id"`
	DomainID          string `json:"domain_id"`
	PolicyDigest      string `json:"policy_digest"`
	OwnerIncarnation  string `json:"owner_incarnation"`
	OwnerScopeSHA256  string `json:"owner_scope_sha256"`
	NativeName        string `json:"native_name"`
	CreateStepClaimID string `json:"create_step_claim_id"`
	CreateOutcome     string `json:"create_outcome"`
	BootstrapClaimID  string `json:"bootstrap_claim_id"`
	BootstrapOutcome  string `json:"bootstrap_outcome"`
	StartStepClaimID  string `json:"start_step_claim_id"`
	StartOutcome      string `json:"start_outcome"`
}

type ExecutionRecoveryObservation struct {
	record     ExecutionRecoveryRecord
	serverLeaf string
	at         time.Time
	valid      bool
}

func (o ExecutionRecoveryObservation) Valid() bool { return o.valid && !o.at.IsZero() }
func (o ExecutionRecoveryObservation) Record() ExecutionRecoveryRecord {
	if !o.Valid() {
		return ExecutionRecoveryRecord{}
	}
	return o.record
}
func (o ExecutionRecoveryObservation) ObservedAt() time.Time   { return o.at }
func (o ExecutionRecoveryObservation) OwnerServerLeaf() string { return o.serverLeaf }

func validStepProgress(claimID, outcome string, allowedOutcomes ...string) bool {
	if claimID == "" {
		return outcome == "absent"
	}
	if !validHash(claimID) {
		return false
	}
	for _, allowed := range allowedOutcomes {
		if outcome == allowed {
			return true
		}
	}
	return false
}

func (r ExecutionRecoveryRecord) Valid() bool {
	zero64 := strings.Repeat("0", 64)
	return validPermit(r.PermitID) && validHash(r.EnvelopeDigest) && validHash(r.ParentClaimID) &&
		validHash(r.DomainID) && validHash(r.PolicyDigest) &&
		validHash(r.OwnerIncarnation) && r.OwnerIncarnation != zero64 &&
		validHash(r.OwnerScopeSHA256) && r.OwnerScopeSHA256 != zero64 &&
		validName(r.NativeName) &&
		validStepProgress(r.CreateStepClaimID, r.CreateOutcome, "accepted", "succeeded", "failed", "unknown") &&
		validStepProgress(r.BootstrapClaimID, r.BootstrapOutcome, "verified", "unknown") &&
		validStepProgress(r.StartStepClaimID, r.StartOutcome, "accepted", "succeeded", "failed", "unknown")
}

var executionRecoveryFields = []string{
	"permit_id", "envelope_digest", "parent_claim_id",
	"domain_id", "policy_digest", "owner_incarnation", "owner_scope_sha256",
	"native_name", "create_step_claim_id", "create_outcome",
	"bootstrap_claim_id", "bootstrap_outcome",
	"start_step_claim_id", "start_outcome",
}

// ObserveExecutionRecovery reads the owner's held in-memory claim progress for
// permitID under the pinned owner epoch. Missing executions fail closed.
func ObserveExecutionRecovery(ctx context.Context, c Configuration, permitID string) (ExecutionRecoveryObservation, error) {
	if !validPermit(permitID) || !validHash(c.ExpectedOwnerEpoch) || !validHash(c.ExpectedOwnerScope) {
		return ExecutionRecoveryObservation{}, ErrObservation
	}
	data, at, e := readOwnerEvidence(ctx, c, "/v1/native/executions/"+permitID+"/recovery")
	if e != nil {
		return ExecutionRecoveryObservation{}, e
	}
	var r ExecutionRecoveryRecord
	if strictEvidence(data, &r, executionRecoveryFields) != nil || !r.Valid() ||
		r.PermitID != permitID || r.DomainID != c.DomainID || r.PolicyDigest != c.PolicyDigest ||
		r.OwnerIncarnation != c.ExpectedOwnerEpoch || r.OwnerScopeSHA256 != c.ExpectedOwnerScope {
		return ExecutionRecoveryObservation{}, ErrObservation
	}
	return ExecutionRecoveryObservation{record: r, serverLeaf: c.OwnerServerLeaf, at: at, valid: true}, nil
}
