package nativeidentity

import (
	"context"
	"strconv"
	"time"
)

// IdentityRecord is the versioned original-incarnation receipt. The owner
// mints it only from its held in-memory execution chain: the exact CREATE and
// START step claims and operation IDs, the physical instance UUID captured
// under full compiled-spec equality, the root-disk generation read on both
// sides of the held PID/cgroup observation, and the dataset GUID from the
// bracketed stopped-quota read. It is never reconstructed from a name, tag,
// listing or a later lookup, and it grants no release or DELETE authority.
type IdentityRecord struct {
	PermitID          string `json:"permit_id"`
	EnvelopeDigest    string `json:"envelope_digest"`
	ParentClaimID     string `json:"parent_claim_id"`
	DomainID          string `json:"domain_id"`
	PolicyDigest      string `json:"policy_digest"`
	NativeName        string `json:"native_name"`
	CreateStepClaimID string `json:"create_step_claim_id"`
	CreateOperationID string `json:"create_operation_id"`
	StartStepClaimID  string `json:"start_step_claim_id"`
	StartOperationID  string `json:"start_operation_id"`
	ResourceID        string `json:"resource_id"`
	Generation        string `json:"generation"`
	DatasetGUID       string `json:"dataset_guid"`
}

type IdentityObservation struct {
	record     IdentityRecord
	serverLeaf string
	at         time.Time
	valid      bool
}

func (o IdentityObservation) Valid() bool { return o.valid && !o.at.IsZero() }
func (o IdentityObservation) Record() IdentityRecord {
	if !o.Valid() {
		return IdentityRecord{}
	}
	return o.record
}
func (o IdentityObservation) ObservedAt() time.Time   { return o.at }
func (o IdentityObservation) OwnerServerLeaf() string { return o.serverLeaf }

// Valid checks record shape only; it does not manufacture an Observation.
func (r IdentityRecord) Valid() bool {
	guid, e := strconv.ParseUint(r.DatasetGUID, 10, 64)
	return e == nil && guid > 0 && strconv.FormatUint(guid, 10) == r.DatasetGUID &&
		validPermit(r.PermitID) && validHash(r.EnvelopeDigest) && validHash(r.ParentClaimID) &&
		validHash(r.DomainID) && validHash(r.PolicyDigest) && validName(r.NativeName) &&
		validHash(r.CreateStepClaimID) && validHash(r.StartStepClaimID) && r.CreateStepClaimID != r.StartStepClaimID &&
		validOperationID(r.CreateOperationID) && validOperationID(r.StartOperationID) && r.CreateOperationID != r.StartOperationID &&
		validOperationID(r.ResourceID) && r.ResourceID != "00000000-0000-0000-0000-000000000000" &&
		validOperationID(r.Generation) && r.Generation != "00000000-0000-0000-0000-000000000000"
}

var identityFields = []string{"permit_id", "envelope_digest", "parent_claim_id", "domain_id", "policy_digest", "native_name", "create_step_claim_id", "create_operation_id", "start_step_claim_id", "start_operation_id", "resource_id", "generation", "dataset_guid"}

// ObserveIdentity reads the versioned incarnation receipt for one exact START
// step claim from the pinned owner. The owner serves it only while its held
// execution chain is intact; a missing or inconsistent chain is an error, never
// a partial receipt.
func ObserveIdentity(ctx context.Context, c Configuration, startStepClaimID string) (IdentityObservation, error) {
	if !validHash(startStepClaimID) {
		return IdentityObservation{}, ErrObservation
	}
	data, at, e := readOwnerEvidence(ctx, c, "/v1/native/identities/"+startStepClaimID)
	if e != nil {
		return IdentityObservation{}, e
	}
	var r IdentityRecord
	if strictEvidence(data, &r, identityFields) != nil || !r.Valid() || r.StartStepClaimID != startStepClaimID || r.DomainID != c.DomainID || r.PolicyDigest != c.PolicyDigest {
		return IdentityObservation{}, ErrObservation
	}
	return IdentityObservation{record: r, serverLeaf: c.OwnerServerLeaf, at: at, valid: true}, nil
}
