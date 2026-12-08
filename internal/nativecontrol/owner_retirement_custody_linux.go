//go:build linux

package nativecontrol

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativequota"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

// EnrolledRetirement supplies the separately approved retirement client and
// checkpoint for an exact running owner. A guarded startup does not infer
// enrollment from either journal; reference data must be independently held.
type EnrolledRetirement func(context.Context, string, string) (*writeranchor.RetirementClient, writeranchor.Head, error)

type ownerRetirementCustody struct {
	mu     sync.Mutex
	enroll EnrolledRetirement
	client *writeranchor.RetirementClient
	head   writeranchor.Head
	held   bool
}

// AcceptedRetirementSpend is owner readback for one acknowledged reservation
// and one accepted physical DELETE. It is not release or disappearance proof.
type AcceptedRetirementSpend struct {
	Spend                writeranchor.RetirementSpend             `json:"spend"`
	Checkpoint           writeranchor.Head                        `json:"checkpoint"`
	AcceptanceCheckpoint writeranchor.Head                        `json:"acceptance_checkpoint"`
	Operation            nativeidentity.RetirementOperationRecord `json:"operation"`
}

func NewCustodyGuardedExecutionServer(api *nativeapi.Client, policy nativeapi.Policy, claims *ClaimClient, quota *nativequota.Reader, pools *nativequota.PoolReader, serverTLS, claimTLS *tls.Config, controllerLeaf string, enroll EnrolledRetirement) (*http.Server, error) {
	if enroll == nil {
		return nil, ErrControl
	}
	return buildExecutionServer(api, policy, claims, quota, pools, serverTLS, claimTLS, controllerLeaf, true, &ownerRetirementCustody{enroll: enroll}, nil)
}

func (o *executionOwner) retirementEnrolled(ctx context.Context) bool {
	c := o.retirementCustody
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held || !hash(o.epoch.incarnation) || !hash(o.epoch.scope.scopeHash()) {
		return false
	}
	if c.client != nil {
		return true
	}
	client, head, err := c.enroll(ctx, o.epoch.incarnation, o.epoch.scope.scopeHash())
	if err != nil || client == nil || head.Epoch == 0 || !hash(head.CheckpointSHA256) ||
		!client.MatchesOwnerEnrollment(o.epoch.incarnation, o.epoch.scope.scopeHash()) || client.VerifyCurrent(ctx, head) != nil {
		return false
	}
	c.client, c.head = client, head
	return true
}

func retirementCommitment(domain string, parts ...string) string {
	h := sha256.New()
	h.Write([]byte(domain + "\x00"))
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// DeriveRetirementSpend binds the original physical runner and owner to a
// retirement request. It is shared by the owner and writer verifier; it does
// not validate authorization or grant dispatch authority.
func DeriveRetirementSpend(physical nativeidentity.PhysicalIdentityRecord, head writeranchor.Head) (writeranchor.RetirementSpend, error) {
	if head.Epoch == 0 || !hash(head.CheckpointSHA256) {
		return writeranchor.RetirementSpend{}, ErrControl
	}
	a, i, err := retirementPhysicalCommitments(physical)
	if err != nil {
		return writeranchor.RetirementSpend{}, err
	}
	return writeranchor.RetirementSpend{ExpectedHead: head, Generation: physical.OwnerIncarnation, Allocation: a, Incarnation: i}, nil
}

// DeriveRetirementLookupIdentity uses the same physical commitments as the
// live owner; the caller must supply the immutable, independently held DELETE
// claim, not an operation ID or digest reconstructed from current Incus state.
func DeriveRetirementLookupIdentity(physical nativeidentity.PhysicalIdentityRecord, claimID string) (writeranchor.RetirementLookupIdentity, error) {
	if !hash(claimID) {
		return writeranchor.RetirementLookupIdentity{}, ErrControl
	}
	a, i, err := retirementPhysicalCommitments(physical)
	if err != nil {
		return writeranchor.RetirementLookupIdentity{}, err
	}
	return writeranchor.RetirementLookupIdentity{Allocation: a, Incarnation: i, Generation: physical.OwnerIncarnation, ClaimID: claimID}, nil
}

func retirementPhysicalCommitments(physical nativeidentity.PhysicalIdentityRecord) (string, string, error) {
	if !physical.Valid() {
		return "", "", ErrControl
	}
	raw, err := json.Marshal(physical)
	if err != nil {
		return "", "", ErrControl
	}
	return retirementCommitment("native-retirement-allocation/v1", physical.DomainID, physical.ResourceID, physical.CreateOperationID),
		retirementCommitment("native-retirement-incarnation/v1", string(raw)), nil
}

func (o *executionOwner) reserveRetirement(ctx context.Context, x *ownerExecution, in admission.NativeRetirementIntent) (*AcceptedRetirementSpend, error) {
	if !o.retirementEnrolled(ctx) {
		return nil, ErrControl
	}
	c := o.retirementCustody
	c.mu.Lock()
	defer c.mu.Unlock()
	physical := x.physicalIdentity
	if c.held || !physical.Valid() || physical.OwnerIncarnation != o.epoch.incarnation ||
		physical.OwnerScopeSHA256 != o.epoch.scope.scopeHash() || physical.PermitID != in.PermitID ||
		physical.DomainID != in.DomainID || physical.PolicyDigest != in.PolicyDigest ||
		physical.ResourceID != in.ResourceID || physical.Dataset != in.Dataset || physical.DatasetGUID != in.DatasetGUID ||
		physical.NativeName != in.NativeName {
		return nil, ErrControl
	}
	req, err := DeriveRetirementSpend(physical, c.head)
	if err != nil {
		return nil, ErrControl
	}
	return c.spendLocked(ctx, req)
}

func (c *ownerRetirementCustody) spendLocked(ctx context.Context, req writeranchor.RetirementSpend) (*AcceptedRetirementSpend, error) {
	head, err := c.client.Spend(ctx, req)
	if err != nil || ctx.Err() != nil {
		c.held = true
		return nil, ErrControl
	}
	c.head = head
	return &AcceptedRetirementSpend{Spend: req, Checkpoint: head}, nil
}

func (o *executionOwner) anchorRetirementAcceptance(ctx context.Context, receipt *AcceptedRetirementSpend, accepted nativeidentity.RetirementOperationRecord) error {
	c := o.retirementCustody
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held || c.client == nil || c.head != receipt.Checkpoint {
		c.held = true
		return ErrControl
	}
	head, err := c.client.RecordAccepted(ctx, receipt.Spend, receipt.Checkpoint, accepted)
	if err != nil || ctx.Err() != nil {
		c.held = true
		return ErrControl
	}
	c.head = head
	receipt.AcceptanceCheckpoint = head
	return nil
}
