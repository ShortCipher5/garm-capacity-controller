//go:build linux

package nativecontrol

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

// The CREATE uniqueness key survives a restored controller issuing new claim
// and permit IDs for the same reserved stock request. The exact presented
// lineage still belongs in the independently retained attempt commitment.
func createAttemptSpend(parent admission.FreshNativeClaim, claim admission.NativeOperationClaim, generation string, head writeranchor.Head) (writeranchor.RetirementSpend, error) {
	env := parent.Envelope
	if !hash(env.RequestKey) || !hash(parent.EnvelopeDigest) || !hash(parent.ClaimID) ||
		!permitID(env.PermitID) || !hash(claim.ID) || !hash(env.BodyDigest) || !hash(generation) ||
		claim.Step != admission.NativeCreateStopped || claim.PermitID != env.PermitID ||
		claim.ParentClaimID != parent.ClaimID || claim.EnvelopeDigest != parent.EnvelopeDigest ||
		claim.RequestDigest != env.BodyDigest {
		return writeranchor.RetirementSpend{}, ErrControl
	}
	return writeranchor.RetirementSpend{
		ExpectedHead: head,
		Generation:   generation,
		Allocation:   retirementCommitment("native-create-allocation/v1", env.RequestKey),
		Incarnation:  retirementCommitment("native-create-attempt/v1", env.PermitID, parent.EnvelopeDigest, parent.ClaimID, claim.ID, claim.RequestDigest),
	}, nil
}

// Called under the managed surface lock directly before CREATE. A missing or
// lost spend response cannot authorize physical delivery. Once spent, an
// interrupted operation stays held for read-only reconciliation.
func (o *executionOwner) reserveCreateAttempt(ctx context.Context, parent admission.FreshNativeClaim, claim admission.NativeOperationClaim) error {
	c := o.retirementCustody
	if c == nil {
		return nil // Offline owner; installed startup independently requires custody.
	}
	if ctx.Err() != nil || !o.retirementEnrolled(ctx) {
		return ErrControl
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held {
		return ErrControl
	}
	req, err := createAttemptSpend(parent, claim, o.epoch.incarnation, c.head)
	if err != nil {
		return err
	}
	if _, err := c.spendLocked(ctx, req); err != nil {
		return err
	}
	return o.checkManagedSurface(ctx)
}
