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
	if o.retirementCustody == nil {
		return nil // Offline owner; installed startup independently requires custody.
	}
	req, err := createAttemptSpend(parent, claim, o.epoch.incarnation, writeranchor.Head{})
	if err != nil {
		return err
	}
	return o.reserveWriteAttempt(ctx, req)
}

func (o *executionOwner) reserveExistingWriteAttempt(ctx context.Context, parent admission.FreshNativeClaim, step, claimID, requestDigest, original string) error {
	if o.retirementCustody == nil {
		return nil
	}
	req, err := existingWriteAttemptSpend(parent, step, claimID, requestDigest, original, o.epoch.incarnation)
	if err != nil {
		return err
	}
	return o.reserveWriteAttempt(ctx, req)
}

// Each later step has one stable spend key for the original request. The
// commitment also binds its claim and verified original physical coordinates.
func existingWriteAttemptSpend(parent admission.FreshNativeClaim, step, claimID, requestDigest, original, generation string) (writeranchor.RetirementSpend, error) {
	if !hash(parent.Envelope.RequestKey) || !hash(parent.EnvelopeDigest) || !hash(parent.ClaimID) ||
		!permitID(parent.Envelope.PermitID) || !hash(claimID) || !hash(requestDigest) || !hash(original) || !hash(generation) {
		return writeranchor.RetirementSpend{}, ErrControl
	}
	switch step {
	case admission.NativeStart, admission.NativeRetireStop, "bootstrap":
	default:
		return writeranchor.RetirementSpend{}, ErrControl
	}
	return writeranchor.RetirementSpend{
		Generation:  generation,
		Allocation:  retirementCommitment("native-write-allocation/v1", parent.Envelope.RequestKey, step),
		Incarnation: retirementCommitment("native-write-attempt/v1", parent.Envelope.PermitID, parent.EnvelopeDigest, parent.ClaimID, claimID, requestDigest, original),
	}, nil
}

func (o *executionOwner) reserveWriteAttempt(ctx context.Context, req writeranchor.RetirementSpend) error {
	c := o.retirementCustody
	if ctx.Err() != nil || !o.retirementEnrolled(ctx) {
		return ErrControl
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held {
		return ErrControl
	}
	req.ExpectedHead = c.head
	if _, err := c.spendLocked(ctx, req); err != nil {
		return err
	}
	return o.checkManagedSurface(ctx)
}
