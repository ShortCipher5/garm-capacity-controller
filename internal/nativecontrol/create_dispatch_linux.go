//go:build linux

package nativecontrol

import (
	"context"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusownerjournal"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// nativeCreateDispatch is a private one-operation qualification boundary.
// It cannot settle a claimed dispatch, retry, resume or enable another verb.
type nativeCreateDispatch struct {
	journal    *incusownerjournal.Journal
	checkpoint *nativeCreateCheckpoint
	scope      string
}

func guardedCreateScope(checkpoint *nativeCreateCheckpoint, id nativeapi.Identity) string {
	if checkpoint == nil || !id.Valid() || id.DomainID() != checkpoint.domain {
		return ""
	}
	return nativeidentity.Fingerprint([]byte(strings.Join([]string{
		"native-owner-create-dispatch/v1", id.DomainID(), id.ServerKey(), id.Origin(), id.Scope(),
		checkpoint.policy, checkpoint.owner,
	}, "\x00")))
}

// openNativeCreateDispatch only opens the already enrolled journal. It
// never initializes or replaces missing owner state. The opaque identity
// must come from the exact still-guarded native client; the expected lineage
// comes from trusted enrollment state, not an execution request.
func openNativeCreateDispatch(ctx context.Context, path, lineage string, checkpoint *nativeCreateCheckpoint, id nativeapi.Identity) (*nativeCreateDispatch, error) {
	scope := guardedCreateScope(checkpoint, id)
	if ctx == nil || ctx.Err() != nil || scope == "" || checkpoint.root == nil {
		return nil, ErrControl
	}
	j, err := incusownerjournal.Open(ctx, path, scope, lineage)
	if err != nil {
		return nil, ErrControl
	}
	return &nativeCreateDispatch{journal: j, checkpoint: checkpoint, scope: scope}, nil
}

func (g *nativeCreateDispatch) close() error { return g.journal.Close() }

func (g *nativeCreateDispatch) run(ctx context.Context, step *ownerStep, preparedDigest string, commit func(context.Context) error, create func(context.Context) (nativeapi.Operation, error)) (nativeapi.Operation, error) {
	if g == nil || g.journal == nil || g.checkpoint == nil || ctx == nil || ctx.Err() != nil ||
		step == nil || create == nil || commit == nil || !hash(preparedDigest) || step.claim.RequestDigest != preparedDigest {
		return nativeapi.Operation{}, ErrControl
	}
	r, claim := step.accepted, step.claim
	if !r.Valid() || r.Outcome != "unknown" || r.OperationID != "" || r.ResourceID != "" ||
		claim.Step != admission.NativeCreateStopped || claim.Step != r.Step || claim.ID != r.StepClaimID ||
		claim.ParentClaimID != r.ParentClaimID || claim.PermitID != r.PermitID || claim.EnvelopeDigest != r.EnvelopeDigest ||
		r.DomainID != g.checkpoint.domain || r.PolicyDigest != g.checkpoint.policy {
		return nativeapi.Operation{}, ErrControl
	}
	// Journal epoch 1 is the unregistered one-shot owner lane, not the central
	// controller reconciliation epoch. The central claim was consumed before
	// this method, and its exact ID and canonical body digest are bound here.
	intent := incusownerjournal.Intent{Epoch: 1, Request: claim.ID, PayloadDigest: preparedDigest}
	if g.journal.Accept(ctx, intent) != nil || g.journal.ClaimDispatch(ctx, intent) != nil || ctx.Err() != nil {
		// Never continue from a duplicate Accept, including after crash between
		// Accept and ClaimDispatch. An uncertain DB commit also stays unknown.
		return nativeapi.Operation{}, ErrControl
	}
	// The exact existing central mTLS authority is the last admission
	// boundary. No response (including a lost reply after central commit)
	// means no native call and no local retry.
	if commit(ctx) != nil || ctx.Err() != nil {
		return nativeapi.Operation{}, ErrControl
	}
	op, err := create(ctx)
	if err != nil || g.checkpoint.capture(step, op) != nil {
		// The initial reply or the checkpoint may have been lost. Retain the
		// dispatch claim; neither absence nor retry is permitted.
		return nativeapi.Operation{}, ErrControl
	}
	return op, nil
}
