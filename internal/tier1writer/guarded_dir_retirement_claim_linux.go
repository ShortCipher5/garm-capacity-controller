//go:build linux

package tier1writer

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const (
	RouteGuardedDirDrainTarget     = "/v1/tier1/dir/drain-target"
	RouteGuardedDirRetirementClaim = "/v1/tier1/dir/retirement-claim"
)

// GuardedDirIntakeReader is an independently commissioned enforcement
// capability. It positively observes closure and settlement of the named
// original, with a stable fence identifier. A caller-provided receipt or
// provider response cannot implement this contract by itself.
type GuardedDirIntakeReader interface {
	VerifyClosed(context.Context, admission.GuardedDirDrainTarget) (string, error)
}

func (s *Server) guardedDirOpening(ctx context.Context, lane GuardedDirWriterEnrollment, generation uint64, name string) (dirintake.ContinuityBinding, *dirintake.ContinuityEnvelope, error) {
	raw, err := s.store.ReadGuardedDirBrokerCommission(ctx, lane.Route, generation)
	var receipt dirintake.CommissionReceipt
	if err != nil || json.Unmarshal(raw, &receipt) != nil || receipt.Statement.RunnerName != name {
		return dirintake.ContinuityBinding{}, nil, dirintake.ErrContinuityBroken
	}
	stmt := receipt.Statement
	binding := dirintake.BindContinuity(lane.Route.Allocation, stmt.RunnerID, name)
	if err := lane.ContinuityPin.VerifyOpening(stmt.Continuity, binding, stmt.CommissionedAt); err != nil {
		return dirintake.ContinuityBinding{}, nil, err
	}
	return binding, stmt.Continuity, nil
}

func (s *Server) verifyGuardedDirIntake(ctx context.Context, lane GuardedDirWriterEnrollment, generation uint64, target admission.GuardedDirDrainTarget) (string, error) {
	if !lane.RequireContinuity {
		return lane.Intake.VerifyClosed(ctx, target)
	}
	reader, ok := lane.Intake.(interface {
		VerifyClosedForOpening(context.Context, admission.GuardedDirDrainTarget, dirintake.ContinuityEnvelope) (string, error)
	})
	if !ok {
		return "", dirintake.ErrContinuityBroken
	}
	binding, opening, err := s.guardedDirOpening(ctx, lane, generation, target.Original.PreStart.NativeName)
	if err != nil || binding.RunnerID != target.RunnerID {
		return "", dirintake.ErrContinuityBroken
	}
	return reader.VerifyClosedForOpening(ctx, target, *opening)
}

type guardedDirRetirementClaimRequest struct {
	GuardedDirRetainedDeleteRequest
	Challenge     string `json:"challenge"`
	Phase         string `json:"phase"`
	StopOperation string `json:"stop_operation,omitempty"`
	NamespaceExit string `json:"namespace_exit,omitempty"`
}

func (s *Server) serveDirRetirementClaim(w http.ResponseWriter, r *http.Request, peer string, failed func()) {
	ctx := r.Context()
	var in guardedDirRetirementClaimRequest
	if r.URL.Path == RouteGuardedDirDrainTarget {
		if _, err := decodeStrictJSON(w, r, &in.GuardedDirRetainedDeleteRequest); err != nil {
			failed()
			return
		}
	} else if _, err := decodeStrictJSON(w, r, &in); err != nil {
		failed()
		return
	}
	lane := s.dirEntry(in.RequestKey)
	if lane.Intake == nil || peer != lane.owner.OwnerClientLeaf {
		failed()
		return
	}
	target, err := s.store.ReadActiveGuardedDirDrainTarget(ctx, lane.Route, in.Generation, peer)
	if err != nil {
		failed()
		return
	}
	if r.URL.Path == RouteGuardedDirDrainTarget {
		writeJSON(w, http.StatusOK, target)
		return
	}
	fence, err := s.verifyGuardedDirIntake(ctx, lane, in.Generation, target)
	if err != nil || !isHexLen(fence, 32) {
		failed()
		return
	}
	epoch, err := nativeidentity.ObserveOwnerEpoch(ctx, lane.owner)
	if err != nil {
		failed()
		return
	}
	phase := admission.GuardedDirRetirementPhase{Target: target, Phase: in.Phase, IntakeFence: fence,
		StopOperation: in.StopOperation, NamespaceExit: in.NamespaceExit}
	claim, err := s.store.AuthorizeGuardedDirRetirement(ctx, lane.Route, in.Generation, peer, in.Challenge, phase, epoch, lane.CreateSigner)
	if err != nil {
		failed()
		return
	}
	writeJSON(w, http.StatusOK, claim)
}

func (c *Client) dirDrainTarget(ctx context.Context, generation uint64, key string) (admission.GuardedDirDrainTarget, error) {
	var out admission.GuardedDirDrainTarget
	in := GuardedDirRetainedDeleteRequest{Generation: generation, RequestKey: key}
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirDrainTarget, in, &out)
	return out, err
}

func (c *Client) dirRetirementClaim(ctx context.Context, in guardedDirRetirementClaimRequest) (admission.GuardedDirPhaseClaim, error) {
	var out admission.GuardedDirPhaseClaim
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirRetirementClaim, in, &out)
	return out, err
}
