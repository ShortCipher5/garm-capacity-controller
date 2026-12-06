//go:build linux

package nativecontroller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// RetirementResult is native operation history, never physical absence or a
// capacity refund. Successful DELETE still leaves the original reservation charged.
type RetirementResult struct {
	PermitID          string
	StopState         string
	DeleteState       string
	ReleaseAuthorized bool
}

// Retire joins an existing terminal-job/root-fence receipt to one-use native
// STOP and DELETE. Restart recovery reads canonical claims and owner history; it
// never resubmits a step after a claim exists, even if its HTTP response was lost.
// Production runtime authority remains refused independently by the ledger.
func (c *Coordinator) Retire(ctx context.Context, permit string) (RetirementResult, error) {
	result := RetirementResult{PermitID: permit}
	if c == nil || c.store == nil {
		return result, ErrConfiguration
	}
	if storeRefusedForNative(c.store) {
		return result, ErrUnqualified
	}
	if c.ownerEpoch != nil {
		if _, err := c.VerifyOwnerReconnect(ctx); err != nil {
			return result, ErrUnknown
		}
	}
	intent, _, e := c.store.LookupNativeRetirement(ctx, permit)
	if errors.Is(e, sql.ErrNoRows) {
		observation, oe := nativeidentity.ObserveProtectedJournal(ctx, c.owner, permit)
		if oe != nil {
			return result, ErrUnknown
		}
		intent, e = c.store.RequestNativeRetirement(ctx, permit, observation, c.policy)
	}
	if e != nil || intent.DomainID != c.owner.DomainID || intent.PolicyDigest != c.policy.Digest() || intent.PermitID != permit {
		return result, ErrUnknown
	}
	result.StopState, e = c.retireStep(ctx, intent, admission.NativeRetireStop)
	if e != nil {
		return result, e
	}
	result.DeleteState, e = c.retireStep(ctx, intent, admission.NativeRetireDelete)
	return result, e
}

func (c *Coordinator) retireStep(ctx context.Context, intent admission.NativeRetirementIntent, step string) (string, error) {
	claim, e := c.store.LookupNativeRetirementClaim(ctx, intent.PermitID, step)
	if errors.Is(e, sql.ErrNoRows) {
		body, be := json.Marshal(intent)
		if be != nil {
			return "unknown", ErrUnknown
		}
		if err := c.verifyFirstRetirementMutation(ctx); err != nil {
			return "unknown", err
		}
		// A lost response is not permission to POST again. The canonical owner claim
		// may already exist; read it even when the HTTP exchange failed.
		id, postErr := c.post(ctx, "/v1/native/executions/"+intent.PermitID+"/retire-"+step, body, "retirement_claim_id")
		claim, e = c.store.LookupNativeRetirementClaim(ctx, intent.PermitID, step)
		if e != nil || (postErr == nil && id != claim.ID) {
			return "unknown", ErrUnknown
		}
	}
	if e != nil {
		return "unknown", ErrUnknown
	}
	phase, e := c.store.LookupClaimedNativeRetirementPhase(ctx, intent, claim)
	if e != nil {
		return "unknown", ErrUnknown
	}
	if kind := phase.Terminal.Record.Outcome; kind != "" {
		if kind == "succeeded" {
			return kind, nil
		}
		return kind, ErrUnknown
	}
	savedAccepted := phase.Accepted
	haveAccepted := savedAccepted.Record.Outcome == "accepted"
	wait, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	for {
		// Preserve the immutable accepted operation before any successful terminal
		// receipt. An actual unknown terminal may exist without accepted ACK.
		accepted, ae := nativeidentity.ObserveRetirementOperation(wait, c.owner, claim.ID)
		if ae == nil {
			if haveAccepted {
				if accepted.Record() != savedAccepted.Record {
					return "unknown", ErrUnknown
				}
			} else {
				if e := c.store.RecordNativeRetirementOperation(wait, accepted); e != nil {
					return "unknown", ErrUnknown
				}
				savedAccepted.Record = accepted.Record()
				haveAccepted = true
			}
		}
		terminal, te := nativeidentity.ObserveRetirementTerminal(wait, c.owner, claim.ID)
		if te == nil && !haveAccepted && terminal.Record().Outcome != "unknown" {
			// The owner can report a terminal result before we have its accepted
			// receipt. Another reader may already have persisted acceptance.
			phase, e := c.store.LookupClaimedNativeRetirementPhase(wait, intent, claim)
			if e != nil {
				return "unknown", ErrUnknown
			}
			savedAccepted = phase.Accepted
			haveAccepted = savedAccepted.Record.Outcome == "accepted"
		}
		if te == nil && (haveAccepted || terminal.Record().Outcome == "unknown") {
			if e := c.store.RecordNativeRetirementOperation(wait, terminal); e != nil {
				return "unknown", ErrUnknown
			}
			state := terminal.Record().Outcome
			if state == "succeeded" {
				return state, nil
			}
			return state, ErrUnknown
		}
		// Polling is read-only. Transport failure, pending, malformed or absent
		// observations cannot authorize another mutation or a capacity release.
		timer := time.NewTimer(c.poll)
		select {
		case <-wait.Done():
			timer.Stop()
			return "unknown", ErrUnknown
		case <-timer.C:
		}
	}
}

// ReleaseRetired drives the exact original runner's slot release after the
// canonical retirement completed. It reads the verified retained diagnostics
// live from the pinned owner and commits the release in one ledger
// transaction bound to the opaque original handle. Any uncertainty keeps the
// charge; a released identity is never released twice.
func (c *Coordinator) ReleaseRetired(ctx context.Context, permit string, authority admission.StockProviderAuthority, handle stockhandle.Handle) (admission.Release, error) {
	if c == nil || c.store == nil || ctx == nil || ctx.Err() != nil {
		return admission.Release{}, ErrConfiguration
	}
	if c.store.RuntimeLineageBound() {
		return admission.Release{}, ErrUnqualified
	}
	diagnostics, e := c.ObserveRetirementDiagnostics(ctx, permit)
	if e != nil {
		return admission.Release{}, ErrUnknown
	}
	release, e := c.store.ReleaseOriginalStockRunner(ctx, authority, handle, diagnostics)
	if e != nil {
		return admission.Release{}, ErrUnknown
	}
	return release, nil
}

func freezeRetirementArmed(owner nativeidentity.Configuration, expected *nativecontrol.RetirementArmedExpectation) (*nativecontrol.RetirementArmedExpectation, error) {
	if expected == nil {
		return nil, nil
	}
	if !hash(owner.ExpectedOwnerEpoch) || !hash(owner.ExpectedOwnerScope) ||
		expected.Binding.Scope != owner.ExpectedOwnerScope ||
		!hash(expected.Binding.Authority) || !hash(expected.Binding.Lineage) ||
		!hash(expected.OwnerSPKISHA256) || !hash(expected.CustodianSPKISHA256) ||
		expected.OwnerSPKISHA256 == expected.CustodianSPKISHA256 || expected.CustodianEndpoint == "" {
		return nil, ErrConfiguration
	}
	frozen := *expected
	return &frozen, nil
}

// verifyFirstRetirementMutation guards the first STOP and the first DELETE,
// never read-only reconciliation of an already claimed step. The owner still
// enforces the exact original operation and its own write custody.
func (c *Coordinator) verifyFirstRetirementMutation(ctx context.Context) error {
	if !c.store.ActiveTier1WriterBound() {
		return nil
	}
	if ctx == nil || ctx.Err() != nil || c.retirementCustody == nil ||
		c.retirementArmed == nil || c.ownerEpoch == nil ||
		c.owner.ExpectedOwnerEpoch != c.ownerEpoch.OwnerIncarnation ||
		c.owner.ExpectedOwnerScope != c.ownerEpoch.OwnerScopeSHA256 ||
		c.retirementArmed.Binding.Scope != c.ownerEpoch.OwnerScopeSHA256 {
		return ErrRetirementCustodyHold
	}
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := nativecontrol.VerifyRetirementArmed(probe, c.owner, *c.retirementArmed); err != nil || probe.Err() != nil {
		return ErrRetirementCustodyHold
	}
	return nil
}
