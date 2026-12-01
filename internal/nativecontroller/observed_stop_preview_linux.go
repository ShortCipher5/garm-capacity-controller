//go:build linux

package nativecontroller

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// commitObservedPreviewStop is a disposable-fixture-only boundary. The owner
// must have sealed and already submitted the sole STOP through its guarded
// lifecycle. This helper can only observe and commit receipts for that existing
// exact claim. It never POSTs, calls Retire, or obtains DELETE/release authority.
// A failed observation leaves the charged instance quarantined for the harness.
func (c *Coordinator) commitObservedPreviewStop(ctx context.Context, permit, claimID string) (admission.NativeRetirementReceipt, error) {
	var none admission.NativeRetirementReceipt
	if c == nil || c.store == nil || ctx == nil || ctx.Err() != nil || permit == "" || claimID == "" || c.timeout <= 0 || c.poll <= 0 {
		return none, ErrConfiguration
	}
	if c.store.RuntimeLineageBound() {
		return none, ErrUnqualified
	}
	wait, cancel := context.WithTimeout(ctx, min(c.timeout, 10*time.Second))
	defer cancel()

	intent, _, err := c.store.LookupNativeRetirement(wait, permit)
	if err != nil || intent.PermitID != permit || intent.DomainID != c.owner.DomainID || intent.PolicyDigest != c.policy.Digest() {
		return none, ErrUnknown
	}
	claim, err := c.store.LookupNativeRetirementClaim(wait, permit, admission.NativeRetireStop)
	if err != nil || claim.ID != claimID {
		return none, ErrUnknown
	}
	var observedAccepted *nativeidentity.RetirementOperationRecord
	for wait.Err() == nil {
		// Do not accept or add proof after ordinary retirement advanced. The
		// final staging transaction separately enforces the no-DELETE fence.
		if _, err := c.store.LookupNativeRetirementClaim(wait, permit, admission.NativeRetireDelete); !errors.Is(err, sql.ErrNoRows) {
			return none, ErrUnknown
		}
		for _, outcome := range []string{"unknown", "failed", "succeeded"} {
			r, err := c.store.LookupNativeRetirementReceipt(wait, claim.ID, outcome)
			if err == nil {
				if outcome != "succeeded" || (observedAccepted != nil && observedAccepted.OperationID != r.Record.OperationID) || wait.Err() != nil {
					return none, ErrUnknown
				}
				return r, nil
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return none, ErrUnknown
			}
		}
		accepted, aerr := c.store.LookupNativeRetirementReceipt(wait, claim.ID, "accepted")
		if aerr == nil {
			observedAccepted = &accepted.Record
		} else if !errors.Is(aerr, sql.ErrNoRows) {
			return none, ErrUnknown
		} else if a, observeErr := nativeidentity.ObserveRetirementOperation(wait, c.owner, claim.ID); observeErr == nil {
			if c.store.RecordNativeRetirementOperation(wait, a) != nil {
				return none, ErrUnknown
			}
			record := a.Record()
			observedAccepted = &record
		}
		if t, observeErr := nativeidentity.ObserveRetirementTerminal(wait, c.owner, claim.ID); observeErr == nil {
			r := t.Record()
			if r.Outcome == "succeeded" && (observedAccepted == nil || observedAccepted.OperationID != r.OperationID) {
				return none, ErrUnknown
			}
			if c.store.RecordNativeRetirementOperation(wait, t) != nil || r.Outcome != "succeeded" {
				return none, ErrUnknown
			}
			// Re-enter through canonical ledger lookup. A positive owner TLS
			// response alone is not a committed controller receipt.
			continue
		}
		timer := time.NewTimer(c.poll)
		select {
		case <-wait.Done():
			timer.Stop()
			return none, ErrUnknown
		case <-timer.C:
		}
	}
	return none, ErrUnknown
}
