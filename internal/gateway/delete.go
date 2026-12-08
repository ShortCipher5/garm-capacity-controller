package gateway

import (
	"context"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// DeletionOutcome is the durable disposition of one verified retirement
// request. Only DeletionReleased confirms the charge was freed; the other
// outcomes never claim deletion and are safe for the provider to retry.
type DeletionOutcome string

const (
	// DeletionReleased confirms the one committed release of the exact retired
	// allocation. Only the trusted retirement source produces it, and only
	// after every evidence boundary for the original incarnation is met.
	DeletionReleased DeletionOutcome = "released"
	// DeletionAlreadyReleased is returned only for an exact never-dispatched
	// cancellation. It maps to provider-common NotFound.
	DeletionAlreadyReleased DeletionOutcome = "already_released"
	// DeletionStillCharged is retained for historical wire compatibility.
	// Blocked physical retirement returns ErrUnavailable without a receipt.
	DeletionStillCharged DeletionOutcome = "release_failed_still_charged"
)

// DeletionReceipt is bounded outcome data only: no bootstrap, credentials,
// operation metadata or raw provider errors.
type DeletionReceipt struct {
	Outcome    DeletionOutcome
	Request    admission.Request
	ReleasedAt time.Time
}

// Delete recognizes exact never-dispatched cancellation. With no configured
// source, it keeps the original name-scoped, intent-only refusal. A configured
// source without a qualified observer refuses without writing intent or
// accounting. Only an observer bound to this store and declared runner class
// may enter the original-incarnation accounting path; it never issues DELETE.
func (f *Facade) Delete(ctx context.Context, controller, pool, name string) (DeletionReceipt, error) {
	if controller == "" || controller != f.controller || name == "" || strings.ContainsRune(name, 0) {
		return DeletionReceipt{}, ErrPolicy
	}
	if _, ok := f.pools[pool]; !ok {
		return DeletionReceipt{}, ErrPolicy
	}
	observedRetirement := f.retirement.canObserve(f.store, pool)
	if f.retirement != nil && !observedRetirement {
		// In diagnostics-only mode do not even take the legacy snapshot:
		// Snapshot may expire readiness or write its audit event.
		return DeletionReceipt{}, ErrUnavailable
	}
	state, err := f.store.Snapshot(ctx)
	if err != nil {
		return DeletionReceipt{}, ErrUnavailable
	}
	req, err := f.accountingRequest(ctx, state, name, pool, "")
	if err != nil {
		return DeletionReceipt{}, ErrPolicy
	}
	reservation, exists := state.Reservations[req.Key]
	if !exists {
		// Idempotent replay is answered from immutable tombstones only.
		if cancelled, err := f.store.LookupCancellation(ctx, req.Key); err == nil && cancelled.Request == req {
			// CancelUndispatched atomically proved this identity was never
			// dispatched and no resource was ever linked, so nothing exists
			// to delete; report the same idempotent absence as a release.
			return DeletionReceipt{Outcome: DeletionAlreadyReleased, Request: req}, nil
		}
		if observedRetirement {
			return DeletionReceipt{}, ErrUnavailable
		}
		return DeletionReceipt{}, ErrNotFound
	}
	if reservation.Request != req {
		return DeletionReceipt{}, ErrUnavailable
	}
	linked := 0
	for _, resource := range state.Inventory {
		if resource.ReservationKey == req.Key {
			if (!observedRetirement && resource.ID != name) || resource.Host != req.Host || resource.Pool != pool {
				return DeletionReceipt{}, ErrUnavailable
			}
			// The charged row may be keyed by the observed name or by the
			// scoped original-incarnation identity a qualified reconciliation
			// recorded. This pre-check only places the charge; the release-once
			// transaction is the authoritative incarnation guard and refuses a
			// row whose identity does not match the original subject.
			linked++
		}
	}
	if linked != 1 {
		if observedRetirement {
			// A missing link does not qualify an old tombstone as an ACK.
			return DeletionReceipt{}, ErrUnavailable
		}
		// Never dispatched, failed before physical proof, or already released:
		// this slice refuses to delete what the ledger cannot place.
		return DeletionReceipt{}, ErrNotFound
	}
	if observedRetirement {
		return f.retirement.retire(ctx, req)
	}
	// Persist only an incarnation-bound held intent. Missing original creation
	// evidence fails closed; do not reconstruct it from the current name.
	if _, err := f.store.RequestRetirement(ctx, req); err != nil {
		return DeletionReceipt{}, ErrUnavailable
	}
	if _, err := f.store.ClaimRetirement(ctx, req); err != nil {
		return DeletionReceipt{}, ErrUnavailable
	}
	// Claim is unconditionally denied today. Never mark deleting or call the backend. A name-based DELETE can
	// race job assignment or incarnation replacement before absence is read.
	return DeletionReceipt{}, ErrUnavailable
}
