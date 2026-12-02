package gateway

import (
	"context"
	"database/sql"
	"errors"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// RetirementSource is the trusted retirement-evidence producer for the guarded
// stock Incus provider. It is the only production component that mints the
// guarded_incus_retirement evidence class, and it does so by binding the
// durable retirement intent's original creation incarnation, never the object
// that currently answers to a reused name.
//
// The source feeds that bound evidence into the ledger's durable release-once
// transaction. It releases the shared slot only when every evidence boundary
// the ledger requires is met. Today no pinned stock GARM, provider or Incus
// read proves job/assignment closure, guest process settlement, storage
// reclamation or an independent writer fence for this backend, so those fact
// groups are derived as unproven and the transaction holds: the allocation
// stays fully charged and the precise outstanding gate is reported. A missing
// GARM row, a successful DELETE reply, an Incus 404 or a same-name replacement
// never releases the slot on its own.
type RetirementSource struct {
	store           *admission.SQLiteStore
	oneJobEphemeral map[string]bool
}

// NewRetirementSource binds the trusted source to the ledger. oneJobEphemeral
// lists the pools an operator has declared to run naturally exhausted one-job
// ephemeral runners; the declaration only selects which evidence boundary the
// held allocation reports first, never whether it releases.
func NewRetirementSource(store *admission.SQLiteStore, oneJobEphemeral []string) (*RetirementSource, error) {
	if store == nil {
		return nil, ErrPolicy
	}
	pools := map[string]bool{}
	for _, pool := range oneJobEphemeral {
		if pool == "" {
			return nil, ErrPolicy
		}
		pools[pool] = true
	}
	return &RetirementSource{store: store, oneJobEphemeral: pools}, nil
}

// retire drives one exact charged allocation through the release-once
// transaction. It never performs a destructive backend call: teardown of an
// unproven runner is refused, so a busy or replaced runner is never evicted.
func (s *RetirementSource) retire(ctx context.Context, req admission.Request) (DeletionReceipt, error) {
	// An immutable tombstone answers an exact retried delete without
	// re-attesting or moving accounting a second time.
	if released, err := s.store.LookupRelease(ctx, req.Key); err == nil {
		if released.Request == req {
			return DeletionReceipt{Outcome: DeletionAlreadyReleased, Request: req, ReleasedAt: released.ReleasedAt}, nil
		}
		return DeletionReceipt{}, ErrUnavailable
	} else if !errors.Is(err, sql.ErrNoRows) {
		return DeletionReceipt{}, ErrUnavailable
	}
	// Journal the held intent bound to the original incarnation before any
	// accounting attempt. Replays return the original record; a released or
	// unknown identity is refused here.
	if _, err := s.store.RequestRetirement(ctx, req); err != nil {
		return DeletionReceipt{}, ErrUnavailable
	}
	evidence, err := s.store.AttestGuardedIncusRetirement(ctx, req, admission.GuardedIncusRetirementScope{OneJobEphemeral: s.oneJobEphemeral[req.Pool]})
	if err != nil {
		return DeletionReceipt{}, ErrUnavailable
	}
	decision, err := s.store.ReleaseRetiredSlot(ctx, req, evidence)
	if err != nil {
		// Held: the allocation stays fully charged and no backend call was made.
		// The provider retries; the precise outstanding boundary is available
		// read-only through RetirementStatus.
		return DeletionReceipt{}, ErrUnavailable
	}
	if decision.Replay {
		return DeletionReceipt{Outcome: DeletionAlreadyReleased, Request: req, ReleasedAt: decision.ReleasedAt}, nil
	}
	return DeletionReceipt{Outcome: DeletionReleased, Request: req, ReleasedAt: decision.ReleasedAt}, nil
}

// RetirementStatus reports the precise outstanding evidence boundary for one
// exact charged allocation without moving accounting. It is a read-only
// diagnostic: the verdict is never by itself permission to release.
func (s *RetirementSource) RetirementStatus(ctx context.Context, req admission.Request) (admission.SlotReuseVerdict, error) {
	return s.store.GuardedIncusRetirementStatus(ctx, req, admission.GuardedIncusRetirementScope{OneJobEphemeral: s.oneJobEphemeral[req.Pool]})
}
