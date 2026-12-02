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
// the ledger requires is met. The runtime boundaries are derived by the
// installed admission.GuardedIncusRetirementObserver; production wiring
// installs none because no pinned stock GARM, provider or Incus read
// establishes job/assignment closure, guest process settlement, storage
// reclamation or an independent writer fence for this backend. With no
// observer every runtime boundary derives unproven and the transaction holds:
// the allocation stays fully charged and the precise outstanding gate is
// reported. A missing GARM row, a successful DELETE reply, an Incus 404 or a
// same-name replacement never releases the slot on its own.
type RetirementSource struct {
	store           *admission.SQLiteStore
	oneJobEphemeral map[string]bool
	observer        admission.GuardedIncusRetirementObserver
}

// NewRetirementSource binds the trusted source to the ledger with no runtime
// observer installed, the only production wiring: every runtime evidence
// boundary derives unproven and retirement holds fully charged.
// oneJobEphemeral lists the pools an operator has declared to run naturally
// exhausted one-job ephemeral runners; the declaration only selects which
// evidence boundary the held allocation reports first, never whether it
// releases.
func NewRetirementSource(store *admission.SQLiteStore, oneJobEphemeral []string) (*RetirementSource, error) {
	return NewRetirementSourceWithObserver(store, oneJobEphemeral, nil)
}

// NewRetirementSourceWithObserver additionally installs the observer that
// derives the runtime evidence boundaries from authoritative reads of the
// original incarnation. It exists for offline qualification and disposable
// fixtures: installing an observer asserts its reads satisfy the per-boundary
// contract in docs/verified-runner-retirement.md, and no such stock GARM or
// Incus read is currently qualified, so production wiring never installs one.
func NewRetirementSourceWithObserver(store *admission.SQLiteStore, oneJobEphemeral []string, observer admission.GuardedIncusRetirementObserver) (*RetirementSource, error) {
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
	return &RetirementSource{store: store, oneJobEphemeral: pools, observer: observer}, nil
}

func (s *RetirementSource) canObserve(store *admission.SQLiteStore, pool string) bool {
	return s != nil && store != nil && s.store == store && s.observer != nil && s.oneJobEphemeral[pool]
}

// retire drives one exact charged allocation through the release-once
// transaction. It never performs a destructive backend call: teardown of an
// unproven runner is refused, so a busy or replaced runner is never evicted.
// Historical release rows are not a qualified provider acknowledgement.
func (s *RetirementSource) retire(ctx context.Context, req admission.Request) (DeletionReceipt, error) {
	if s == nil || !s.canObserve(s.store, req.Pool) {
		return DeletionReceipt{}, ErrUnavailable
	}
	// Other releases share this ledger. A historical row is only a reason
	// to refuse re-attesting or moving accounting, never a guarded ACK.
	if _, err := s.store.LookupRelease(ctx, req.Key); !errors.Is(err, sql.ErrNoRows) {
		return DeletionReceipt{}, ErrUnavailable
	}
	// Journal the held intent bound to the original incarnation before any
	// accounting attempt. Replays return the original record; a released or
	// unknown identity is refused here.
	if _, err := s.store.RequestRetirement(ctx, req); err != nil {
		return DeletionReceipt{}, ErrUnavailable
	}
	// Durably mark the exact reservation deleting while it stays fully
	// charged: the provider asked for retirement, and the release-once
	// transaction only commits against this recorded state. The mark is
	// idempotent across retries and restart and never dispatches a backend
	// call.
	if _, err := s.store.MarkDeleting(ctx, req); err != nil {
		return DeletionReceipt{}, ErrUnavailable
	}
	evidence, err := s.store.AttestGuardedIncusRetirement(ctx, req, admission.GuardedIncusRetirementScope{OneJobEphemeral: s.oneJobEphemeral[req.Pool]}, s.observer)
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
		// The accounting replay protects against duplicate credit. It does
		// not independently qualify a provider acknowledgement.
		return DeletionReceipt{}, ErrUnavailable
	}
	return DeletionReceipt{Outcome: DeletionReleased, Request: req, ReleasedAt: decision.ReleasedAt}, nil
}

// RetirementStatus reports the precise outstanding evidence boundary for one
// exact charged allocation without moving accounting. It is a read-only
// diagnostic: the verdict is never by itself permission to release.
func (s *RetirementSource) RetirementStatus(ctx context.Context, req admission.Request) (admission.SlotReuseVerdict, error) {
	return s.store.GuardedIncusRetirementStatus(ctx, req, admission.GuardedIncusRetirementScope{OneJobEphemeral: s.oneJobEphemeral[req.Pool]}, s.observer)
}
