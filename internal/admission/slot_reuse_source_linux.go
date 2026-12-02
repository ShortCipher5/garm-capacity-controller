package admission

import (
	"context"
	"database/sql"
	"errors"
)

// SlotReuseSourceGuardedIncus is the production evidence class minted only by
// the guarded stock Incus provider's trusted retirement source. Unlike a test
// fixture class, evidence carrying this class is accepted by ClassifySlotReuse
// only when it also carries the source's attestation, so a caller-constructed
// assertion (which cannot set the unexported attestation) still classifies as
// unsupported_source and the stock scope stays charged.
const SlotReuseSourceGuardedIncus SlotReuseSourceClass = "guarded_incus_retirement/v1"

// guardedIncusSourceID identifies the enrolled evidence producer inside the
// scoped incarnation digest. It is a fixed route label, not a secret.
const guardedIncusSourceID = "guarded-incus-provider"

func init() {
	// Registering the class only lets the classifier evaluate the four evidence
	// boundaries for it; the attestation gate below still refuses any evidence
	// the trusted source did not mint, and every incomplete fact group holds.
	qualifiedSlotReuseSources[SlotReuseSourceGuardedIncus] = true
}

// usesGuardedIncusSource reports whether any fact group claims the production
// class. The trusted source stamps every group with the same class, but a
// mixed claim must not slip past the attestation gate.
func (e SlotReuseEvidence) usesGuardedIncusSource() bool {
	return e.Identity.Source == SlotReuseSourceGuardedIncus ||
		e.Settlement.Source == SlotReuseSourceGuardedIncus ||
		e.Teardown.Source == SlotReuseSourceGuardedIncus ||
		e.Fence.Source == SlotReuseSourceGuardedIncus
}

// GuardedIncusRetirementScope declares the trusted runner-class fact the source
// cannot read from stock GARM or Incus: whether the pool runs naturally
// exhausted one-job ephemeral runners. It is an operator deployment declaration,
// not a runtime observation. Declaring it never releases a slot on its own; the
// job-settlement, teardown, storage and fence boundaries must still be met.
type GuardedIncusRetirementScope struct {
	OneJobEphemeral bool
}

// GuardedIncusRetirementObserver derives the runtime fact groups for the
// trusted retirement source from authoritative observations of the ORIGINAL
// incarnation identified by the supplied SlotReuseIdentity (never from a
// reused instance name). The source calls the methods in the classifier's
// fixed order — settlement, then teardown, then the independent fence last —
// outside any ledger transaction, and stamps the returned groups with the
// production source class, the exact request key, the identity digest and the
// ledger epoch before attesting them. The observer controls only the fact
// flags and the observation times; it cannot rebind an observation to another
// identity, request or epoch.
//
// Each method must return a non-zero ObservedAt recording when its own
// authoritative read completed; a zero time or an error aborts attestation
// and the allocation stays fully charged. An observation that cannot be
// established must be reported with its flags false, not guessed: a missing
// GARM row, a successful DELETE reply, an Incus 404, an operator-provided
// flag or elapsed time is never proof.
//
// No stock GARM or Incus read currently qualifies for any method; the
// authoritative source and the missing contract for each boundary are
// documented in docs/verified-runner-retirement.md. Production wiring
// therefore installs no observer, and every runtime boundary derives unproven.
type GuardedIncusRetirementObserver interface {
	// ObserveGuardedIncusSettlement covers accepted work on the original
	// incarnation: the exact job reached a trustworthy terminal state, its
	// post-job processes finished, and new assignment plus old
	// start/retry/reconnect paths are closed for that runner identity.
	ObserveGuardedIncusSettlement(ctx context.Context, identity SlotReuseIdentity) (SlotReuseSettlement, error)
	// ObserveGuardedIncusTeardown covers the original physical incarnation:
	// the instance is absent by its original UUID/generation, its held
	// processes settled, and its charged storage allocation was reclaimed.
	ObserveGuardedIncusTeardown(ctx context.Context, identity SlotReuseIdentity) (SlotReuseTeardown, error)
	// ObserveGuardedIncusFence covers the independent fence: outstanding
	// accepted work and old writers can no longer change the conclusion,
	// observed after the settlement and teardown reads and bound to the
	// supplied ledger epoch.
	ObserveGuardedIncusFence(ctx context.Context, identity SlotReuseIdentity, epoch int64) (SlotReuseFence, error)
}

// AttestGuardedIncusRetirement assembles the production slot-reuse evidence for
// one exact charged hold and stamps it so ClassifySlotReuse accepts the
// production class. It binds the evidence to the ORIGINAL creation incarnation
// recorded in the durable retirement intent, never to whichever object currently
// has the same name. Runtime fact groups come only from the trusted source's
// observer, called in the fixed boundary order after the identity is derived;
// with no installed observer every runtime fact derives unproven. Either way
// the attestation binds the WHOLE assembled evidence, so a later caller cannot
// force a fact group true without breaking the digest, and the guarded
// release-once transaction re-verifies every boundary before moving accounting.
func (s *SQLiteStore) AttestGuardedIncusRetirement(ctx context.Context, hold Request, scope GuardedIncusRetirementScope, observer GuardedIncusRetirementObserver) (SlotReuseEvidence, error) {
	if !validRequest(hold) {
		return SlotReuseEvidence{}, ErrSlotReuseEvidence
	}
	var identity SlotReuseIdentity
	var epoch int64
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		intent, err := retirementIntent(tx, hold.Key)
		if err != nil {
			return err
		}
		if intent.Request != hold {
			return ErrConflict
		}
		// The reservation must still be charged; a released or unknown identity
		// is never re-attested from its historical intent.
		reservations, err := sqliteReservations(tx)
		if err != nil {
			return err
		}
		reservation, ok := reservations[hold.Key]
		if !ok || reservation.Request != hold {
			return ErrConflict
		}
		if _, err := releaseRecord(tx, hold.Key); err == nil {
			return ErrConflict
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		subject := intent.Creation.Observation.Identity.Subject
		_, _, epoch, _, err = sqliteMetadata(tx)
		if err != nil {
			return err
		}
		identity = SlotReuseIdentity{
			Source:     SlotReuseSourceGuardedIncus,
			RequestKey: hold.Key, Pool: hold.Pool, Host: hold.Host,
			CPU: hold.Resources.CPU, RAM: hold.Resources.RAM, Disk: hold.Resources.Disk,
			Controller: subject.ControllerID,
			SourceID:   guardedIncusSourceID,
			Route:      subject.OriginFingerprint,
			Daemon:     subject.BackendKeyFingerprint,
			Project:    subject.ScopeFingerprint,
			Instance:   subject.UUID, Generation: subject.Generation,
			Epoch: epoch, ObservedAt: s.now().UTC(),
		}
		identity.ResourceID = slotReuseResourceID(identity)
		if !validSlotReuseIdentity(identity, hold) {
			return ErrSlotReuseEvidence
		}
		return nil
	})
	if err != nil {
		return SlotReuseEvidence{}, err
	}
	// Observe the runtime boundaries outside the ledger transaction, in the
	// fixed order the classifier requires: the incarnation is identified
	// first, settlement and teardown follow it, and the independent fence is
	// established last. Without a qualified observer every boundary is
	// derived unproven as of now.
	now := s.now().UTC()
	settlement := SlotReuseSettlement{OneJobEphemeral: scope.OneJobEphemeral, ObservedAt: now}
	teardown := SlotReuseTeardown{ObservedAt: now}
	fence := SlotReuseFence{Epoch: epoch, ObservedAt: now}
	if observer != nil {
		if settlement, err = observer.ObserveGuardedIncusSettlement(ctx, identity); err != nil {
			return SlotReuseEvidence{}, err
		}
		if teardown, err = observer.ObserveGuardedIncusTeardown(ctx, identity); err != nil {
			return SlotReuseEvidence{}, err
		}
		if fence, err = observer.ObserveGuardedIncusFence(ctx, identity, epoch); err != nil {
			return SlotReuseEvidence{}, err
		}
		if settlement.ObservedAt.IsZero() || teardown.ObservedAt.IsZero() || fence.ObservedAt.IsZero() {
			return SlotReuseEvidence{}, ErrSlotReuseEvidence
		}
	}
	// Stamp the authoritative binding on every group. The observer supplies
	// only fact flags and observation times: the runner-class declaration
	// stays with the operator scope, and the source class, request key,
	// identity digest and epoch are fixed here so no observation can be
	// re-bound to another identity, request or ledger epoch.
	digest := slotReuseIdentityDigest(identity)
	settlement.Source, settlement.RequestKey, settlement.IdentityDigest = SlotReuseSourceGuardedIncus, hold.Key, digest
	settlement.OneJobEphemeral = scope.OneJobEphemeral
	teardown.Source, teardown.RequestKey, teardown.IdentityDigest = SlotReuseSourceGuardedIncus, hold.Key, digest
	fence.Source, fence.RequestKey, fence.IdentityDigest, fence.Epoch = SlotReuseSourceGuardedIncus, hold.Key, digest, epoch
	evidence := SlotReuseEvidence{
		Version:    SlotReuseEvidenceVersion,
		Identity:   identity,
		Settlement: settlement,
		Teardown:   teardown,
		Fence:      fence,
	}
	// Bind the attestation to the whole assembled evidence so a later caller
	// cannot force a fact group true without breaking the digest.
	evidence.attested = slotReuseEvidenceAttestation(evidence)
	return evidence, nil
}

// GuardedIncusRetirementStatus classifies the attested evidence without moving
// accounting, so the guarded provider can expose the precise outstanding gate.
func (s *SQLiteStore) GuardedIncusRetirementStatus(ctx context.Context, hold Request, scope GuardedIncusRetirementScope, observer GuardedIncusRetirementObserver) (SlotReuseVerdict, error) {
	evidence, err := s.AttestGuardedIncusRetirement(ctx, hold, scope, observer)
	if err != nil {
		return SlotReuseVerdict{}, err
	}
	return ClassifySlotReuse(hold, evidence, s.now().UTC()), nil
}
