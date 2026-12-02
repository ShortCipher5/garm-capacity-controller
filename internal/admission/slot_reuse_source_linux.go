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

// AttestGuardedIncusRetirement assembles the production slot-reuse evidence for
// one exact charged hold and stamps it so ClassifySlotReuse accepts the
// production class. It binds the evidence to the ORIGINAL creation incarnation
// recorded in the durable retirement intent, never to whichever object currently
// has the same name. Every runtime fact (job settlement, teardown, storage and
// the independent writer fence) is left unproven here: no pinned stock GARM,
// provider or Incus read currently establishes them for this backend, so the
// evidence classifies to the precise outstanding gate and the charge is held.
// A future qualified observation is added by deriving its fact group from that
// observation inside this function, never by trusting a caller-supplied flag.
func (s *SQLiteStore) AttestGuardedIncusRetirement(ctx context.Context, hold Request, scope GuardedIncusRetirementScope) (SlotReuseEvidence, error) {
	if !validRequest(hold) {
		return SlotReuseEvidence{}, ErrSlotReuseEvidence
	}
	var evidence SlotReuseEvidence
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
		_, _, epoch, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		now := s.now().UTC()
		identity := SlotReuseIdentity{
			Source:     SlotReuseSourceGuardedIncus,
			RequestKey: hold.Key, Pool: hold.Pool, Host: hold.Host,
			CPU: hold.Resources.CPU, RAM: hold.Resources.RAM, Disk: hold.Resources.Disk,
			Controller: subject.ControllerID,
			SourceID:   guardedIncusSourceID,
			Route:      subject.OriginFingerprint,
			Daemon:     subject.BackendKeyFingerprint,
			Project:    subject.ScopeFingerprint,
			Instance:   subject.UUID, Generation: subject.Generation,
			Epoch: epoch, ObservedAt: now,
		}
		identity.ResourceID = slotReuseResourceID(identity)
		if !validSlotReuseIdentity(identity, hold) {
			return ErrSlotReuseEvidence
		}
		digest := slotReuseIdentityDigest(identity)
		evidence = SlotReuseEvidence{
			Version:  SlotReuseEvidenceVersion,
			Identity: identity,
			Settlement: SlotReuseSettlement{
				Source: SlotReuseSourceGuardedIncus, RequestKey: hold.Key,
				IdentityDigest: digest, OneJobEphemeral: scope.OneJobEphemeral, ObservedAt: now,
			},
			Teardown: SlotReuseTeardown{
				Source: SlotReuseSourceGuardedIncus, RequestKey: hold.Key,
				IdentityDigest: digest, ObservedAt: now,
			},
			Fence: SlotReuseFence{
				Source: SlotReuseSourceGuardedIncus, RequestKey: hold.Key,
				IdentityDigest: digest, Epoch: epoch, ObservedAt: now,
			},
		}
		// Bind the attestation to the whole assembled evidence so a later caller
		// cannot force a fact group true without breaking the digest.
		evidence.attested = slotReuseEvidenceAttestation(evidence)
		return nil
	})
	if err != nil {
		return SlotReuseEvidence{}, err
	}
	return evidence, nil
}

// GuardedIncusRetirementStatus classifies the attested evidence without moving
// accounting, so the guarded provider can expose the precise outstanding gate.
func (s *SQLiteStore) GuardedIncusRetirementStatus(ctx context.Context, hold Request, scope GuardedIncusRetirementScope) (SlotReuseVerdict, error) {
	evidence, err := s.AttestGuardedIncusRetirement(ctx, hold, scope)
	if err != nil {
		return SlotReuseVerdict{}, err
	}
	return ClassifySlotReuse(hold, evidence, s.now().UTC()), nil
}
