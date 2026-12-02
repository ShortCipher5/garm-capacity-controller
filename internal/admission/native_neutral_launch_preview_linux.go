//go:build linux

package admission

import (
	"context"
	"crypto/tls"
	"database/sql"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
)

// RecordNeutralLaunchPreview is an internal, same-process disposable
// qualification bridge. It accepts no detached identity fields and installs
// no route. Callers must immediately open sampling while proof is still live.
func (s *SQLiteStore) RecordNeutralLaunchPreview(ctx context.Context, ownerTLS *tls.ConnectionState, permit string, registration NativeCounterRegistration, proof nativeapi.ProtectedLaunchObservation) (NativeCounterLaunch, error) {
	var none NativeCounterLaunch
	b := registration.state
	if s == nil || s.RuntimeLineageBound() || ctx == nil || ctx.Err() != nil || b == nil || b.store != s || b.permit != permit ||
		ownerTLS == nil || len(ownerTLS.PeerCertificates) == 0 || ownerTLS.PeerCertificates[0] == nil {
		return none, errNeutralPermit
	}
	for _, chain := range ownerTLS.VerifiedChains {
		if len(chain) > 0 && chain[0] == nil {
			return none, errNeutralPermit
		}
	}
	auth, err := AuthenticateNativeOwner(ownerTLS)
	if err != nil {
		return none, errNeutralPermit
	}
	// Enrollment/leaf is independent of the observation or registration. The
	// relevant domain and envelope records are immutable for this permit.
	if err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		env, _, err := nativeEnvelopeRecord(tx, permit)
		if err != nil {
			return errNeutralPermit
		}
		domain, err := nativeDomainRecord(tx, env.DomainBindingSequence)
		now := s.now().UTC()
		if err != nil || domain.Spec.OwnerClientLeaf != auth.leaf || now.Before(ownerTLS.PeerCertificates[0].NotBefore) || !now.Before(auth.expires) {
			return errNeutralPermit
		}
		return nil
	}); err != nil {
		return none, errNeutralPermit
	}
	launch, err := s.CorroborateCounterLaunch(ctx, registration, proof)
	if err != nil || s.recordNeutralLaunch(ctx, launch) != nil {
		return none, errNeutralPermit
	}
	if _, ok := launch.Facts(); !ok || ctx.Err() != nil {
		// An already committed launch is not rolled back, reused, or
		// retried if its live witness expires before the owner opens.
		return none, errNeutralPermit
	}
	return launch, nil
}
