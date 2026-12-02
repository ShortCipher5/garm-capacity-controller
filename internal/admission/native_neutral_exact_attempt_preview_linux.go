//go:build linux

package admission

import (
	"context"
	"crypto/tls"
	"database/sql"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/neutralcapture"
)

type disposableNeutralAttemptSubject struct {
	locator neutralAttemptQuery
	scope   neutralcapture.Scope
	digest  string
}

// CheckDisposableNeutralAttempt checks that a staged, authenticated neutral
// capture joins the exact completed job from the fixture's enrolled source.
// It is called in-process only by disposable qualification, with the actual
// owner-role TLS state. It has no route, write, metric result or release effect.
// In particular, agreement does not establish a comparable sample clock.
func (s *SQLiteStore) CheckDisposableNeutralAttempt(ctx context.Context, ownerTLS *tls.ConnectionState, permit string, source *demandrepair.CIHealthSource) error {
	if s == nil || s.RuntimeLineageBound() || ctx == nil || ctx.Err() != nil || permit == "" || source == nil ||
		ownerTLS == nil || len(ownerTLS.PeerCertificates) == 0 || ownerTLS.PeerCertificates[0] == nil {
		return errNeutralPermit
	}
	for _, chain := range ownerTLS.VerifiedChains {
		if len(chain) != 0 && chain[0] == nil {
			return errNeutralPermit
		}
	}
	owner, err := AuthenticateNativeOwner(ownerTLS)
	if err != nil {
		return errNeutralPermit
	}
	notBefore := ownerTLS.PeerCertificates[0].NotBefore
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	initial, err := s.disposableNeutralSubject(ctx, owner, notBefore, permit, source)
	if err != nil {
		return errNeutralPermit
	}
	// Do not hold SQLite open during the bounded authenticated GitHub GET.
	receipt, err := source.ReadExactJobCompletion(ctx, initial.locator.garmRepo, initial.locator.query)
	if err != nil || ctx.Err() != nil {
		return errNeutralPermit
	}
	bound, err := s.bindPendingNeutralAttempt(ctx, permit, source, receipt)
	if err != nil {
		return errNeutralPermit
	}
	after, err := s.disposableNeutralSubject(ctx, owner, notBefore, permit, source)
	if err != nil || after != initial {
		return errNeutralPermit
	}
	facts, ok := bound.facts()
	if !ok || facts.PayloadDigest != initial.digest || facts.Capture.Scope != initial.scope ||
		facts.Completion.Job != initial.locator.query.Job || ctx.Err() != nil {
		return errNeutralPermit
	}
	return nil
}

func (s *SQLiteStore) disposableNeutralSubject(ctx context.Context, owner NativeOwnerAuthority, notBefore time.Time, permit string, source *demandrepair.CIHealthSource) (disposableNeutralAttemptSubject, error) {
	var out disposableNeutralAttemptSubject
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		now := s.now().UTC()
		if now.Before(notBefore) || !now.Before(owner.expires) {
			return errNeutralPermit
		}
		subject, err := readNeutralAttemptSubject(tx, permit, source)
		if err != nil || subject.want.OwnerClientLeaf != owner.leaf {
			return errNeutralPermit
		}
		_, ready, epoch, _, err := sqliteMetadata(tx)
		if err != nil || !ready || epoch != subject.want.Envelope.ReconciliationEpoch {
			return errNeutralPermit
		}
		out = disposableNeutralAttemptSubject{locator: subject.locator, digest: subject.capture.Digest,
			scope: neutralWireExpectation(subject.want).Scope}
		return nil
	})
	if err != nil || ctx.Err() != nil {
		return disposableNeutralAttemptSubject{}, errNeutralPermit
	}
	return out, nil
}
