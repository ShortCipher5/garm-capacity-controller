//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// CheckNativeCreateCheckpoint is diagnostic only. It compares an untrusted
// file record to existing durable central history and fresh authenticated
// evidence from the originally enrolled owner. It creates no claims, performs
// no mutation and returns neither an operation handle nor recovery authority.
func (s *SQLiteStore) CheckNativeCreateCheckpoint(ctx context.Context, claimID, requestDigest, fileOwner string, file nativeidentity.OperationRecord, original nativeidentity.Observation, accepted nativeidentity.OperationObservation) error {
	if s == nil || !bindingFingerprint(claimID) || !bindingFingerprint(requestDigest) || !bindingFingerprint(fileOwner) ||
		!file.Valid() || file.Step != NativeCreateStopped || file.Outcome != "accepted" || file.ResourceID != "" ||
		!original.Valid() || !accepted.Valid() || accepted.Record() != file || accepted.OwnerServerLeaf() != fileOwner {
		return ErrNativeOperation
	}
	d := original.Record()
	if d.OwnerServerLeaf != fileOwner || d.DomainID != file.DomainID || d.PolicyDigest != file.PolicyDigest {
		return ErrNativeOperation
	}
	return s.readTransaction(ctx, func(tx *sql.Tx) error {
		claim, err := nativeOperationRecord(tx, claimID)
		if err != nil || claim.Step != NativeCreateStopped || claim.RequestDigest != requestDigest {
			return ErrNativeOperation
		}
		envelope, _, err := nativeEnvelopeRecord(tx, claim.PermitID)
		if err != nil || !nativeReceiptMatches(file, claim, envelope) {
			return ErrNativeOperation
		}
		binding, err := nativeDomainRecord(tx, envelope.DomainBindingSequence)
		if err != nil || binding.Spec.OwnerServerLeaf != d.OwnerServerLeaf || binding.Spec.OwnerClientLeaf != d.OwnerClientLeaf ||
			binding.Spec.DomainID != d.DomainID || binding.Spec.PolicyDigest != d.PolicyDigest {
			return ErrNativeOperation
		}
		cfg, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return ErrNativeOperation
		}
		hosts, err := sqliteHostBindings(tx, cfg)
		host, found := hosts[binding.Spec.Host]
		if err != nil || !found || host.Sequence != binding.Spec.HostBindingSequence ||
			host.ServerKeyFingerprint != d.NativeServerKey || host.OriginFingerprint != d.NativeOrigin ||
			host.ScopeFingerprint != d.NativeScope || host.ServerName != d.NativeServerName || host.ServerVersion != d.NativeServerVersion {
			return ErrNativeOperation
		}
		now := s.now()
		if original.ObservedAt().Before(claim.ClaimedAt) || accepted.ObservedAt().Before(claim.ClaimedAt) ||
			!nativeEvidenceFresh(tx, original.ObservedAt(), now) || !nativeEvidenceFresh(tx, accepted.ObservedAt(), now) {
			return ErrNativeOperation
		}
		// If the central ledger already has an acceptance, it must be identical.
		prior, err := nativeReceiptRecord(tx, claimID, "accepted")
		if err == nil && prior.Record != file || err != nil && !errors.Is(err, sql.ErrNoRows) {
			return ErrNativeOperation
		}
		return nil
	})
}
