//go:build linux

package nativecontrol

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

const keeperReconnectDomain = "garm-incus-keeper-reconnect-checkpoint/v1\x00"

type keeperReconnectConfiguration struct {
	enrollment     keeperEpochEnrollment
	ownerServerDER []byte
	ownerClaimDER  []byte
	checkpoint     admission.OfflineStockV2CheckpointScope
	domainSequence int64
	anchor         writeranchor.ClientConfig
	anchorTLS      *tls.Config
}

type keeperReconnectComparison struct {
	keeper         *keeperEpochReader
	store          *admission.SQLiteStore
	scope          admission.OfflineStockV2CheckpointScope
	anchor         *writeranchor.Client
	binding        writeranchor.Binding
	anchorEpoch    uint64
	domainSequence int64
}

// newKeeperReconnectComparison only composes already enrolled read sources.
// Configured anchor credentials and the keeper roles must be distinct actual
// keys. This verifies TLS and checkpoint scope, not independent backup
// administration; the reviewed anchor has to be outside both restore domains.
func newKeeperReconnectComparison(keeper *keeperEpochReader, store *admission.SQLiteStore, c keeperReconnectConfiguration) (*keeperReconnectComparison, error) {
	if keeper == nil || keeper.client == nil || store == nil || store.RuntimeLineageBound() ||
		!hash(c.checkpoint.LineageFingerprint) || c.checkpoint.LineageFingerprint == c.anchor.Binding.Lineage || c.domainSequence <= 0 {
		return nil, ErrControl
	}
	pins, err := pinKeeperEpoch(c.enrollment)
	if err != nil || pins != keeper.pins || !keeperReconnectHostDomain(c.checkpoint.Host, pins.scope.domain) {
		return nil, ErrControl
	}
	roles, err := keeperReconnectRoleCertificates(c, pins)
	if err != nil {
		return nil, ErrControl
	}
	anchor, err := writeranchor.NewClient(c.anchor, c.anchorTLS)
	if err != nil || !anchor.SeparateRoleKeys(roles...) {
		return nil, ErrControl
	}
	return &keeperReconnectComparison{keeper, store, c.checkpoint, anchor, c.anchor.Binding, c.anchor.ExpectedEpoch, c.domainSequence}, nil
}

func keeperReconnectRoleCertificates(c keeperReconnectConfiguration, pins keeperEpochPins) ([]*x509.Certificate, error) {
	// Four existing owner/control roles plus the two opt-in keeper roles.
	// Parse actual DER and match both leaf and key to the enrollment. The
	// caller cannot choose an arbitrary key list for SeparateRoleKeys.
	owners := [...]struct {
		der  []byte
		role keeperEpochRole
	}{
		{c.ownerServerDER, keeperEpochRole{pins.scope.serverLeaf, pins.scope.serverSPKI}},
		{c.ownerClaimDER, keeperEpochRole{pins.scope.claimLeaf, pins.scope.claimSPKI}},
	}
	for _, owner := range owners {
		if keeperEpochRoleFromDER(owner.der) != owner.role {
			return nil, ErrControl
		}
	}
	var roles []*x509.Certificate
	for _, raw := range [][]byte{c.ownerServerDER, c.ownerClaimDER, c.enrollment.controllerClientDER, c.enrollment.controllerServerDER, c.enrollment.keeperListenerDER, c.enrollment.keeperReaderDER} {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, ErrControl
		}
		roles = append(roles, cert)
	}
	return roles, nil
}

func keeperReconnectHostDomain(host admission.HostBinding, domain string) bool {
	base := "garm-owned-domain/v1\x00" + domain
	return host.OriginFingerprint == nativeidentity.Fingerprint([]byte(base)) &&
		host.ScopeFingerprint == nativeidentity.Fingerprint([]byte(base+"\x00default"))
}

func keeperReconnectDomainMatches(record admission.NativeDomainBinding, sequence int64, scope admission.OfflineStockV2CheckpointScope, owner ownerEpochScope) bool {
	spec := record.Spec
	return record.Sequence == sequence && sequence > 0 && !record.EnrolledAt.IsZero() && keeperReconnectHostDomain(scope.Host, owner.domain) &&
		spec.Host == scope.Host.Host && spec.HostBindingSequence == scope.Host.Sequence &&
		spec.Controller == scope.Authority.Controller && spec.DomainID == owner.domain &&
		spec.PolicyDigest == owner.policy && spec.OwnerServerLeaf == owner.serverLeaf && spec.OwnerClientLeaf == owner.claimLeaf
}

func keeperReconnectDigest(owner keeperEpochPins, binding writeranchor.Binding, epoch uint64, ledgerLineage string, domainSequence int64, charge [32]byte) (string, error) {
	if !owner.scope.valid() || epoch == 0 || epoch > 1<<53-1 || domainSequence <= 0 ||
		charge == ([32]byte{}) || ledgerLineage == binding.Lineage {
		return "", ErrControl
	}
	h := sha256.New()
	_, _ = h.Write([]byte(keeperReconnectDomain))
	for _, pin := range []string{owner.scopeHash, owner.incarnation, binding.Authority, binding.Scope, binding.Lineage, ledgerLineage} {
		// All fields here are closed-width lowercase digests. Do not include
		// verification nonces in this persistent commitment.
		raw, ok := decodeKeeperEpochNonce(pin)
		if !ok {
			return "", ErrControl
		}
		_, _ = h.Write(raw[:])
	}
	var generations [16]byte
	binary.BigEndian.PutUint64(generations[:8], epoch)
	binary.BigEndian.PutUint64(generations[8:], uint64(domainSequence))
	_, _ = h.Write(generations[:])
	_, _ = h.Write(charge[:])
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (c *keeperReconnectComparison) readCharge(ctx context.Context) (admission.OfflineStockV2CheckpointObservation, error) {
	enrollment, err := c.store.LookupNativeDomainBinding(ctx, c.domainSequence)
	if err != nil || !keeperReconnectDomainMatches(enrollment, c.domainSequence, c.scope, c.keeper.pins.scope) {
		return admission.OfflineStockV2CheckpointObservation{}, ErrControl
	}
	// Enrollment is separately read, so bracket the actual coherent charge
	// snapshot. Neither read is a lock or a restore fence.
	charge, err := c.store.ObserveOfflineStockV2Checkpoint(ctx, c.scope)
	if err != nil {
		return admission.OfflineStockV2CheckpointObservation{}, ErrControl
	}
	again, err := c.store.LookupNativeDomainBinding(ctx, c.domainSequence)
	if err != nil || again.Spec != enrollment.Spec || again.Sequence != enrollment.Sequence ||
		!again.EnrolledAt.Equal(enrollment.EnrolledAt) {
		return admission.OfflineStockV2CheckpointObservation{}, ErrControl
	}
	return charge, nil
}

type keeperReconnectObservation struct {
	checkpoint string
}

// compare makes two coherent charge reads and two fresh pinned owner reads.
// The independent custodian must publish the same exact head before and
// after the second owner and charge reads. These matching observations are
// diagnostic, not proof of simultaneity, a lease, or a mutation fence. They
// never publish readiness, a session, or permissions.
func (c *keeperReconnectComparison) compare(parent context.Context) (keeperReconnectObservation, error) {
	zero := keeperReconnectObservation{}
	if c == nil || parent == nil || c.store == nil || c.anchor == nil || c.keeper == nil {
		return zero, ErrControl
	}
	ctx, cancel, alive := keeperEpochBudget(parent)
	defer cancel()
	if !alive() {
		return zero, ErrControl
	}
	initial, err := c.readCharge(ctx)
	if err != nil || !alive() {
		return zero, ErrControl
	}
	charge := initial.Digest()
	before, err := c.keeper.observe(ctx)
	if err != nil || !alive() {
		return zero, ErrControl
	}
	checkpoint, err := keeperReconnectDigest(c.keeper.pins, c.binding, c.anchorEpoch, c.scope.LineageFingerprint, c.domainSequence, charge)
	if err != nil || !alive() {
		return zero, ErrControl
	}
	var rechecked admission.OfflineStockV2CheckpointObservation
	chargeFresh := func() bool {
		// A repeated read under a stalled wall clock must not extend the
		// first snapshot's elapsed local freshness.
		return sameFreshKeeperReconnectCharge(charge, initial.Digest(), rechecked.Digest())
	}
	if err := c.verifyAnchorBracket(ctx, alive, checkpoint, func() error {
		after, err := c.keeper.observe(ctx)
		if err != nil || !sameKeeperReconnectOwner(c.keeper.pins, before, after) || !alive() {
			return ErrControl
		}
		rechecked, err = c.readCharge(ctx)
		return err
	}, chargeFresh); err != nil || !chargeFresh() || !alive() {
		return zero, ErrControl
	}
	return keeperReconnectObservation{checkpoint: checkpoint}, nil
}

// verifyAnchorBracket does not return an observation. A new held or advanced
// custodian head during the read of local evidence vetoes the comparison.
// Both independent nonce exchanges share compare's monotonic cutoff, and
// the final one cannot outlive the rechecked snapshot's freshness bound.
func (c *keeperReconnectComparison) verifyAnchorBracket(ctx context.Context, alive func() bool, checkpoint string, recheck func() error, chargeFresh func() bool) error {
	if !alive() || c.anchor.Verify(ctx, c.binding.Lineage, checkpoint) != nil || !alive() {
		return ErrControl
	}
	if recheck() != nil || !chargeFresh() || !alive() {
		return ErrControl
	}
	if c.anchor.Verify(ctx, c.binding.Lineage, checkpoint) != nil || !chargeFresh() || !alive() {
		return ErrControl
	}
	return nil
}

func sameFreshKeeperReconnectCharge(expected, first, second [32]byte) bool {
	return expected != ([32]byte{}) && first == expected && second == expected
}

func sameKeeperReconnectOwner(pins keeperEpochPins, before, after keeperEpochReply) bool {
	_, firstValid := decodeKeeperEpochNonce(before.Nonce)
	_, secondValid := decodeKeeperEpochNonce(after.Nonce)
	return firstValid && secondValid && before.Nonce != after.Nonce &&
		before.Version == keeperEpochVersion && after.Version == keeperEpochVersion &&
		before.ScopeSHA256 == pins.scopeHash && after.ScopeSHA256 == pins.scopeHash &&
		before.Incarnation == pins.incarnation && after.Incarnation == pins.incarnation
}
