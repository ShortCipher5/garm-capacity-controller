//go:build linux

package nativecontrol

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

type ownerEpochScope struct {
	domain, policy                             string
	serverLeaf, claimLeaf                      string
	serverSPKI, claimSPKI                      string
	controllerClientLeaf, controllerServerLeaf string
}

// Only the two local credentials expose their actual public keys here. The
// existing remote controller roles remain exact leaf pins, not claims of
// distinct remote keys or independent keeper authorization.
func (s ownerEpochScope) valid() bool {
	zero := strings.Repeat("0", 64)
	roles := [...]string{s.serverLeaf, s.claimLeaf, s.controllerClientLeaf, s.controllerServerLeaf}
	for _, pin := range []string{s.domain, s.policy, roles[0], roles[1], roles[2], roles[3], s.serverSPKI, s.claimSPKI} {
		if !hash(pin) || pin == zero {
			return false
		}
	}
	for i, role := range roles {
		for _, prior := range roles[:i] {
			if prior == role {
				return false
			}
		}
	}
	return s.serverSPKI != s.claimSPKI
}

// ownerEpochLeafKey parses the DER actually configured for the TLS role. In
// particular, a cached Certificate.Leaf cannot substitute a different key.
func ownerEpochLeafKey(config *tls.Config) string {
	if config == nil || len(config.Certificates) != 1 {
		return ""
	}
	certificate := config.Certificates[0]
	if len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
		return ""
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || len(leaf.RawSubjectPublicKeyInfo) == 0 {
		return ""
	}
	return nativeidentity.Fingerprint(leaf.RawSubjectPublicKeyInfo)
}

func claimEpochTLS(c *ClaimClient) *tls.Config {
	if c == nil || c.transport == nil {
		return nil
	}
	return c.transport.TLSClientConfig
}

// optionalLocalOwnerEpoch is called once at execution-owner construction.
// Unqualified credentials disable only the private epoch source, not the
// legacy owner. Snapshot never calls this helper or requalifies a zero epoch.
func optionalLocalOwnerEpoch(scope ownerEpochScope, serverTLS, claimTLS *tls.Config) ownerEpoch {
	if fingerprint(serverTLS) != scope.serverLeaf || fingerprint(claimTLS) != scope.claimLeaf {
		return ownerEpoch{}
	}
	scope.serverSPKI = ownerEpochLeafKey(serverTLS)
	scope.claimSPKI = ownerEpochLeafKey(claimTLS)
	epoch, _ := newOwnerEpoch(scope)
	return epoch
}

func (s ownerEpochScope) matchesLocalRoles(serverTLS, claimTLS *tls.Config) bool {
	return s.valid() &&
		fingerprint(serverTLS) == s.serverLeaf && fingerprint(claimTLS) == s.claimLeaf &&
		ownerEpochLeafKey(serverTLS) == s.serverSPKI && ownerEpochLeafKey(claimTLS) == s.claimSPKI
}

func (s ownerEpochScope) scopeHash() string {
	if !s.valid() {
		return ""
	}
	prefix := "garm-native-execution-owner-scope/v1\x00" + s.domain + s.policy + s.serverLeaf + s.claimLeaf +
		s.controllerClientLeaf + s.controllerServerLeaf + s.serverSPKI + s.claimSPKI
	return nativeidentity.Fingerprint([]byte(prefix))
}

// ownerEpoch is private process state, initialized by NewExecutionServer only
// after it has exclusively claimed the existing native client. It cannot be
// restored from enrollment, policy, a daemon birth ID or journal bytes.
type ownerEpoch struct {
	scope       ownerEpochScope
	incarnation string
}

func newOwnerEpoch(scope ownerEpochScope) (ownerEpoch, error) {
	if !scope.valid() {
		return ownerEpoch{}, ErrControl
	}
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil || seed == ([32]byte{}) {
		return ownerEpoch{}, ErrControl
	}
	// Fields have fixed width and role-specific order. The expanded role
	// scope has its own commitment domain. Only the commitment is retained.
	prefix := "garm-native-execution-owner-incarnation/v3\x00" + scope.domain + scope.policy + scope.serverLeaf + scope.claimLeaf +
		scope.controllerClientLeaf + scope.controllerServerLeaf + scope.serverSPKI + scope.claimSPKI
	return ownerEpoch{scope: scope, incarnation: nativeidentity.Fingerprint(append([]byte(prefix), seed[:]...))}, nil
}

func (e ownerEpoch) matches(scope ownerEpochScope, incarnation string, challenge [32]byte) bool {
	return e.scope.valid() && e.scope == scope && hash(e.incarnation) &&
		e.incarnation == incarnation && challenge != ([32]byte{})
}

// ownerEpochSnapshot is an unsigned observation by the current owner for a
// future independent keeper. It is not an attestation, a custody lease, a
// proof against rollback, an enrollment record, or mutation authority.
type ownerEpochSnapshot struct {
	epoch      ownerEpoch
	challenge  [32]byte
	observedAt time.Time
}

// snapshotOwnerEpoch is not registered as a route. An independently selected
// comparison pin and a fresh challenge are required but do not confer trust.
// The owner must also still hold its original client and current boundary.
func (o *executionOwner) snapshotOwnerEpoch(parent context.Context, scope ownerEpochScope, incarnation string, challenge [32]byte) (ownerEpochSnapshot, error) {
	if o == nil || parent == nil || !o.epoch.matches(scope, incarnation, challenge) || !o.holdsOwnerEpochScope(scope) {
		return ownerEpochSnapshot{}, ErrControl
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	alive := func() bool { return ctx.Err() == nil && time.Now().Before(deadline) }
	if !alive() || o.api.CheckBoundary(ctx) != nil || !alive() {
		return ownerEpochSnapshot{}, ErrControl
	}
	identity, err := o.api.Identity(ctx)
	if err != nil || !identity.Valid() || identity.DomainID() != scope.domain || !alive() || o.api.CheckBoundary(ctx) != nil {
		return ownerEpochSnapshot{}, ErrControl
	}
	if !o.holdsOwnerEpochScope(scope) {
		return ownerEpochSnapshot{}, ErrControl
	}
	observed := time.Now()
	if ctx.Err() != nil || !observed.Before(deadline) {
		return ownerEpochSnapshot{}, ErrControl
	}
	return ownerEpochSnapshot{epoch: o.epoch, challenge: challenge, observedAt: observed}, nil
}

func (o *executionOwner) holdsOwnerEpochScope(scope ownerEpochScope) bool {
	return o.api != nil && o.claims != nil && o.claims.transport != nil && o.epochServer != nil &&
		o.policy.DomainID() == scope.domain && o.policy.Digest() == scope.policy && o.api.PolicyDigest() == scope.policy &&
		o.claims.config.DomainID == scope.domain && o.claims.config.PolicyDigest == scope.policy &&
		o.claims.config.OwnerClientLeaf == scope.claimLeaf && scope.matchesLocalRoles(o.epochServer.TLSConfig, claimEpochTLS(o.claims)) &&
		o.controllerLeaf == scope.controllerClientLeaf &&
		o.claims.config.ControllerServerLeaf == scope.controllerServerLeaf
}
