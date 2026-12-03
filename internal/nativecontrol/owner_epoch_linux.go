//go:build linux

package nativecontrol

import (
	"context"
	"crypto/rand"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

type ownerEpochScope struct {
	domain, policy                             string
	serverLeaf, claimLeaf                      string
	controllerClientLeaf, controllerServerLeaf string
}

// These are the exact leaf certificate digests already used by the owner
// listener and claim client. Leaf separation is not separate-key or keeper
// authorization; no additional TLS role is enrolled here.
func (s ownerEpochScope) valid() bool {
	zero := strings.Repeat("0", 64)
	roles := [...]string{s.serverLeaf, s.claimLeaf, s.controllerClientLeaf, s.controllerServerLeaf}
	for _, pin := range []string{s.domain, s.policy, roles[0], roles[1], roles[2], roles[3]} {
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
	return true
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
	prefix := "garm-native-execution-owner-incarnation/v2\x00" + scope.domain + scope.policy + scope.serverLeaf + scope.claimLeaf +
		scope.controllerClientLeaf + scope.controllerServerLeaf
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
		o.claims.config.OwnerClientLeaf == scope.claimLeaf && fingerprint(o.claims.transport.TLSClientConfig) == scope.claimLeaf &&
		fingerprint(o.epochServer.TLSConfig) == scope.serverLeaf && o.controllerLeaf == scope.controllerClientLeaf &&
		o.claims.config.ControllerServerLeaf == scope.controllerServerLeaf
}
