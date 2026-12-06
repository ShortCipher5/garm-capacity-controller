//go:build linux

package nativecontroller

import (
	"context"
	"reflect"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
)

// SameInstalledRetirementCustody refuses cross-pool disagreement before the
// gateway deduplicates a host. It compares the retained canonical owner
// generation as well as the independently pinned reader enrollment.
func (c *Coordinator) SameInstalledRetirementCustody(other *Coordinator) bool {
	return c != nil && other != nil && c.store != nil && c.store == other.store &&
		c.ownerEpoch != nil && other.ownerEpoch != nil &&
		reflect.DeepEqual(c.binding, other.binding) && reflect.DeepEqual(c.ownerEpoch, other.ownerEpoch) &&
		c.retirementArmed != nil && other.retirementArmed != nil &&
		reflect.DeepEqual(c.retirementArmed, other.retirementArmed) &&
		c.retirementCustody.SameEnrollment(other.retirementCustody)
}

// VerifyInstalledRetirementCustody exercises the concrete read-only mTLS
// probe. It never creates or adopts custody, authorizes DELETE, or releases a
// reservation.
func (c *Coordinator) VerifyInstalledRetirementCustody(ctx context.Context) error {
	if ctx == nil || c == nil || c.store == nil || c.ownerEpoch == nil || c.retirementCustody == nil ||
		c.retirementArmed == nil || !c.store.ActiveTier1WriterBound() {
		return ErrUnqualified
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if ctx.Err() != nil || c.store.CheckBrokerAuthority(ctx) != nil {
		return ErrUnqualified
	}
	if c.retirementCustody.VerifyReady(ctx) != nil ||
		nativecontrol.VerifyRetirementArmed(ctx, c.owner, *c.retirementArmed) != nil || ctx.Err() != nil {
		return ErrUnqualified
	}
	return nil
}
