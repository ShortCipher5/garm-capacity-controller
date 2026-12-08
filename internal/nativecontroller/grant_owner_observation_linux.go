//go:build linux

package nativecontroller

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// Startup freezes this copy after it binds the exact owner's epoch. The live
// grant read neither rewrites the coordinator nor creates/renews a binding.
type grantOwnerObservationSource struct {
	owner     nativeidentity.Configuration
	bound     admission.NativeOwnerEpochBinding
	custodian *CustodianFence
}

func newGrantOwnerObservationSource(owner nativeidentity.Configuration, bound admission.NativeOwnerEpochBinding, custodian *CustodianFence) *grantOwnerObservationSource {
	s := &grantOwnerObservationSource{owner: owner, bound: bound}
	if custodian != nil {
		frozen := *custodian
		s.custodian = &frozen
	}
	return s
}

// ObserveGrantOwnerEpoch issues an independent, challenge-bound read of the
// exact startup-authenticated owner. The active grant transaction must still
// compare the returned opaque observation against its own current binding.
func (c *Coordinator) ObserveGrantOwnerEpoch(ctx context.Context) (nativeidentity.OwnerEpochObservation, error) {
	refuse := func() (nativeidentity.OwnerEpochObservation, error) {
		return nativeidentity.OwnerEpochObservation{}, admission.ErrNativeOwnerFence
	}
	if c == nil || c.grantOwner == nil || ctx == nil || ctx.Err() != nil {
		return refuse()
	}
	s := c.grantOwner
	if s.owner.ExpectedOwnerScope != s.bound.OwnerScopeSHA256 || s.owner.ExpectedOwnerEpoch != s.bound.OwnerIncarnation {
		return refuse()
	}
	obs, err := nativeidentity.ObserveOwnerEpoch(ctx, s.owner)
	if err != nil || !obs.Valid() || ctx.Err() != nil {
		return refuse()
	}
	if f := s.custodian; f != nil {
		if f.Client == nil || f.ExpectedEpoch == 0 {
			return refuse()
		}
		checkpoint := f.Checkpoint
		if checkpoint == "" {
			checkpoint, err = GuardedCustodianCheckpoint(s.bound.OwnerScopeSHA256, s.bound.OwnerIncarnation, f.Binding, f.ExpectedEpoch, s.bound.DomainBindingSequence)
			if err != nil {
				return refuse()
			}
		}
		if f.Client.Verify(ctx, f.Binding.Lineage, checkpoint) != nil || ctx.Err() != nil {
			return refuse()
		}
	}
	return obs, nil
}
