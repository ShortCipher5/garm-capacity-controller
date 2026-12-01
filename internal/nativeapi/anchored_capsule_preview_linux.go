//go:build linux

package nativeapi

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
)

// anchoredCapsulePreview is a deliberately uncalled qualification path. It
// does not alter the installed constructor, owner check, or execution gate.
type anchoredCapsulePreview struct {
	approvedPlan string
	client       *Client
	enrolled     nativeegress.Birth
	latch        nativecapsule.AnchoredProvisioningPreview
}

func newAnchoredCapsuleWithEgressPreview(ctx context.Context, r *nativecapsule.Running, p Policy, network nativeegress.Birth, approvedPlan string) (*anchoredCapsulePreview, error) {
	if !hash(approvedPlan) || !eligibleCapsuleEgress(ctx, r, p, network) {
		return nil, ErrNative
	}
	preview := &anchoredCapsulePreview{approvedPlan: approvedPlan}
	if _, err := constructCapsule(ctx, r, p, &network, preview); err != nil {
		return nil, err
	}
	return preview, nil
}

func (p *anchoredCapsulePreview) matches(plan ResourcePlan) bool {
	return p != nil && plan.uplink && hash(p.approvedPlan) && p.approvedPlan == plan.Digest()
}

// verify must follow the original bootstrap and the actual storage seal. It
// returns point-in-time evidence only and creates no owner or launch authority.
func (p *anchoredCapsulePreview) verify(ctx context.Context) error {
	if p == nil || p.client == nil || p.client.capsule == nil || p.latch.Verify(ctx, p.enrolled) != nil {
		return ErrNative
	}
	return nil
}
