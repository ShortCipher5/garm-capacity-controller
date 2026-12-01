//go:build linux

package nativeapi

import (
	"context"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
)

func TestAnchoredCapsulePreviewMatchesIndependentEgressPlan(t *testing.T) {
	legacy, network := egressFixture(t)
	spec := legacy.spec
	spec.Version = PartitionPolicyVersion
	p, err := NewPolicy(spec)
	if err != nil {
		t.Fatal(err)
	}
	exact, err := p.planFreshResources("tank/owned", &network)
	if err != nil {
		t.Fatal(err)
	}
	isolated, err := p.planFreshResources("tank/owned", nil)
	if err != nil {
		t.Fatal(err)
	}
	preview := &anchoredCapsulePreview{approvedPlan: exact.Digest()}
	if !preview.matches(exact) || preview.matches(isolated) ||
		(&anchoredCapsulePreview{approvedPlan: strings.Repeat("a", 64)}).matches(exact) ||
		(&anchoredCapsulePreview{}).matches(exact) {
		t.Fatal("preview plan prefilter did not require the exact independently pinned egress plan")
	}
	// A planning prefilter is not proof of a real running capsule.
	ctx := context.Background()
	if _, err := newAnchoredCapsuleWithEgressPreview(ctx, nil, p, nativeegress.Birth{}, exact.Digest()); err != ErrNative ||
		preview.verify(ctx) != ErrNative {
		t.Fatal("reviewed plan alone minted runtime evidence", err)
	}
}
