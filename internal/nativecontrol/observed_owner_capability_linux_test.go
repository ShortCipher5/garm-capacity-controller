//go:build linux

package nativecontrol

import (
	"context"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
)

func TestObservedOriginalOwnerCapabilityCannotBeReconstructed(t *testing.T) {
	var zero observedOriginalOwnerCapability
	if zero.valid(context.Background()) {
		t.Fatal("zero proof accepted")
	}
	owner := &executionOwner{}
	c, err := owner.verifyOriginalPreviewOwner(context.Background(), nil, strings.Repeat("a", 32), admission.NativeCounterRegistration{}, new(nativecapsule.Running), nativeegress.Birth{})
	if err == nil || c.valid(context.Background()) {
		t.Fatal("fake runtime or missing registration minted owner proof")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if (observedOriginalOwnerCapability{current: func(context.Context) bool {
		t.Fatal("canceled call consumed proof")
		return true
	}}).valid(ctx) {
		t.Fatal("canceled proof accepted")
	}
}
