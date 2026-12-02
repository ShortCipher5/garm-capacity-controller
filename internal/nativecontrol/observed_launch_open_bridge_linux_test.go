//go:build linux

package nativecontrol

import (
	"context"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestOpenOriginalObservedPreviewRefusesMissingDisposableContext(t *testing.T) {
	permit := strings.Repeat("a", 32)
	x := &ownerExecution{}
	o := &executionOwner{permits: map[string]*ownerExecution{permit: x}}
	if l, err := o.openOriginalObservedPreview(context.Background(), nil, nil, permit, admission.NativeCounterRegistration{}, func(context.Context, neutralSealedMeasurement) error {
		t.Fatal("incomplete preview bridge invoked sink")
		return nil
	}); err == nil || l != nil || x.retainedCounters != nil {
		t.Fatal("incomplete preview bridge opened owner sampling")
	}
}
