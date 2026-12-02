//go:build linux && garm_disposable_qualification

package nativedevice

import (
	"context"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeboundary"
)

func TestVerifyHeldQualificationParentDoesNotAdoptAnUnknownFD(t *testing.T) {
	if err := (Boundary{}).VerifyHeldQualificationParent(context.Background(), 0, nativeboundary.Observation{}); err != ErrDevice {
		t.Fatal("unissued device boundary adopted a caller descriptor")
	}
}
