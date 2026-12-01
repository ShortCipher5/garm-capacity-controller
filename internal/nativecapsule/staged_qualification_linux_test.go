//go:build linux && garm_disposable_qualification

package nativecapsule

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/capsulepeer"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeboundary"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedevice"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
)

func TestStartAnchoredQualificationNeverFallsBack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	missing := nativezfs.HostArtifactRoot{}
	for _, scope := range []context.Context{nil, context.Background(), ctx} {
		staged, err := StartAnchoredQualification(scope, Configuration{}, nativeboundary.Observation{},
			nativedevice.Boundary{}, capsulepeer.PartitionSpec{}, missing)
		if err != ErrCapsule || staged != nil {
			t.Fatal("unissued root or unbounded start yielded a staged capsule")
		}
	}
	f := newProvisioningAnchorFixture(t)
	staged := &Staged{provisioningBirth: f.create(t)}
	defer staged.Close()
	if staged.CheckPausedAnchoredQualification(ctx, strings.Repeat("a", 64), nativezfs.Birth{}, nativeegress.Birth{}) != ErrCapsule {
		t.Fatal("directory alone was treated as a real paused owner")
	}
}
