//go:build linux

package observerview

import (
	"context"
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
)

func TestOwnerHeldMonitorObservationRequiresExactCurrentScope(t *testing.T) {
	f, review := newPressurePollFixture(t, false, true)
	opt, generation, at := f.p.source.config, f.p.held.generation, f.p.held.observed
	got, err := f.p.CurrentHeldMonitorObservation(t.Context(), opt, generation)
	if err != nil || !got.Equal(at) || f.calls.Load() != 1 {
		t.Fatalf("exact owner read didn't reuse held receipt: %v %v (%d collections)", got, err, f.calls.Load())
	}
	for _, change := range []func(*enrolledmonitoring.OptIn){
		func(o *enrolledmonitoring.OptIn) { o.Enabled = false },
		func(o *enrolledmonitoring.OptIn) { o.Enrollment.HostID = "another-host" },
		func(o *enrolledmonitoring.OptIn) { o.Enrollment.ConnectionRevision++ },
		func(o *enrolledmonitoring.OptIn) { o.Enrollment.ReviewRevision += "changed" },
		func(o *enrolledmonitoring.OptIn) { o.Observer.BootID = "changed" },
		func(o *enrolledmonitoring.OptIn) { o.Observer.ServerSPKISHA256 = "changed" },
		func(o *enrolledmonitoring.OptIn) { o.Observer.Role = "dashboard" },
		func(o *enrolledmonitoring.OptIn) { o.Observer.Mode = "history" },
	} {
		bad := opt
		change(&bad)
		if timestamp, err := f.p.CurrentHeldMonitorObservation(t.Context(), bad, generation); !errors.Is(err, enrolledmonitoring.ErrUnavailable) || !timestamp.IsZero() {
			t.Fatal("different scope consumed exact held evidence")
		}
	}
	for _, invalid := range []uint64{0, generation + 1} {
		if timestamp, err := f.p.CurrentHeldMonitorObservation(t.Context(), opt, invalid); !errors.Is(err, enrolledmonitoring.ErrUnavailable) || !timestamp.IsZero() {
			t.Fatal("wrong generation consumed current held evidence")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.p.CurrentHeldMonitorObservation(canceled, opt, generation); !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
		t.Fatal("canceled read exposed a receipt")
	}
	review.Withdraw()
	if timestamp, err := f.p.CurrentHeldMonitorObservation(t.Context(), opt, generation); !errors.Is(err, enrolledmonitoring.ErrUnavailable) ||
		!timestamp.IsZero() || f.calls.Load() != 1 {
		t.Fatal("revoked read exposed old evidence or collected")
	}
}

func TestOwnerHeldMonitorObservationDoesNotAdoptUnreviewedPoller(t *testing.T) {
	f, _ := newPressurePollFixture(t, false)
	if timestamp, err := f.p.CurrentHeldMonitorObservation(t.Context(), f.p.source.config, f.p.held.generation); !errors.Is(err, enrolledmonitoring.ErrUnavailable) ||
		!timestamp.IsZero() || f.calls.Load() != 1 {
		t.Fatal("non-reviewed cycle was treated as authorized")
	}
}
