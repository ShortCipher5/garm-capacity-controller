package enrolledmonitoring

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPressureRequiresSeparateCurrentReviewAndObservedIdentity(t *testing.T) {
	ctx := context.Background()
	at := time.Now()
	legacy, _, sample := bindingFixture(at)
	scope := legacy
	scope.Observer.Role, scope.Observer.Mode = PressureObserverRole, PressureObserverMode
	sample.Observer = scope.Observer
	reader := sampleFunc(func(context.Context) (Sample[int], error) { return sample, nil })
	incusPub, incusPriv := signingFixture(t)
	observerPub, observerPriv := signingFixture(t)
	headroom, err := NewProjection(legacy, incusPub, observerPub)
	if err != nil {
		t.Fatal(err)
	}
	headroom.clock = func() time.Time { return at }
	old, err := headroom.Begin()
	if err != nil {
		t.Fatal(err)
	}
	oldIncus := signReview(t, EnrollmentReviewer, incusPriv, old, at)
	oldObserver := signReview(t, ObserverReviewer, observerPriv, old, at)
	if err := headroom.Accept(old, oldIncus, oldObserver); err != nil {
		t.Fatal(err)
	}
	if _, err := New[int](scope, headroom, reader); !errors.Is(err, ErrUnavailable) {
		t.Fatal("legacy gate constructor accepted pressure")
	}
	if _, err := NewProjection(scope, incusPub, observerPub); !errors.Is(err, ErrUnavailable) {
		t.Fatal("legacy projection accepted pressure")
	}
	if _, err := NewPressureProjection(legacy, incusPub, observerPub); !errors.Is(err, ErrUnavailable) {
		t.Fatal("pressure projection accepted legacy scope")
	}
	if _, err := NewPressure[int](legacy, headroom, reader); !errors.Is(err, ErrUnavailable) {
		t.Fatal("pressure gate accepted legacy scope")
	}
	if _, err := NewPressureProjection(scope, incusPub, incusPub); !errors.Is(err, ErrUnavailable) {
		t.Fatal("one pressure authority substituted for two")
	}
	wrong, err := NewPressure[int](scope, headroom, sampleFunc(func(context.Context) (Sample[int], error) {
		t.Fatal("legacy approval reached pressure source")
		return Sample[int]{}, ErrUnavailable
	}))
	if err != nil {
		t.Fatal(err)
	}
	wrong.clock = func() time.Time { return at }
	if _, err := wrong.Read(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("legacy approval authorized pressure")
	}

	pressure, err := NewPressureProjection(scope, incusPub, observerPub)
	if err != nil {
		t.Fatal(err)
	}
	pressure.clock = func() time.Time { return at }
	gate, err := NewPressure[int](scope, pressure, reader)
	if err != nil {
		t.Fatal(err)
	}
	gate.clock = func() time.Time { return at }
	c, err := pressure.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AttestationMessage(EnrollmentReviewer, c, at); !errors.Is(err, ErrUnavailable) {
		t.Fatal("pressure challenge was signable by legacy message builder")
	}
	if _, err := PressureAttestationMessage(EnrollmentReviewer, old, at); !errors.Is(err, ErrUnavailable) {
		t.Fatal("legacy challenge was signable in pressure domain")
	}
	sign := func(role ReviewRole, key ed25519.PrivateKey, challenge Challenge) Attestation {
		t.Helper()
		msg, err := PressureAttestationMessage(role, challenge, at)
		if err != nil {
			t.Fatal(err)
		}
		return Attestation{at, ed25519.Sign(key, msg)}
	}
	incus := sign(EnrollmentReviewer, incusPriv, c)
	observer := sign(ObserverReviewer, observerPriv, c)
	if err := pressure.Accept(c, oldIncus, oldObserver); !errors.Is(err, ErrUnavailable) {
		t.Fatal("legacy signatures authorized the pressure lease")
	}
	for _, changed := range []struct {
		change func(*Challenge)
		role   ReviewRole
	}{
		{func(c *Challenge) { c.Enrollment.ConnectionRevision++ }, EnrollmentReviewer},
		{func(c *Challenge) { c.Observer.BootID = "00112233-4455-6677-8899-aabbccddeeff" }, EnrollmentReviewer},
		{func(c *Challenge) { c.Observer.ServerSPKISHA256 = strings.Repeat("2", 64) }, ObserverReviewer},
		{func(c *Challenge) { c.Observer.ClientSPKISHA256 = strings.Repeat("3", 64) }, ObserverReviewer},
	} {
		other := c
		changed.change(&other)
		left, right := incus, observer
		if changed.role == EnrollmentReviewer {
			left = sign(changed.role, incusPriv, other)
		} else {
			right = sign(changed.role, observerPriv, other)
		}
		if err := pressure.Accept(c, left, right); !errors.Is(err, ErrUnavailable) {
			t.Fatal("incorrect current host/observer accepted")
		}
	}
	if err := pressure.Accept(c, incus, observer); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Observer){
		func(o *Observer) { o.BootID = "00112233-4455-6677-8899-aabbccddeeff" },
		func(o *Observer) { o.ServerSPKISHA256 = strings.Repeat("2", 64) },
		func(o *Observer) { o.ClientSPKISHA256 = strings.Repeat("3", 64) },
	} {
		sample.Observer = scope.Observer
		change(&sample.Observer)
		if got, err := gate.Read(ctx); !errors.Is(err, ErrUnavailable) || got != (Sample[int]{}) {
			t.Fatalf("unbound pressure sample published: %+v, %v", got, err)
		}
	}
	sample.Observer = scope.Observer
	if got, err := gate.Read(ctx); err != nil || got != sample {
		t.Fatalf("exact reviewed sample rejected: %+v, %v", got, err)
	}
	pressure.Withdraw()
	if got, err := gate.Read(ctx); !errors.Is(err, ErrUnavailable) || got != (Sample[int]{}) {
		t.Fatalf("revoked review scheduled output: %+v, %v", got, err)
	}
}
