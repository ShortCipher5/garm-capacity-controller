package enrolledmonitoring

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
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

func pressureCancellationFixture(t *testing.T) (OptIn, *Projection, func() Challenge) {
	t.Helper()
	cfg, _, _ := bindingFixture(time.Now())
	cfg.Observer.Role, cfg.Observer.Mode = PressureObserverRole, PressureObserverMode
	incusPub, incusPriv := signingFixture(t)
	observerPub, observerPriv := signingFixture(t)
	p, err := NewPressureProjection(cfg, incusPub, observerPub)
	if err != nil {
		t.Fatal(err)
	}
	approve := func() Challenge {
		t.Helper()
		challenge, err := p.Begin()
		if err != nil {
			t.Fatal(err)
		}
		sign := func(role ReviewRole, key ed25519.PrivateKey) Attestation {
			t.Helper()
			msg, err := PressureAttestationMessage(role, challenge, challenge.Issued)
			if err != nil {
				t.Fatal(err)
			}
			return Attestation{Observed: challenge.Issued, Signature: ed25519.Sign(key, msg)}
		}
		if err := p.Accept(challenge, sign(EnrollmentReviewer, incusPriv), sign(ObserverReviewer, observerPriv)); err != nil {
			t.Fatal(err)
		}
		return challenge
	}
	return cfg, p, approve
}

func TestPressureWithdrawalCancelsWithoutReleasingUncooperativeRead(t *testing.T) {
	for _, mutation := range []string{"withdraw", "begin", "clock rollback"} {
		t.Run(mutation, func(t *testing.T) {
			cfg, p, approve := pressureCancellationFixture(t)
			var rollback atomic.Bool
			p.clock = func() time.Time {
				if rollback.Load() {
					return time.Now().Add(-time.Minute)
				}
				return time.Now()
			}
			approve()

			var calls atomic.Int32
			entered := make(chan context.Context, 1)
			release := make(chan struct{})
			var once sync.Once
			letReturn := func() { once.Do(func() { close(release) }) }
			defer letReturn()
			gate, err := NewPressure[int](cfg, p, sampleFunc(func(ctx context.Context) (Sample[int], error) {
				if calls.Add(1) == 1 {
					entered <- ctx
					// Deliberately ignore ctx.Done until the test lets us
					// return. A stale-but-plausible value must be dropped.
					<-release
				}
				return Sample[int]{ObservedAt: time.Now(), Observer: cfg.Observer, Value: 3}, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			type result struct {
				sample Sample[int]
				err    error
			}
			resultCh := make(chan result, 1)
			go func() {
				sample, err := gate.Read(t.Context())
				resultCh <- result{sample, err}
			}()
			var inFlight context.Context
			select {
			case inFlight = <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("pressure sampler did not enter")
			}

			switch mutation {
			case "withdraw":
				p.Withdraw()
			case "begin":
				if _, err := p.Begin(); err != nil {
					t.Fatal(err)
				}
			case "clock rollback":
				rollback.Store(true)
				if _, err := p.Current(t.Context(), cfg.Enrollment.HostID); !errors.Is(err, ErrUnavailable) {
					t.Fatal("rollback did not close the review")
				}
				rollback.Store(false)
			}
			if !errors.Is(inFlight.Err(), context.Canceled) {
				t.Fatal("review mutation returned before canceling the exact pressure read")
			}

			approve()
			if got, err := gate.Read(t.Context()); !errors.Is(err, ErrUnavailable) || got != (Sample[int]{}) || calls.Load() != 1 {
				t.Fatal("fresh review overlapped the revoked but still-running sampler")
			}

			letReturn()
			select {
			case out := <-resultCh:
				if !errors.Is(out.err, ErrUnavailable) || out.sample != (Sample[int]{}) {
					t.Fatal("stale sample escaped after replacement")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("revoked read did not finish")
			}

			if got, err := gate.Read(t.Context()); err != nil || got.Value != 3 || calls.Load() != 2 {
				t.Fatalf("completed read did not release the exact slot: %+v, %v", got, err)
			}
		})
	}
}

func TestPressureRegistrationRejectsStaleAndBoundsExactRelease(t *testing.T) {
	cfg, p, approve := pressureCancellationFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	approve()
	old, err := p.Current(ctx, cfg.Enrollment.HostID)
	if err != nil {
		t.Fatal(err)
	}
	first := p.registerPressureRead(ctx, old, cancel)
	if first == nil {
		t.Fatal("could not reserve first pressure read")
	}
	p.releasePressureRead(first)

	approve()
	if r := p.registerPressureRead(ctx, old, cancel); r != nil {
		t.Fatal("stale review registered after generation change")
	}
	current, err := p.Current(ctx, cfg.Enrollment.HostID)
	if err != nil {
		t.Fatal(err)
	}
	mismatched := current
	mismatched.IncusAt = mismatched.IncusAt.Add(-time.Millisecond)
	if r := p.registerPressureRead(ctx, mismatched, cancel); r != nil {
		t.Fatal("generation match alone registered a different review")
	}
	if r := p.registerPressureRead(context.Background(), current, cancel); r != nil {
		t.Fatal("registered an unbounded pressure read")
	}
	second := p.registerPressureRead(ctx, current, cancel)
	if second == nil {
		t.Fatal("could not reserve the current pressure read")
	}
	defer p.releasePressureRead(second)
	p.releasePressureRead(first)
	if r := p.registerPressureRead(ctx, current, cancel); r != nil {
		t.Fatal("stale release cleared the active registration")
	}
}

func TestPressureRegistrationPreservesCallerDeadlineAndReleasesOnTimeout(t *testing.T) {
	cfg, p, approve := pressureCancellationFixture(t)
	approve()
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	want, _ := ctx.Deadline()
	calls := 0
	gate, err := NewPressure[int](cfg, p, sampleFunc(func(readCtx context.Context) (Sample[int], error) {
		calls++
		if calls == 1 {
			if got, ok := readCtx.Deadline(); !ok || !got.Equal(want) {
				t.Fatal("local review replaced the earlier caller deadline")
			}
			<-readCtx.Done()
			if !errors.Is(readCtx.Err(), context.DeadlineExceeded) {
				t.Fatal("original deadline did not cancel the sample")
			}
		}
		return Sample[int]{ObservedAt: time.Now(), Observer: cfg.Observer, Value: 5}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := gate.Read(ctx); !errors.Is(err, ErrUnavailable) || got != (Sample[int]{}) || calls != 1 {
		t.Fatal("expired read returned a sample or missed the deadline fixture")
	}
	if got, err := gate.Read(t.Context()); err != nil || got.Value != 5 || calls != 2 {
		t.Fatalf("deadline held the slot or withdrew the independent review: %+v, %v", got, err)
	}
}
