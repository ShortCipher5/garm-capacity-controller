package enrolledmonitoring

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newPressureReviewAttemptFixture(t *testing.T) (*Projection, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	cfg, _, _ := bindingFixture(time.Now())
	cfg.Observer.Role, cfg.Observer.Mode = PressureObserverRole, PressureObserverMode
	ep, ek := signingFixture(t)
	op, ok := signingFixture(t)
	p, err := NewPressureProjection(cfg, ep, op)
	if err != nil {
		t.Fatal(err)
	}
	return p, ek, ok
}

func TestPressureReviewAttemptUsesOneChallengeAndSharedDeadline(t *testing.T) {
	p, ek, ok := newPressureReviewAttemptFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	before := time.Now()
	deadline, _ := ctx.Deadline()
	var first Challenge
	err := p.RefreshPressureReview(ctx, func(readCtx context.Context, challenge Challenge) ([]byte, error) {
		first = challenge
		if got, ok := readCtx.Deadline(); !ok || !got.Equal(deadline) ||
			challenge.Enrollment != p.config.Enrollment || challenge.Observer != p.config.Observer ||
			challenge.Issued.Before(before) {
			t.Fatal("unbound challenge or lost caller deadline")
		}
		if _, err := p.Current(readCtx, challenge.Enrollment.HostID); !errors.Is(err, ErrUnavailable) {
			t.Fatal("read in progress minted a review")
		}
		return pressureReviewReplyFixture(t, EnrollmentReviewer, ek, challenge, challenge.Issued), nil
	}, func(readCtx context.Context, challenge Challenge) ([]byte, error) {
		if got, ok := readCtx.Deadline(); !ok || !got.Equal(deadline) || challenge != first {
			t.Fatal("second reviewer got a different challenge or a fresh timer")
		}
		return pressureReviewReplyFixture(t, ObserverReviewer, ok, challenge, challenge.Issued), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := p.Current(t.Context(), first.Enrollment.HostID); err != nil ||
		r.Generation != first.Generation || r.Observer != first.Observer {
		t.Fatalf("independently signed exact challenge did not produce its review: %+v, %v", r, err)
	}
}

func TestPressureReviewAttemptRefusesWrongRoleBootAndProofSize(t *testing.T) {
	for _, mode := range []string{"oversized", "wrong-role", "wrong-boot", "same-signer"} {
		t.Run(mode, func(t *testing.T) {
			p, ek, ok := newPressureReviewAttemptFixture(t)
			first := func(_ context.Context, c Challenge) ([]byte, error) {
				switch mode {
				case "oversized":
					return make([]byte, MaxPressureReviewReplyBytes+1), nil
				case "wrong-role":
					return pressureReviewReplyFixture(t, ObserverReviewer, ok, c, c.Issued), nil
				default:
					return pressureReviewReplyFixture(t, EnrollmentReviewer, ek, c, c.Issued), nil
				}
			}
			second := func(_ context.Context, c Challenge) ([]byte, error) {
				if mode == "oversized" || mode == "wrong-role" {
					t.Fatal("malformed or wrong-role first reply reached second reader")
				}
				if mode == "wrong-boot" {
					c.Observer.BootID = "00112233-4455-6677-8899-aabbccddeeff"
				}
				key := ok
				if mode == "same-signer" {
					key = ek
				}
				return pressureReviewReplyFixture(t, ObserverReviewer, key, c, c.Issued), nil
			}
			if err := p.RefreshPressureReview(t.Context(), first, second); !errors.Is(err, ErrUnavailable) {
				t.Fatal("false or oversized reply pair became a lease")
			}
			if _, err := p.Current(t.Context(), p.config.Enrollment.HostID); !errors.Is(err, ErrUnavailable) {
				t.Fatal("failed attempt minted authority")
			}
		})
	}
}

func TestPressureReviewAttemptRevocationFencesLateReplyAndKeepsReplacement(t *testing.T) {
	p, ek, ok := newPressureReviewAttemptFixture(t)
	entered := make(chan context.Context, 1)
	done := make(chan error, 1)
	release := make(chan struct{})
	var once sync.Once
	letReturn := func() { once.Do(func() { close(release) }) }
	defer letReturn()
	var otherCalls atomic.Int32
	other := func(context.Context, Challenge) ([]byte, error) {
		otherCalls.Add(1)
		return nil, errors.New("must not dispatch replacement or observer")
	}
	go func() {
		done <- p.RefreshPressureReview(t.Context(), func(ctx context.Context, c Challenge) ([]byte, error) {
			entered <- ctx
			<-release // deliberately ignores cancellation until released
			return pressureReviewReplyFixture(t, EnrollmentReviewer, ek, c, c.Issued), nil
		}, other)
	}()
	var active context.Context
	select {
	case active = <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first issued-reader fixture never started")
	}

	p.Withdraw()
	if !errors.Is(active.Err(), context.Canceled) {
		t.Fatal("withdrawal did not cancel the active review reader")
	}
	if err := p.RefreshPressureReview(t.Context(), other, other); !errors.Is(err, ErrUnavailable) || otherCalls.Load() != 0 {
		t.Fatal("replacement callback overlapped a canceled but running reader")
	}

	// An independently reviewed manual replacement is still allowed by
	// the existing API. The aborted owner's cleanup must not erase it.
	replacement, err := p.Begin()
	if err != nil {
		t.Fatal(err)
	}
	letReturn()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) || otherCalls.Load() != 0 {
			t.Fatal("revoked first reply reached acceptance or the second reader")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("released reader kept ownership")
	}
	e := pressureReviewReplyFixture(t, EnrollmentReviewer, ek, replacement, replacement.Issued)
	o := pressureReviewReplyFixture(t, ObserverReviewer, ok, replacement, replacement.Issued)
	if err := p.AcceptPressureReviewReplies(replacement, e, o); err != nil {
		t.Fatalf("late failed attempt erased independently replaced challenge: %v", err)
	}
}

func TestPressureReviewAttemptDoesNotAcceptLatePairOrHoldSlotAfterDeadline(t *testing.T) {
	p, ek, ok := newPressureReviewAttemptFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	first := func(_ context.Context, c Challenge) ([]byte, error) {
		return pressureReviewReplyFixture(t, EnrollmentReviewer, ek, c, c.Issued), nil
	}
	second := func(_ context.Context, c Challenge) ([]byte, error) {
		return pressureReviewReplyFixture(t, ObserverReviewer, ok, c, c.Issued), nil
	}
	err := p.RefreshPressureReview(ctx, first, func(readCtx context.Context, c Challenge) ([]byte, error) {
		<-readCtx.Done()
		return second(readCtx, c)
	})
	if !errors.Is(err, ErrUnavailable) || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal("observer reply arriving after parent deadline was accepted")
	}
	if _, err := p.Current(t.Context(), p.config.Enrollment.HostID); !errors.Is(err, ErrUnavailable) {
		t.Fatal("late review remained current")
	}
	if err := p.RefreshPressureReview(t.Context(), first, second); err != nil {
		t.Fatalf("expired attempt held the review slot: %v", err)
	}
}

func TestPressureReviewAttemptReservesAcceptanceAcrossCancellation(t *testing.T) {
	p, ek, ok := newPressureReviewAttemptFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type issuedReview struct {
		challenge Challenge
		ctx       context.Context
	}
	issued := make(chan issuedReview, 1)
	done := make(chan error, 1)
	release := make(chan struct{})
	var once sync.Once
	letReturn := func() { once.Do(func() { close(release) }) }
	defer letReturn()

	var observerCalls atomic.Int32
	go func() {
		done <- p.RefreshPressureReview(ctx, func(scope context.Context, c Challenge) ([]byte, error) {
			issued <- issuedReview{c, scope}
			<-release // Keep the exact attempt owned after its context ends.
			return nil, ErrUnavailable
		}, func(context.Context, Challenge) ([]byte, error) {
			observerCalls.Add(1)
			return nil, ErrUnavailable
		})
	}()

	var active issuedReview
	select {
	case active = <-issued:
	case <-time.After(2 * time.Second):
		t.Fatal("attempt never issued a challenge")
	}
	c := active.challenge
	er := pressureReviewReplyFixture(t, EnrollmentReviewer, ek, c, c.Issued)
	or := pressureReviewReplyFixture(t, ObserverReviewer, ok, c, c.Issued)
	nonce := hex.EncodeToString(c.Nonce[:])
	e, eOK := decodePressureReviewReply(er, EnrollmentReviewer, nonce)
	o, oOK := decodePressureReviewReply(or, ObserverReviewer, nonce)
	if !eOK || !oOK {
		t.Fatal("valid reply fixtures did not decode")
	}
	assertManualRefusal := func() {
		t.Helper()
		if err := p.Accept(c, e, o); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("public acceptance used an attempt-owned challenge: %v", err)
		}
		if err := p.AcceptPressureReviewReplies(c, er, or); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("wire acceptance used an attempt-owned challenge: %v", err)
		}
		if _, err := p.Current(t.Context(), c.Enrollment.HostID); !errors.Is(err, ErrUnavailable) {
			t.Fatal("a public acceptance published an attempt-owned review")
		}
	}

	assertManualRefusal()
	cancel()
	<-active.ctx.Done()
	assertManualRefusal()

	// A new manual generation is not owned by the canceled attempt, even
	// while its uncooperative callback is still holding the refresh slot.
	replacement, err := p.Begin()
	if err != nil {
		t.Fatal(err)
	}
	er = pressureReviewReplyFixture(t, EnrollmentReviewer, ek, replacement, replacement.Issued)
	or = pressureReviewReplyFixture(t, ObserverReviewer, ok, replacement, replacement.Issued)
	if err := p.AcceptPressureReviewReplies(replacement, er, or); err != nil {
		t.Fatalf("public acceptance refused an independent challenge: %v", err)
	}
	letReturn()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) || observerCalls.Load() != 0 {
			t.Fatalf("canceled attempt continued after release: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("released attempt did not return")
	}
	if view, err := p.Current(t.Context(), c.Enrollment.HostID); err != nil || view.Generation != replacement.Generation {
		t.Fatalf("canceled exact-attempt cleanup changed the independent review: %+v, %v", view, err)
	}
}
