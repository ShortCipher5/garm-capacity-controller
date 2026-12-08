package enrolledmonitoring

import (
	"context"
	"encoding/hex"
	"time"
)

// PressureReplyReader is one deployment-selected role's bounded response to
// the exact challenge. It must enforce the supplied deadline and raw byte cap
// while reading and transfer the reply bytes exclusively. Merely returning
// bytes does not establish either role's independence or win a review.
type PressureReplyReader func(context.Context, Challenge) ([]byte, error)

const pressureReviewAttemptBudget = 12 * time.Second

// RefreshPressureReview performs one pressure review attempt, never a
// network operation of its own. This is for a trusted owner supplying the
// independently reviewed readers, not a route or arbitrary credential/source
// selector. Starting a challenge withdraws the old lease, as Begin does.
// The inherited deadline applies to the pair as a whole. An uncooperative
// reader can hold the call and block another attempt until it returns.
func (p *Projection) RefreshPressureReview(ctx context.Context, readEnrollment, readObserver PressureReplyReader) error {
	if p == nil || ctx == nil || ctx.Err() != nil || readEnrollment == nil || readObserver == nil ||
		!validPressureObserver(p.config.Observer, p.config.Enrollment) {
		return ErrUnavailable
	}
	budget, stopBudget := context.WithTimeout(ctx, pressureReviewAttemptBudget)
	defer stopBudget()
	scope, cancel := context.WithCancel(budget)
	defer cancel()
	attempt := p.startPressureReviewAttempt(scope, cancel)
	if attempt == nil {
		return ErrUnavailable
	}
	defer func() {
		cancel()
		p.releasePressureReviewAttempt(attempt)
	}()

	challenge := attempt.challenge
	nonce := hex.EncodeToString(challenge.Nonce[:])
	if scope.Err() != nil {
		return ErrUnavailable
	}
	reply, err := readEnrollment(scope, challenge)
	if err != nil || scope.Err() != nil {
		return ErrUnavailable
	}
	enrollment, ok := decodePressureReviewReply(reply, EnrollmentReviewer, nonce)
	if !ok || scope.Err() != nil {
		return ErrUnavailable
	}
	reply, err = readObserver(scope, challenge)
	if err != nil || scope.Err() != nil {
		return ErrUnavailable
	}
	observer, ok := decodePressureReviewReply(reply, ObserverReviewer, nonce)
	if !ok {
		return ErrUnavailable
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pressureReviewAttempt != attempt || scope.Err() != nil {
		return ErrUnavailable
	}
	return p.acceptLocked(scope, challenge, enrollment, observer)
}

func (p *Projection) startPressureReviewAttempt(ctx context.Context, cancel context.CancelFunc) *pressureReviewAttempt {
	p.mu.Lock()
	defer p.mu.Unlock()
	at, ok := p.now()
	if !ok || ctx.Err() != nil || !beforeDeadline(ctx, at) || p.pressureReviewAttempt != nil {
		return nil
	}
	challenge, err := p.beginLocked()
	if err != nil || ctx.Err() != nil || !beforeDeadline(ctx, challenge.Issued) {
		if err == nil {
			p.pending = Challenge{}
		}
		return nil
	}
	attempt := &pressureReviewAttempt{challenge: challenge, cancel: cancel}
	p.pressureReviewAttempt = attempt
	return attempt
}

func (p *Projection) releasePressureReviewAttempt(attempt *pressureReviewAttempt) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pressureReviewAttempt != attempt {
		return
	}
	if sameChallenge(p.pending, attempt.challenge) {
		p.pending = Challenge{}
	}
	p.pressureReviewAttempt = nil
}
