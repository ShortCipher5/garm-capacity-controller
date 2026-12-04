package enrolledmonitoring

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"math"
	"sync"
	"time"
)

const challengeWindow = 30 * time.Second

type ReviewRole string

const (
	// The enrollment reviewer authenticates the current consumed Incus
	// enrollment and the independent boot-to-daemon relationship.
	EnrollmentReviewer ReviewRole = "incus-current-enrollment"
	// The observer reviewer proves the separate current fixed-command
	// read-only role, credentials, and boot on that same enrolled system.
	ObserverReviewer ReviewRole = "dedicated-os-observer"
)

type Challenge struct {
	Nonce           [32]byte
	Generation      uint64
	Issued, Expires time.Time
	Enrollment      Enrollment
	Observer        Observer
}

// AttestationMessage is a domain-separated encoding for deployment-owned
// issuer implementations. Only independent verifiers may sign it after
// authenticating their source in response to the current challenge.
func AttestationMessage(role ReviewRole, challenge Challenge, observed time.Time) ([]byte, error) {
	return attestationMessage(role, challenge, observed, validObserver, "garm/enrolled-monitoring-verification/v1")
}

// PressureAttestationMessage signs a separate display-only pressure domain.
// The reviewers still independently authenticate the current Incus/OS boot
// link and the pressure-only observer, respectively.
func PressureAttestationMessage(role ReviewRole, challenge Challenge, observed time.Time) ([]byte, error) {
	return attestationMessage(role, challenge, observed, validPressureObserver, "garm/enrolled-pressure-verification/v1")
}

func attestationMessage(role ReviewRole, challenge Challenge, observed time.Time,
	validate func(Observer, Enrollment) bool, domain string) ([]byte, error) {
	if (role != EnrollmentReviewer && role != ObserverReviewer) ||
		challenge.Nonce == ([32]byte{}) || challenge.Generation == 0 ||
		challenge.Issued.IsZero() || !challenge.Expires.Equal(challenge.Issued.Add(challengeWindow)) ||
		observed.Before(challenge.Issued) || !observed.Before(challenge.Expires) ||
		!validEnrollment(challenge.Enrollment) || !validate(challenge.Observer, challenge.Enrollment) {
		return nil, ErrUnavailable
	}
	challenge.Issued, challenge.Expires = challenge.Issued.UTC(), challenge.Expires.UTC()
	return json.Marshal(struct {
		Domain    string
		Role      ReviewRole
		Challenge Challenge
		Observed  time.Time
	}{domain, role, challenge, observed.UTC()})
}

type Attestation struct {
	Observed  time.Time
	Signature []byte
}

// Projection is an in-memory, opt-in Authority. No persisted observation can
// become a grant: a process restart has no active challenge, a new random
// challenge fences previous approvals, and either reviewer can be withdrawn
// by the deployment owner. Projection has no installed verifier, UI, or transport.
type Projection struct {
	mu                         sync.Mutex
	config                     OptIn
	enrollmentKey, observerKey ed25519.PublicKey
	generation                 uint64
	pending                    Challenge
	current                    Review
	expires                    time.Time
	last                       time.Time
	message                    func(ReviewRole, Challenge, time.Time) ([]byte, error)
	clock                      func() time.Time
	pressureRead               *pressureReadRegistration
	pressureReviewAttempt      *pressureReviewAttempt
}

// pressureReadRegistration is private to the local pressure gate. The cancel
// function belongs to its deadline context, never to a sampler or caller.
type pressureReadRegistration struct {
	cancel context.CancelFunc
}

type pressureReviewAttempt struct {
	challenge Challenge
	cancel    context.CancelFunc
}

func NewProjection(config OptIn, enrollmentKey, observerKey ed25519.PublicKey) (*Projection, error) {
	return newProjection(config, enrollmentKey, observerKey, validObserver, AttestationMessage)
}

// NewPressureProjection holds only independent pressure attestations. No
// headroom approval can supply a pressure lease or authorize a pressure read.
func NewPressureProjection(config OptIn, enrollmentKey, observerKey ed25519.PublicKey) (*Projection, error) {
	return newProjection(config, enrollmentKey, observerKey, validPressureObserver, PressureAttestationMessage)
}

func newProjection(config OptIn, enrollmentKey, observerKey ed25519.PublicKey,
	validate func(Observer, Enrollment) bool, message func(ReviewRole, Challenge, time.Time) ([]byte, error)) (*Projection, error) {
	if !config.Enabled || !validEnrollment(config.Enrollment) || !validate(config.Observer, config.Enrollment) ||
		!separateKeys(config, enrollmentKey, observerKey) {
		return nil, ErrUnavailable
	}
	return &Projection{config: config, enrollmentKey: append(ed25519.PublicKey(nil), enrollmentKey...),
		observerKey: append(ed25519.PublicKey(nil), observerKey...), message: message, clock: time.Now}, nil
}

func separateKeys(c OptIn, keys ...ed25519.PublicKey) bool {
	k := map[string]bool{c.Enrollment.DaemonSPKISHA256: true, c.Enrollment.IncusClientSPKISHA256: true,
		c.Observer.ServerSPKISHA256: true, c.Observer.ClientSPKISHA256: true}
	for _, raw := range keys {
		if len(raw) != ed25519.PublicKeySize {
			return false
		}
		der, err := x509.MarshalPKIXPublicKey(raw)
		if err != nil {
			return false
		}
		h := sha256.Sum256(der)
		d := hex.EncodeToString(h[:])
		if k[d] {
			return false
		}
		k[d] = true
	}
	return true
}

// Begin starts a new review and invalidates the prior lease. Challenges
// are bounded to this projection's one exact opted-in cohort.
func (p *Projection) Begin() (Challenge, error) {
	if p == nil {
		return Challenge{}, ErrUnavailable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.beginLocked()
}

func (p *Projection) beginLocked() (Challenge, error) {
	p.clear()
	now, ok := p.now()
	if !ok || p.generation == math.MaxUint64 {
		return Challenge{}, ErrUnavailable
	}
	p.generation++
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == ([32]byte{}) {
		return Challenge{}, ErrUnavailable
	}
	p.pending = Challenge{nonce, p.generation, now, now.Add(challengeWindow), p.config.Enrollment, p.config.Observer}
	return p.pending, nil
}

// Accept verifies both independent role claims for exactly the server-held
// pending challenge. Acceptance consumes that challenge; a stale or refused
// attempt cannot refresh a lease. A challenge owned by RefreshPressureReview
// can only be accepted through that attempt's bounded context.
func (p *Projection) Accept(challenge Challenge, enrollment, observer Attestation) error {
	if p == nil {
		return ErrUnavailable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if attempt := p.pressureReviewAttempt; attempt != nil && sameChallenge(attempt.challenge, challenge) {
		return ErrUnavailable
	}
	return p.acceptLocked(nil, challenge, enrollment, observer)
}

func (p *Projection) acceptLocked(ctx context.Context, challenge Challenge, enrollment, observer Attestation) error {
	at, ok := p.now()
	if !ok || (ctx != nil && (ctx.Err() != nil || !beforeDeadline(ctx, at))) || p.pending.Nonce == ([32]byte{}) || !sameChallenge(p.pending, challenge) || !at.Before(p.pending.Expires) ||
		enrollment.Observed.After(at) || observer.Observed.After(at) {
		return ErrUnavailable
	}
	e, errE := p.message(EnrollmentReviewer, p.pending, enrollment.Observed)
	o, errO := p.message(ObserverReviewer, p.pending, observer.Observed)
	if errE != nil || errO != nil || !ed25519.Verify(p.enrollmentKey, e, enrollment.Signature) ||
		!ed25519.Verify(p.observerKey, o, observer.Signature) {
		return ErrUnavailable
	}
	if ctx != nil {
		at, ok = p.now()
		if !ok || ctx.Err() != nil || !beforeDeadline(ctx, at) || !at.Before(p.pending.Expires) {
			return ErrUnavailable
		}
	}
	p.current = Review{Allowed: true, Enrollment: p.config.Enrollment, Observer: p.config.Observer,
		Generation: p.generation, IncusAt: enrollment.Observed.UTC(), ObserverAt: observer.Observed.UTC()}
	p.expires = minTime(enrollment.Observed.Add(freshness), observer.Observed.Add(freshness))
	p.pending = Challenge{}
	return nil
}

func sameChallenge(a, b Challenge) bool {
	return a.Nonce == b.Nonce && a.Generation == b.Generation && a.Issued.Equal(b.Issued) &&
		a.Expires.Equal(b.Expires) && a.Enrollment == b.Enrollment && a.Observer == b.Observer
}

func (p *Projection) Current(ctx context.Context, host string) (Review, error) {
	if p == nil || ctx == nil || ctx.Err() != nil {
		return Review{}, ErrUnavailable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	at, ok := p.now()
	if !ok || ctx.Err() != nil || !beforeDeadline(ctx, at) || host != p.config.Enrollment.HostID ||
		!p.current.Allowed || !at.Before(p.expires) {
		return Review{}, ErrUnavailable
	}
	return p.current, nil
}

// Withdraw synchronously invalidates the current lease and any pending proof.
func (p *Projection) Withdraw() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clear()
}

// registerPressureRead binds the local cancellation slot to the same complete
// review the gate checked. Revocation before registration is refused; a
// concurrent revoke/dial is not an atomic operation across this boundary.
func (p *Projection) registerPressureRead(ctx context.Context, review Review, cancel context.CancelFunc) *pressureReadRegistration {
	if p == nil || ctx == nil || ctx.Err() != nil || cancel == nil ||
		!validPressureObserver(p.config.Observer, p.config.Enrollment) {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	at, ok := p.now()
	deadline, bounded := ctx.Deadline()
	if !ok || !bounded || ctx.Err() != nil || !at.Before(deadline) || !at.Before(p.expires) ||
		!p.current.Allowed || p.current != review || p.pressureRead != nil {
		return nil
	}
	registration := &pressureReadRegistration{cancel: cancel}
	p.pressureRead = registration
	return registration
}

func (p *Projection) releasePressureRead(registration *pressureReadRegistration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pressureRead == registration {
		p.pressureRead = nil
	}
}

func (p *Projection) clear() {
	p.pending, p.current, p.expires = Challenge{}, Review{}, time.Time{}
	if active := p.pressureRead; active != nil && active.cancel != nil {
		// Cancel the gate's standard deadline context synchronously. No
		// sampler, resolver or transport callback is called under this
		// mutex. Keep the slot occupied until the actual owner returns.
		active.cancel()
		active.cancel = nil
	}
	if attempt := p.pressureReviewAttempt; attempt != nil && attempt.cancel != nil {
		// Keep the attempt registered if its reader ignores cancellation.
		// The old attempt's exact cleanup cannot erase a replacement review.
		attempt.cancel()
		attempt.cancel = nil
	}
}

func (p *Projection) now() (time.Time, bool) {
	at := p.clock()
	if at.IsZero() || at.Before(p.last) || at.UTC().Before(p.last.UTC()) {
		p.clear()
		return time.Time{}, false
	}
	p.last = at
	return at, true
}
