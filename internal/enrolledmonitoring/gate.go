// Package enrolledmonitoring provides an offline, explicitly opted-in policy
// for reviewing enrolled-host telemetry. It issues no credentials, transport,
// installation, boot or admission authority and has no default runtime caller.
package enrolledmonitoring

import (
	"context"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"
)

var ErrUnavailable = errors.New("enrolled host monitoring unavailable")

const (
	freshness  = 90 * time.Second
	readBudget = 12 * time.Second
)

var locator = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
var bootID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Enrollment identifies historical origin, not monitoring authority. No
// endpoint or DNS/IP is accepted as a substitute for this identity.
type Enrollment struct {
	HostID, ReviewID, ReviewRevision, ConnectionID string
	ConnectionRevision                             int64
	OriginSHA256, ScopeSHA256, DaemonSPKISHA256    string
	// Not in #541: the authority must separately verify the currently
	// enrolled Incus client key. All key digests hash canonical DER SPKI
	// so reusing the same signer across TLS and SSH still conflicts.
	IncusClientSPKISHA256 string
}

type Observer struct {
	Role, Mode                                 string
	ServerSPKISHA256, ClientSPKISHA256, BootID string
}

// OptIn is supplied solely by separately authorized deployment configuration.
// Enrollment proof does not set Enabled or select an observer.
type OptIn struct {
	Enabled    bool
	Enrollment Enrollment
	Observer   Observer
}

// Review is read by a trusted deployment-owned Authority, never parsed from
// browser inputs, telemetry output, or a self-asserted privilege claim. The
// authority must independently verify:
//   - current consumed enrollment and connection, exact active revisions,
//     the current Incus daemon pin, and the historical #541 origin;
//   - same-host Incus-to-OS boot linkage independently of names and addresses;
//   - the separately reviewed fixed-command read-only observer and credential.
//
// The generation is one monotonic immutable publication lease; no ABA or
// reuse after revocation. Both observations are controller receipt times.
type Review struct {
	Allowed             bool
	Enrollment          Enrollment
	Observer            Observer
	Generation          uint64
	IncusAt, ObserverAt time.Time
}

type Authority interface {
	Current(context.Context, string) (Review, error)
}

// ObservedAt is the controller's observation time for this exact read,
// not a remote clock or a cache timestamp carried from an earlier read.
type Sample[T any] struct {
	Observer   Observer
	ObservedAt time.Time
	Value      T
}

// Sampler should be backed by a fixed-command transport that authenticates
// the server and client keys, and obtains the boot ID and values in one read.
type Sampler[T any] interface {
	ReadEnrolledSample(context.Context) (Sample[T], error)
}

type Gate[T any] struct {
	config             OptIn
	authority          Authority
	sampler            Sampler[T]
	clock              func() time.Time
	pressureProjection *Projection
}

func New[T any](c OptIn, authority Authority, sampler Sampler[T]) (*Gate[T], error) {
	return newGate(c, authority, sampler, validObserver)
}

const (
	PressureObserverRole = "garm-pressure"
	PressureObserverMode = "fixed-bound-pressure-v1"
)

// NewPressure opts in only to display-only pressure observations. The gate
// does not establish host provenance: its two independent reviewers and
// actual same-session sampler must establish the current host binding.
func NewPressure[T any](c OptIn, authority Authority, sampler Sampler[T]) (*Gate[T], error) {
	g, err := newGate(c, authority, sampler, validPressureObserver)
	if err == nil {
		// Only the concrete local pressure projection can signal exact
		// generation withdrawal. Other authorities keep their existing
		// deadline and post-read checks.
		g.pressureProjection, _ = authority.(*Projection)
	}
	return g, err
}

func newGate[T any](c OptIn, authority Authority, sampler Sampler[T], validate func(Observer, Enrollment) bool) (*Gate[T], error) {
	if !c.Enabled || !validEnrollment(c.Enrollment) || !validate(c.Observer, c.Enrollment) ||
		authority == nil || sampler == nil {
		return nil, ErrUnavailable
	}
	return &Gate[T]{config: c, authority: authority, sampler: sampler, clock: time.Now}, nil
}

// Read checks the exact fresh lease immediately before sampling and again
// before publishing; historical enrollment alone never permits the read.
// Expiry, revocation, source refusal and replacement return no sample.
func (g *Gate[T]) Read(ctx context.Context) (Sample[T], error) {
	var none Sample[T]
	if g == nil || ctx == nil || ctx.Err() != nil {
		return none, ErrUnavailable
	}
	ctx, cancelRead := context.WithTimeout(ctx, readBudget)
	defer cancelRead()
	started := g.clock()
	if ctx.Err() != nil || !beforeDeadline(ctx, started) {
		return none, ErrUnavailable
	}
	before, err := g.authority.Current(ctx, g.config.Enrollment.HostID)
	now := g.clock()
	if err != nil || ctx.Err() != nil || now.Before(started) || !beforeDeadline(ctx, now) || !g.validReview(before, now) {
		return none, ErrUnavailable
	}
	expires := minTime(before.IncusAt.Add(freshness), before.ObserverAt.Add(freshness))
	readCtx, cancel := context.WithDeadline(ctx, expires)
	var registration *pressureReadRegistration
	defer func() {
		// Cancel without holding the projection mutex before releasing
		// the exact slot. A canceled sampler still owns it until return.
		cancel()
		if registration != nil {
			g.pressureProjection.releasePressureRead(registration)
		}
	}()
	if p := g.pressureProjection; p != nil {
		registration = p.registerPressureRead(readCtx, before, cancel)
		if registration == nil {
			return none, ErrUnavailable
		}
	}
	sampleStarted := g.clock()
	if readCtx.Err() != nil || sampleStarted.Before(now) || !beforeDeadline(readCtx, sampleStarted) {
		return none, ErrUnavailable
	}
	out, err := g.sampler.ReadEnrolledSample(readCtx)
	received := g.clock()
	if err != nil || readCtx.Err() != nil || !beforeDeadline(readCtx, received) || received.Before(sampleStarted) || out.Observer != before.Observer ||
		out.ObservedAt.Before(sampleStarted) || !fresh(out.ObservedAt, received) {
		return none, ErrUnavailable
	}
	reviewStarted := g.clock()
	if readCtx.Err() != nil || reviewStarted.Before(received) || !beforeDeadline(readCtx, reviewStarted) {
		return none, ErrUnavailable
	}
	after, err := g.authority.Current(readCtx, g.config.Enrollment.HostID)
	finished := g.clock()
	if err != nil || readCtx.Err() != nil || !beforeDeadline(readCtx, finished) || finished.Before(reviewStarted) || !finished.Before(expires) ||
		!g.validReview(after, finished) || after.Generation != before.Generation ||
		after.IncusAt.Before(before.IncusAt) || after.ObserverAt.Before(before.ObserverAt) ||
		!fresh(out.ObservedAt, finished) {
		return none, ErrUnavailable
	}
	return out, nil
}

func (g *Gate[T]) validReview(r Review, now time.Time) bool {
	return r.Allowed && r.Generation > 0 && r.Enrollment == g.config.Enrollment &&
		r.Observer == g.config.Observer && fresh(r.IncusAt, now) && fresh(r.ObserverAt, now)
}

func fresh(t, now time.Time) bool {
	return !t.IsZero() && !now.IsZero() && !t.After(now) && now.Before(t.Add(freshness))
}

func validEnrollment(e Enrollment) bool {
	return locator.MatchString(e.HostID) && locator.MatchString(e.ReviewID) &&
		locator.MatchString(e.ConnectionID) && e.ConnectionRevision > 0 &&
		digest(e.ReviewRevision) && digest(e.OriginSHA256) && digest(e.ScopeSHA256) &&
		digest(e.DaemonSPKISHA256) && digest(e.IncusClientSPKISHA256) && e.DaemonSPKISHA256 != e.IncusClientSPKISHA256
}

func validObserver(o Observer, e Enrollment) bool {
	return o.Role == "garm-inventory" && o.Mode == "fixed-bound-headroom" && validObserverIdentity(o, e)
}

func validPressureObserver(o Observer, e Enrollment) bool {
	return o.Role == PressureObserverRole && o.Mode == PressureObserverMode && validObserverIdentity(o, e)
}

func validObserverIdentity(o Observer, e Enrollment) bool {
	return bootID.MatchString(o.BootID) && o.BootID != "00000000-0000-0000-0000-000000000000" &&
		digest(o.ServerSPKISHA256) && digest(o.ClientSPKISHA256) &&
		o.ServerSPKISHA256 != o.ClientSPKISHA256 &&
		o.ServerSPKISHA256 != e.DaemonSPKISHA256 && o.ClientSPKISHA256 != e.DaemonSPKISHA256 &&
		o.ServerSPKISHA256 != e.IncusClientSPKISHA256 && o.ClientSPKISHA256 != e.IncusClientSPKISHA256
}

func digest(v string) bool {
	if len(v) != 64 || v == strings.Repeat("0", 64) {
		return false
	}
	b, err := hex.DecodeString(v)
	return err == nil && hex.EncodeToString(b) == v
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func beforeDeadline(ctx context.Context, at time.Time) bool {
	deadline, set := ctx.Deadline()
	return !set || at.Before(deadline)
}
