package incusapi

import (
	"context"
	"sync/atomic"
	"time"
)

const (
	discoveryOriginLifetime   = 30 * time.Second
	discoveryOriginReadBudget = 5 * time.Second
)

// DiscoveryOriginBracket holds one request's initial authenticated observation
// and privately retains the same client for the second read. Copies still
// consume the same one-shot state.
type DiscoveryOriginBracket struct {
	state *discoveryOriginStart
}

type discoveryOriginStart struct {
	source             *Client
	ctx                context.Context
	requestID, profile string
	revision           int64
	started, expires   time.Time
	identity           PhysicalServerIdentity
	used               atomic.Bool
}

// DiscoveryOriginProof is an authenticated historical observation, not an
// authorization or a health lease. It is never issued from JSON or timestamps
// provided by the caller.
type DiscoveryOriginProof struct {
	requestID, profile string
	revision           int64
	started, finished  time.Time
	identity           PhysicalServerIdentity
}

// Mint the effective limit onto the same local monotonic clock, even when
// the inherited context reports a deadline with only a wall component.
func discoveryOriginDeadline(ctx context.Context, now time.Time, budget time.Duration) time.Time {
	if inherited, ok := ctx.Deadline(); ok {
		if remaining := inherited.Sub(now); remaining < budget {
			budget = remaining
		}
	}
	return now.Add(budget)
}

func (c *Client) readDiscoveryOriginIdentity(ctx context.Context, expires time.Time) (PhysicalServerIdentity, error) {
	limit := discoveryOriginDeadline(ctx, time.Now(), discoveryOriginReadBudget)
	if expires.Before(limit) {
		limit = expires
	}
	approved := func() bool { return ctx.Err() == nil && time.Now().Before(limit) }
	if !approved() {
		return PhysicalServerIdentity{}, ErrUnsupported
	}
	read, cancel := context.WithDeadline(ctx, limit)
	defer cancel()
	stillCurrent := func() bool { return read.Err() == nil && approved() }
	identity, err := c.physicalIdentityBeforeSource(read, stillCurrent)
	if err != nil {
		return PhysicalServerIdentity{}, err
	}
	if !identity.Valid() || !stillCurrent() {
		return PhysicalServerIdentity{}, ErrUnsupported
	}
	return identity, nil
}

func (c *Client) BeginDiscoveryOrigin(ctx context.Context, requestID, profile string, revision int64) (DiscoveryOriginBracket, PhysicalServerIdentity, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || len(requestID) == 0 || len(requestID) > 64 ||
		len(profile) == 0 || len(profile) > 64 || revision <= 0 {
		return DiscoveryOriginBracket{}, PhysicalServerIdentity{}, ErrUnsupported
	}
	start := time.Now()
	expires := discoveryOriginDeadline(ctx, start, discoveryOriginLifetime)
	firstLimit := start.Add(discoveryOriginReadBudget)
	if expires.Before(firstLimit) {
		firstLimit = expires
	}
	identity, err := c.readDiscoveryOriginIdentity(ctx, firstLimit)
	if err != nil {
		return DiscoveryOriginBracket{}, PhysicalServerIdentity{}, err
	}
	now := time.Now()
	if ctx.Err() != nil || !now.Before(firstLimit) || now.UTC().Before(start.UTC()) {
		return DiscoveryOriginBracket{}, PhysicalServerIdentity{}, ErrUnsupported
	}
	return DiscoveryOriginBracket{state: &discoveryOriginStart{
		source: c, ctx: ctx, requestID: requestID, profile: profile, revision: revision,
		started: start, expires: expires, identity: identity,
	}}, identity, nil
}

func (b DiscoveryOriginBracket) Finish() (DiscoveryOriginProof, error) {
	s := b.state
	if s == nil || s.used.Swap(true) || s.ctx.Err() != nil {
		return DiscoveryOriginProof{}, ErrUnsupported
	}
	limit := discoveryOriginDeadline(s.ctx, time.Now(), discoveryOriginReadBudget)
	if s.expires.Before(limit) {
		limit = s.expires
	}
	identity, err := s.source.readDiscoveryOriginIdentity(s.ctx, limit)
	finished := time.Now()
	if err != nil || s.ctx.Err() != nil || !finished.Before(limit) || identity != s.identity ||
		finished.UTC().Before(s.started.UTC()) {
		return DiscoveryOriginProof{}, ErrUnsupported
	}
	return DiscoveryOriginProof{requestID: s.requestID, profile: s.profile, revision: s.revision,
		started: s.started, finished: finished, identity: identity}, nil
}

func (p DiscoveryOriginProof) Facts(requestID, profile string, revision int64) (PhysicalServerIdentity, time.Time, time.Time, bool) {
	now := time.Now()
	if p.requestID != requestID || p.profile != profile || p.revision != revision || !p.identity.Valid() ||
		now.UTC().Before(p.finished.UTC()) || !now.Before(p.started.Add(discoveryOriginLifetime)) {
		return PhysicalServerIdentity{}, time.Time{}, time.Time{}, false
	}
	return p.identity, p.started.UTC(), p.finished.UTC(), true
}
