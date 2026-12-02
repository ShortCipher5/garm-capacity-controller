package incusapi

import (
	"context"
	"sync/atomic"
	"time"
)

const discoveryOriginLifetime = 30 * time.Second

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
	started            time.Time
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

func (c *Client) BeginDiscoveryOrigin(ctx context.Context, requestID, profile string, revision int64) (DiscoveryOriginBracket, PhysicalServerIdentity, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || len(requestID) == 0 || len(requestID) > 64 ||
		len(profile) == 0 || len(profile) > 64 || revision <= 0 {
		return DiscoveryOriginBracket{}, PhysicalServerIdentity{}, ErrUnsupported
	}
	start := time.Now()
	read, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	identity, err := c.PhysicalIdentity(read)
	if err != nil {
		return DiscoveryOriginBracket{}, PhysicalServerIdentity{}, err
	}
	if read.Err() != nil || !identity.Valid() || time.Now().UTC().Before(start.UTC()) {
		return DiscoveryOriginBracket{}, PhysicalServerIdentity{}, ErrUnsupported
	}
	return DiscoveryOriginBracket{state: &discoveryOriginStart{
		source: c, ctx: ctx, requestID: requestID, profile: profile, revision: revision,
		started: start, identity: identity,
	}}, identity, nil
}

func (b DiscoveryOriginBracket) Finish() (DiscoveryOriginProof, error) {
	s := b.state
	if s == nil || s.used.Swap(true) || s.ctx.Err() != nil {
		return DiscoveryOriginProof{}, ErrUnsupported
	}
	read, cancel := context.WithDeadline(s.ctx, s.started.Add(discoveryOriginLifetime))
	defer cancel()
	if read.Err() != nil {
		return DiscoveryOriginProof{}, ErrUnsupported
	}
	check, end := context.WithTimeout(read, 5*time.Second)
	defer end()
	identity, err := s.source.PhysicalIdentity(check)
	finished := time.Now()
	if err != nil || check.Err() != nil || identity != s.identity ||
		finished.UTC().Before(s.started.UTC()) || !finished.Before(s.started.Add(discoveryOriginLifetime)) {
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
