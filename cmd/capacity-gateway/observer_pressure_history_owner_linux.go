//go:build linux

package main

import (
	"context"
	"maps"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostpressurehistory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
)

// observerPressureHistoryOwner belongs to exactly one host-history store and
// its original enrollment-aware projections. It never signs a policy, obtains
// host credentials, starts a sampler, or manufactures a trusted roster.
// A trusted startup composer must pass the verified retention policy, the
// earlier of the manifest/envelope expiries, and their matching live epoch.
type observerPressureHistoryOwner struct {
	mu        sync.Mutex
	epoch     context.Context
	expiry    time.Time
	anchor    time.Time
	ttl       time.Duration
	retention *hostpressurehistory.Retention
	directory map[string]hostpressurehistory.ActiveLookup
	running   context.Context
	used      bool
}

func newObserverPressureHistoryOwner(src *observerPressureSources, epoch context.Context, expires time.Time, ttl time.Duration) (*observerPressureHistoryOwner, error) {
	now := time.Now()
	if !observerPressureAuthorityLive(epoch) || !now.Before(expires) || ttl < time.Second || ttl > time.Hour || ttl%time.Second != 0 ||
		src == nil || src.runtime == nil || src.history == nil || len(src.runtime.hosts) == 0 || len(src.historyLookups) != len(src.runtime.hosts) {
		return nil, gatewayrpc.ErrConfiguration
	}
	for _, host := range src.runtime.hosts {
		if src.historyLookups[host] == nil {
			return nil, gatewayrpc.ErrConfiguration
		}
	}
	retention, err := hostpressurehistory.NewRetention(src.history, ttl, now)
	if err != nil {
		return nil, err
	}
	return &observerPressureHistoryOwner{epoch: epoch, expiry: expires, ttl: ttl, anchor: now, retention: retention, directory: maps.Clone(src.historyLookups)}, nil
}

// Install only before serving. An attached but not running owner rejects all
// reads; cancellation is checked directly on both sides of roster lookup.
func (o *observerPressureHistoryOwner) attachHistory(h *observerview.Handler) {
	if o != nil && h != nil {
		h.SetHostPressureHistoryLookup(o.lookup)
	}
}

func (o *observerPressureHistoryOwner) activeLocked(now time.Time) bool {
	return observerPressureAuthorityLive(o.epoch) && observerPressureAuthorityLive(o.running) && now.Before(o.expiry)
}

func (o *observerPressureHistoryOwner) lookup(ctx context.Context, host string) (hostpressurehistory.ActiveBinding, error) {
	var none hostpressurehistory.ActiveBinding
	if o == nil || ctx == nil || ctx.Err() != nil {
		return none, hostpressurehistory.ErrInactive
	}
	o.mu.Lock()
	now := time.Now()
	get := o.directory[host]
	if get == nil || !o.activeLocked(now) {
		o.mu.Unlock()
		return none, hostpressurehistory.ErrInactive
	}
	// Prune before a bounded read as well as during idle periods. Take both
	// clock values under the same lock, so concurrent lookups cannot reorder them.
	guarded := observerlease.With(ctx, func() bool { return o.activeLocked(time.Now()) })
	_, err := o.retention.TickGuarded(guarded, now, now.Sub(o.anchor))
	o.mu.Unlock()
	if err != nil {
		return none, hostpressurehistory.ErrInactive
	}
	b, err := get(ctx, host)
	o.mu.Lock()
	live := o.activeLocked(time.Now())
	o.mu.Unlock()
	if err != nil || ctx.Err() != nil || !live || b.Scope.Host != host || b.Generation == 0 || b.Recorder == nil {
		return none, hostpressurehistory.ErrInactive
	}
	return b, nil
}

// runHistory is single-use, and runs independently of reviewer/SSH I/O.
// Its caller owns invocation and must supply an independently cancellable
// shutdown context, not Background. Pollers may never complete a sample.
func (o *observerPressureHistoryOwner) runHistory(shutdown context.Context) {
	if o == nil || !observerPressureAuthorityLive(shutdown) {
		return
	}
	o.mu.Lock()
	if o.used || !observerPressureAuthorityLive(o.epoch) || !time.Now().Before(o.expiry) {
		o.mu.Unlock()
		return
	}
	o.used = true
	o.running = shutdown
	o.mu.Unlock()
	ticker := time.NewTicker(min(o.ttl, time.Minute))
	timer := time.NewTimer(time.Until(o.expiry))
	defer func() {
		ticker.Stop()
		timer.Stop()
		o.mu.Lock()
		o.running = nil
		o.directory = nil
		o.retention = nil
		o.mu.Unlock()
	}()
	for {
		select {
		case <-shutdown.Done():
			return
		case <-o.epoch.Done():
			return
		case <-timer.C:
			return
		case <-ticker.C:
			o.mu.Lock()
			now := time.Now()
			if !o.activeLocked(now) {
				o.mu.Unlock()
				return
			}
			guarded := observerlease.With(shutdown, func() bool { return o.activeLocked(time.Now()) })
			_, _ = o.retention.TickGuarded(guarded, now, now.Sub(o.anchor))
			o.mu.Unlock()
		}
	}
}
