//go:build linux

package main

import (
	"context"
	"sync/atomic"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
)

// observerPressureRuntime supervises prebuilt sources; preparation still needs
// independently reviewed same-host provenance and a pressure-only lease. It
// obtains no credentials, enrolls nothing, and never serves a separate route.
type observerPressureRuntime struct {
	dashboard *observerview.PressureDashboard
	pollers   []observerview.PressurePoller
	hosts     []string
	started   *atomic.Bool // copies of this startup handle cannot start a second owner
}

var _ observerPressureAddon = (*observerPressureRuntime)(nil)

// newObserverPressureRuntime is a startup-only seam. Nil inventory and
// sources preserve the original observer. An approved host without a source
// can display unavailable but never starts a worker. The observed source map
// must already be assembled by deployment-owned enrollment, not the browser.
func newObserverPressureRuntime(approved []string, sources map[string]*observerview.EnrolledPressureProjection) (*observerPressureRuntime, error) {
	if len(approved) == 0 && len(sources) == 0 {
		return nil, nil
	}
	dashboard, err := observerview.NewPressureDashboard(approved, sources)
	if err != nil {
		return nil, err
	}
	r := &observerPressureRuntime{dashboard: dashboard, pollers: make([]observerview.PressurePoller, 0, len(sources)), started: new(atomic.Bool)}
	for _, host := range approved {
		if source, found := sources[host]; found {
			poller, err := observerview.NewPressurePoller(source)
			if err != nil {
				return nil, err
			}
			// Use the same canonical worker state as the frozen dashboard.
			// A copied handle does not create a separate poll or sample cache.
			r.pollers = append(r.pollers, *poller)
			r.hosts = append(r.hosts, host)
		}
	}
	return r, nil
}

func (r *observerPressureRuntime) attach(handler *observerview.Handler) {
	if r != nil && handler != nil {
		handler.SetPressureDashboard(r.dashboard)
	}
}

// run is single-use. It waits for poller exits while the observer is live,
// but cancellation ends supervision even if a prepared sampler does not
// return. That is not a join: the canonical poller retains its owner until
// the call returns, preventing another in-flight capture for that source.
// Cancellation immediately hides that owner's held data and any late result
// is discarded by the poller. Samplers must cooperate for resource cleanup.
func (r *observerPressureRuntime) run(ctx context.Context) {
	r.runReviewed(ctx, nil)
}

// reviewedObserverPressureAddon is composed only from an already validated,
// current-only source roster and its exact independently prepared reviews.
// It is not selected by installed CLI startup.
type reviewedObserverPressureAddon struct {
	runtime  *observerPressureRuntime
	reviews  *observerPressureReviewBindings
	history  *observerPressureHistoryOwner
	advisory *installedPressureAdvisory
}

var _ observerPressureAddon = (*reviewedObserverPressureAddon)(nil)

func newReviewedObserverPressureAddon(sources *observerPressureSources, reviews *observerPressureReviewBindings) (*reviewedObserverPressureAddon, error) {
	if sources != nil && sources.history != nil {
		return nil, gatewayrpc.ErrConfiguration
	}
	return newReviewedPressureWorkers(sources, reviews)
}

func newHistoryReviewedObserverPressureAddon(sources *observerPressureSources, reviews *observerPressureReviewBindings) (*reviewedObserverPressureAddon, error) {
	if sources == nil || sources.history == nil {
		return nil, gatewayrpc.ErrConfiguration
	}
	return newReviewedPressureWorkers(sources, reviews)
}

func newReviewedPressureWorkers(sources *observerPressureSources, reviews *observerPressureReviewBindings) (*reviewedObserverPressureAddon, error) {
	if sources == nil && reviews == nil {
		return nil, nil
	}
	if sources == nil || sources.runtime == nil || reviews == nil || reviews.sources != sources ||
		len(sources.runtime.hosts) == 0 || len(sources.runtime.hosts) != len(sources.runtime.pollers) ||
		len(sources.runtime.hosts) != len(reviews.refreshers) {
		return nil, gatewayrpc.ErrConfiguration
	}
	for _, host := range sources.runtime.hosts {
		if reviews.refreshers[host] == nil {
			return nil, gatewayrpc.ErrConfiguration
		}
	}
	return &reviewedObserverPressureAddon{runtime: sources.runtime, reviews: reviews}, nil
}

func (a *reviewedObserverPressureAddon) attach(handler *observerview.Handler) {
	if a != nil {
		a.runtime.attach(handler)
		if a.advisory != nil {
			a.advisory.attach(handler)
		}
		if a.history != nil {
			a.history.attachHistory(handler)
		}
	}
}

func (a *reviewedObserverPressureAddon) run(ctx context.Context) {
	if a != nil {
		if a.history == nil {
			a.runtime.runWithAdvisory(ctx, a.reviews, a.advisory)
			return
		}
		life, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.history.runHistory(life)
		}()
		a.runtime.runWithAdvisory(life, a.reviews, a.advisory)
		cancel()
		<-done
	}
}

func (r *observerPressureRuntime) runReviewed(ctx context.Context, reviews *observerPressureReviewBindings) {
	r.runWithAdvisory(ctx, reviews, nil)
}

func (r *observerPressureRuntime) runWithAdvisory(ctx context.Context, reviews *observerPressureReviewBindings, advisory *installedPressureAdvisory) {
	if r == nil || r.started == nil || ctx == nil || ctx.Err() != nil || !r.started.CompareAndSwap(false, true) {
		return
	}
	// One completion per worker, no blocked sender and no extra waiter
	// goroutine to outlive the observer if an acquisition never returns.
	done := make(chan struct{}, len(r.pollers))
	for i, poller := range r.pollers {
		go func() {
			if reviews == nil {
				poller.Run(ctx)
			} else if advisory != nil && r.hosts[i] == advisory.identity.Host {
				poller.RunReviewedAdvisory(ctx, reviews.refreshers[r.hosts[i]], advisory.identity, advisory.policy)
			} else {
				poller.RunReviewed(ctx, reviews.refreshers[r.hosts[i]])
			}
			done <- struct{}{}
		}()
	}
	for range r.pollers {
		select {
		case <-done:
		case <-ctx.Done():
			return
		}
	}
}
