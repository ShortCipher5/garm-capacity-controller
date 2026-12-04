//go:build linux

package main

import (
	"context"
	"sync"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
)

// observerPressureRuntime supervises prebuilt sources; preparation still needs
// independently reviewed same-host provenance and a pressure-only lease. It
// obtains no credentials, enrolls nothing, and never serves a separate route.
type observerPressureRuntime struct {
	dashboard *observerview.PressureDashboard
	pollers   []observerview.PressurePoller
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
	r := &observerPressureRuntime{dashboard: dashboard, pollers: make([]observerview.PressurePoller, 0, len(sources))}
	for _, host := range approved {
		if source, found := sources[host]; found {
			poller, err := observerview.NewPressurePoller(source)
			if err != nil {
				return nil, err
			}
			// Use the same canonical worker state as the frozen dashboard.
			// A copied handle does not create a separate poll or sample cache.
			r.pollers = append(r.pollers, *poller)
		}
	}
	return r, nil
}

func (r *observerPressureRuntime) attach(handler *observerview.Handler) {
	if r != nil && handler != nil {
		handler.SetPressureDashboard(r.dashboard)
	}
}

func (r *observerPressureRuntime) run(ctx context.Context) {
	if r == nil || ctx == nil || ctx.Err() != nil {
		return
	}
	var workers sync.WaitGroup
	for _, poller := range r.pollers {
		workers.Go(func() { poller.Run(ctx) })
	}
	workers.Wait()
}
