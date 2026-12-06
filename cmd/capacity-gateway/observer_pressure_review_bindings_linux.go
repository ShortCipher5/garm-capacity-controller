//go:build linux

package main

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

// observerPressureReviewerBinding is deployment input, not discovered configuration.
type observerPressureReviewerBinding struct {
	host                 string
	enrollment, observer enrolledmonitoring.PressureReviewerTransport
}

type observerPressureReviewBindings struct {
	sources    *observerPressureSources
	refreshers map[string]func(context.Context) error
}

// prepareObserverPressureReviewBindings freezes the exact roster of prepared
// sampler projections. The validated source roster reserves its own
// identities; reservedSPKIs adds separately reviewed deployment roles.
// This function starts no process, opens no listener, and makes no requests.
func prepareObserverPressureReviewBindings(sources *observerPressureSources, bindings []observerPressureReviewerBinding, reservedSPKIs []string) (*observerPressureReviewBindings, error) {
	if len(bindings) == 0 {
		return nil, nil
	}
	if sources == nil || len(sources.reviewerReservedPins) == 0 || len(sources.reviews) != len(bindings) || len(bindings) > maxObserverPressureCohorts || len(reservedSPKIs) > maxObserverPressureReserved {
		return nil, gatewayrpc.ErrConfiguration
	}
	pins := make(map[string]bool, len(sources.reviewerReservedPins)+len(reservedSPKIs)+4*len(bindings))
	for pin := range sources.reviewerReservedPins {
		pins[pin] = true
	}
	for _, pin := range reservedSPKIs {
		if !observerPressurePin(pin) {
			return nil, gatewayrpc.ErrConfiguration
		}
		pins[pin] = true
	}
	addresses := make(map[string]bool)
	refreshers := make(map[string]func(context.Context) error, len(bindings))
	for _, b := range bindings {
		p := sources.reviews[b.host]
		if b.host == "" || p == nil || refreshers[b.host] != nil {
			return nil, gatewayrpc.ErrConfiguration
		}
		for _, endpoint := range []enrolledmonitoring.PressureReviewerTransport{b.enrollment, b.observer} {
			if addresses[endpoint.Address] || pins[endpoint.ServerSPKI] || pins[endpoint.ClientSPKI] || endpoint.ServerSPKI == endpoint.ClientSPKI {
				return nil, gatewayrpc.ErrConfiguration
			}
			addresses[endpoint.Address] = true
			pins[endpoint.ServerSPKI], pins[endpoint.ClientSPKI] = true, true
		}
		enrollment, observer, err := enrolledmonitoring.NewPressureReviewerReaders(p, b.enrollment, b.observer)
		if err != nil {
			return nil, gatewayrpc.ErrConfiguration
		}
		refreshers[b.host] = func(ctx context.Context) error {
			return p.RefreshPressureReview(ctx, enrollment, observer)
		}
	}
	return &observerPressureReviewBindings{sources: sources, refreshers: refreshers}, nil
}

func (b *observerPressureReviewBindings) refresh(ctx context.Context, host string) error {
	if b == nil || ctx == nil || b.refreshers[host] == nil {
		return enrolledmonitoring.ErrUnavailable
	}
	return b.refreshers[host](ctx)
}
