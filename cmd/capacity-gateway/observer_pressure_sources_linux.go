//go:build linux

package main

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostpressurehistory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
)

// observerPressureSources holds only dormant, prebound sources. Each review
// projection is the exact same object consulted by that host's sampler gate.
// These objects have no valid challenge or issued lease at construction.
type observerPressureSources struct {
	runtime *observerPressureRuntime
	reviews map[string]*enrolledmonitoring.Projection
	history *hostpressurehistory.History // dormant capture only; not a read authority
}

// prepareObserverPressureSources composes already-reviewed static settings.
// The deployment-owned pressure resolver is retained but never called during
// preparation. No issuer, challenge, attestation, worker start, dial, or
// handler wiring belongs to this step. Returning a source is not readiness:
// future runtime authorization still requires independent live evidence.
func prepareObserverPressureSources(cohorts []observerPressureCohort, reservedSPKIs, reservedAliases []string, resolve sshinventory.KeyResolver) (*observerPressureSources, error) {
	return prepareObserverPressureSourcesWithHistory(cohorts, reservedSPKIs, reservedAliases, resolve, false)
}

const observerPressureHistoryRetention = 120

// This opt-in seam is not called by installed startup and publishes no lookup.
func prepareObserverPressureSourcesWithHistory(cohorts []observerPressureCohort, reservedSPKIs, reservedAliases []string, resolve sshinventory.KeyResolver, captureHistory bool) (*observerPressureSources, error) {
	frozen, err := freezeObserverPressureCohorts(cohorts, reservedSPKIs, reservedAliases)
	if err != nil {
		return nil, err
	}
	if len(frozen) == 0 {
		return nil, nil
	}
	if resolve == nil {
		return nil, gatewayrpc.ErrConfiguration
	}

	var history *hostpressurehistory.History
	if captureHistory {
		history, err = hostpressurehistory.New(len(frozen), observerPressureHistoryRetention)
		if err != nil {
			return nil, gatewayrpc.ErrConfiguration
		}
	}

	hosts := make([]string, 0, len(frozen))
	sources := make(map[string]*observerview.EnrolledPressureProjection, len(frozen))
	reviews := make(map[string]*enrolledmonitoring.Projection, len(frozen))
	for _, c := range frozen {
		client, err := sshinventory.NewPressureClient(c.transport, resolve)
		if err != nil {
			return nil, gatewayrpc.ErrConfiguration
		}
		reader, err := sshinventory.NewPressureObservationReader(client, c.monitoring.Observer)
		if err != nil {
			return nil, gatewayrpc.ErrConfiguration
		}
		review, err := enrolledmonitoring.NewPressureProjection(c.monitoring, c.enrollmentReviewer, c.observerReviewer)
		if err != nil {
			return nil, gatewayrpc.ErrConfiguration
		}
		var source *observerview.EnrolledPressureProjection
		if history != nil {
			source, err = observerview.NewEnrolledPressureProjectionWithHistory(c.monitoring, review, reader, history)
		} else {
			source, err = observerview.NewEnrolledPressureProjection(c.monitoring, review, reader)
		}
		if err != nil {
			return nil, gatewayrpc.ErrConfiguration
		}
		hosts = append(hosts, c.host)
		sources[c.host], reviews[c.host] = source, review
	}
	runtime, err := newObserverPressureRuntime(hosts, sources)
	if err != nil {
		return nil, gatewayrpc.ErrConfiguration
	}
	return &observerPressureSources{runtime: runtime, reviews: reviews, history: history}, nil
}
