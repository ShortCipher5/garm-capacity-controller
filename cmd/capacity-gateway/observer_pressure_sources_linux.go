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
	runtime              *observerPressureRuntime
	reviews              map[string]*enrolledmonitoring.Projection
	reviewerReservedPins map[string]bool
	historyLookups       map[string]hostpressurehistory.ActiveLookup
	history              *hostpressurehistory.History // dormant capture only; not a read authority
}

// prepareObserverPressureSources composes already-reviewed static settings.
// The deployment-owned pressure resolver is retained but never called during
// preparation. No issuer, challenge, attestation, worker start, dial, or
// handler wiring belongs to this step. Returning a source is not readiness:
// future runtime authorization still requires independent live evidence.
func prepareObserverPressureSources(cohorts []observerPressureCohort, reservedSPKIs, reservedAliases []string, resolve sshinventory.KeyResolver) (*observerPressureSources, error) {
	return prepareObserverPressureSourcesWithHistory(cohorts, reservedSPKIs, reservedAliases, resolve, nil, nil)
}

const observerPressureHistoryRetention = 120

// This opt-in seam is not called by installed startup and publishes no lookup.
func prepareObserverPressureSourcesWithHistory(cohorts []observerPressureCohort, reservedSPKIs, reservedAliases []string, resolve sshinventory.KeyResolver, roster observerview.PressureHistoryRoster, epochs map[string]uint64) (*observerPressureSources, error) {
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
	var historyLookups map[string]hostpressurehistory.ActiveLookup
	if roster != nil || epochs != nil {
		if roster == nil || len(epochs) != len(frozen) {
			return nil, gatewayrpc.ErrConfiguration
		}
		for _, c := range frozen {
			if epochs[c.host] == 0 {
				return nil, gatewayrpc.ErrConfiguration
			}
		}
		historyLookups = make(map[string]hostpressurehistory.ActiveLookup, len(frozen))
		history, err = hostpressurehistory.New(len(frozen), observerPressureHistoryRetention)
		if err != nil {
			return nil, gatewayrpc.ErrConfiguration
		}
	}

	hosts := make([]string, 0, len(frozen))
	sources := make(map[string]*observerview.EnrolledPressureProjection, len(frozen))
	reviews := make(map[string]*enrolledmonitoring.Projection, len(frozen))
	reviewerReservedPins := make(map[string]bool, len(reservedSPKIs)+6*len(frozen))
	for _, pin := range reservedSPKIs {
		reviewerReservedPins[pin] = true
	}
	for _, c := range frozen {
		for _, pin := range []string{
			c.monitoring.Enrollment.DaemonSPKISHA256, c.monitoring.Enrollment.IncusClientSPKISHA256,
			c.monitoring.Observer.ServerSPKISHA256, c.monitoring.Observer.ClientSPKISHA256,
			observerPressureReviewerPin(c.enrollmentReviewer), observerPressureReviewerPin(c.observerReviewer),
		} {
			reviewerReservedPins[pin] = true
		}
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
			source, err = observerview.NewEnrolledPressureProjectionWithHistory(c.monitoring, review, reader, history, roster, epochs[c.host])
		} else {
			source, err = observerview.NewEnrolledPressureProjection(c.monitoring, review, reader)
		}
		if err != nil {
			return nil, gatewayrpc.ErrConfiguration
		}
		if history != nil {
			historyLookups[c.host] = source.ActiveHistoryLookup()
		}
		hosts = append(hosts, c.host)
		sources[c.host], reviews[c.host] = source, review
	}
	runtime, err := newObserverPressureRuntime(hosts, sources)
	if err != nil {
		return nil, gatewayrpc.ErrConfiguration
	}
	return &observerPressureSources{runtime: runtime, reviews: reviews, reviewerReservedPins: reviewerReservedPins, history: history, historyLookups: historyLookups}, nil
}
