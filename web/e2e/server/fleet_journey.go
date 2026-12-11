package main

import (
	"crypto/subtle"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// Each fixture pass observes the same simulated guest in its independent
// inventory. Construct a fresh response after the store returns a fence.
func browserFixtureInventory() []admission.InventoryResource {
	return []admission.InventoryResource{{
		ID: "test-only-instance", Host: "host-a", Pool: "pool-a", State: "unknown",
		Resources: admission.Resources{CPU: 1000, RAM: 1024, Runners: 1},
	}}
}

// fleetJourneyFixture lets the disposable browser test act as the authorized
// inventory source after enrollment. The actual ledger still owns the fence,
// completeness checks, charge retention, and any changes to readiness.
func fleetJourneyFixture(admin http.Handler, store *admission.SQLiteStore, token string) http.Handler {
	if token == "" {
		return admin
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/__fixture/fleet-reconcile" {
			admin.ServeHTTP(w, r)
			return
		}
		auth := r.Header.Values("Authorization")
		if r.TLS == nil || r.Method != http.MethodPost || len(auth) != 1 || subtle.ConstantTimeCompare([]byte(auth[0]), []byte("Bearer "+token)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ctx := r.Context()
		fence, err := store.BeginReconciliation(ctx)
		if err != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		state, err := store.ReadSnapshot(ctx)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		observedAt := time.Now()
		snapshot := admission.InventorySnapshot{Resources: browserFixtureInventory()}
		for host := range state.Config.Hosts {
			if host != "host-a" && host != "journey-east" && host != "journey-west" {
				w.WriteHeader(http.StatusConflict)
				return
			}
			snapshot.Hosts = append(snapshot.Hosts, admission.HostObservation{Host: host, ObservedAt: observedAt, Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true})
		}
		if err := store.CompleteReconciliation(ctx, fence, snapshot); err != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
