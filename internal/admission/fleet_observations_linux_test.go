package admission

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
)

func TestFleetObservationHistoryRetainsBoundMetricsAndLedgerState(t *testing.T) {
	store := sqliteFixtureStore(t, fixture(time.Now()), false)
	ctx := t.Context()
	fence, identities := bindingFixture(t, store)
	if err := store.BindHostIdentities(ctx, fence, identities); err != nil {
		t.Fatal(err)
	}
	bound, err := store.LookupHostBinding(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := store.InitFleetObservations(ctx, 0); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Minute)
	record := func(at time.Time, active, sequence int64) {
		t.Helper()
		load := uint64(0)
		point := FleetObservation{ObservedAt: at, OSBindingSequence: sequence, RunnerObservedAt: &at, RunnerHostEpoch: &bound.Sequence,
			OS: &hostinventory.OSMetrics{ObservedUnixMillis: at.UnixMilli(), Load1Milli: &load}, RunnerStates: &HostRunnerStates{Active: active}}
		if err := store.RecordFleetObservations(ctx, 0, at, map[string]FleetObservation{"a": point, "nonexistent": point}, FleetObservationRetention); err != nil {
			t.Fatal(err)
		}
	}
	record(now.Add(-FleetObservationRetention-time.Minute), 1, bound.Sequence)
	record(now.Add(-2*24*time.Hour), 1, bound.Sequence)
	if err := store.RecordFleetObservations(ctx, 0, now, nil, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	record(now.Add(-time.Minute), 2, bound.Sequence+1)
	record(now, 3, bound.Sequence)
	record(now.Add(time.Second), 88, bound.Sequence)
	observations, err := store.FleetHistory(ctx, "a", now.Add(-8*24*time.Hour), now.Add(time.Minute), 500)
	if err != nil || len(observations) != 2 || observations[0].OS != nil || observations[0].RunnerStates.Active != 2 ||
		observations[1].OS == nil || *observations[1].OS.Load1Milli != 0 || observations[1].RunnerStates.Active != 3 {
		t.Fatalf("unexpected retention, identity or deduplication: %+v (%v)", observations, err)
	}
	if rows, err := store.FleetHistory(ctx, "nonexistent", now.Add(-time.Hour), now, 500); err != nil || len(rows) != 0 {
		t.Fatalf("history exposed an unconfigured host: %+v (%v)", rows, err)
	}
}

func TestFleetRunnerHistoryRejectsPreviousBindingAndInflightSamples(t *testing.T) {
	ctx := t.Context()
	s := sqliteFixtureStore(t, fixture(time.Now()), false)
	if err := s.InitFleetObservations(ctx, 0); err != nil {
		t.Fatal(err)
	}
	record := func(at time.Time, epoch int64, slots int64) {
		row := FleetObservation{ObservedAt: at, RunnerObservedAt: &at, RunnerHostEpoch: &epoch, RunnerStates: &HostRunnerStates{Idle: slots}}
		if err := s.RecordFleetObservations(ctx, 0, at, map[string]FleetObservation{"a": row}, FleetObservationRetention); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Minute)
	unbound, err := s.ReadFleetRunnerSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	epoch := unbound.RunnerHostEpochs["a"]
	record(now.Add(-2*time.Minute), epoch, 5)
	fence, ids := bindingFixture(t, s)
	if err := s.BindHostIdentities(ctx, fence, ids); err != nil {
		t.Fatal(err)
	}
	current, err := s.ReadFleetRunnerSnapshot(ctx)
	if err != nil || current.RunnerHostEpochs["a"] == epoch {
		t.Fatalf("missing new epoch: %v", err)
	}
	record(now.Add(-time.Minute), epoch, 6)
	record(now, current.RunnerHostEpochs["a"], 7)
	rows, err := s.FleetHistory(ctx, "a", now.Add(-time.Hour), now, 5)
	if err != nil || len(rows) != 1 || rows[0].RunnerStates.Idle != 7 {
		t.Fatalf("old runner history crossed bindings: %+v %v", rows, err)
	}
}

func TestObservationCatalogRefusesUnexpectedAttachedObjects(t *testing.T) {
	for _, catalog := range []observationCatalog{fleetObservationCatalog, laneWaitCatalog, dirCounterCatalog} {
		t.Run(catalog.table, func(t *testing.T) {
			ctx := t.Context()
			s := sqliteFixtureStore(t, fixture(time.Now()), false)
			if err := s.transaction(ctx, func(tx *sql.Tx) error {
				if _, err := catalog.check(tx, true); err != nil {
					return err
				}
				// A no-op extension is enough to make this an unapproved catalog.
				_, err := tx.Exec("CREATE TRIGGER extra_observation_trigger AFTER DELETE ON " + catalog.table + " BEGIN SELECT 1; END")
				return err
			}); err != nil {
				t.Fatal(err)
			}
			for _, initialize := range []bool{false, true} {
				if err := s.transaction(ctx, func(tx *sql.Tx) error { _, err := catalog.check(tx, initialize); return err }); !errors.Is(err, ErrDenied) {
					t.Fatalf("accepted altered catalog, init=%t: %v", initialize, err)
				}
			}
			if catalog.table == fleetObservationCatalog.table {
				if err := s.RecordFleetObservations(ctx, 0, time.Now(), nil, FleetObservationRetention); !errors.Is(err, ErrDenied) {
					t.Fatalf("unchecked history write: %v", err)
				}
			}
		})
	}
}

func TestCanceledObservationKeepsAuthorityAvailable(t *testing.T) {
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := s.observationTransaction(ctx, func(tx *sql.Tx) error {
		_, err := fleetObservationCatalog.check(tx, true)
		cancel()
		return err
	})
	if !errors.Is(err, context.Canceled) || s.poisoned.Load() {
		t.Fatalf("canceled telemetry poisoned ledger: %v", err)
	}
	if _, err := s.Admit(t.Context(), request("unaffected")); err != nil {
		t.Fatal(err)
	}
}
