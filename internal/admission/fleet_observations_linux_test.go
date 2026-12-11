package admission

import (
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
		point := FleetObservation{ObservedAt: at, OSBindingSequence: sequence, RunnerObservedAt: &at,
			OS: &hostinventory.OSMetrics{ObservedUnixMillis: at.UnixMilli(), Load1Milli: &load}, RunnerStates: &HostRunnerStates{Active: active}}
		if err := store.RecordFleetObservations(ctx, 0, at, map[string]FleetObservation{"a": point, "nonexistent": point}); err != nil {
			t.Fatal(err)
		}
	}
	record(now.Add(-FleetObservationRetention-time.Minute), 1, bound.Sequence)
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
