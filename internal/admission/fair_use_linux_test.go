package admission

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
)

func TestFairUseHistoryRestart(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "ledger.db")
	now := time.Now().UTC().Truncate(time.Minute)
	cfg := fixture(now)
	open := func() *SQLiteStore {
		s, err := OpenSQLite(path, cfg)
		if err != nil {
			t.Fatal(err)
		}
		s.now = func() time.Time { return now }
		return s
	}
	s := open()
	fence, ids := bindingFixture(t, s)
	if err := s.BindHostIdentities(ctx, fence, ids); err != nil {
		t.Fatal(err)
	}
	bound, err := s.LookupHostBinding(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InitFleetObservations(ctx, 0); err != nil {
		t.Fatal(err)
	}
	v, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	change := PolicyChange{Revision: PolicyRevision(v.Config), Target: "a", Action: "host_fair_use", Reason: "review shared host", FairUse: &FairUse{Windows: []pressurepolicy.CPUWindow{{Minutes: 180, Limit: 5000}}}}
	if err := s.ApplyAdminPolicyChange(ctx, change, false); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyAdminPolicyChange(ctx, change, false); !errors.Is(err, ErrPolicyConflict) {
		t.Fatal(err)
	}
	start := now.Add(-180 * time.Minute)
	record := func(i int) {
		at := start.Add(time.Duration(i) * time.Minute)
		busy := uint64(0)
		c := &hostinventory.CPUCounters{At: at.UnixMilli(), Online: 4, Boot: strings.Repeat("a", 64), Ticks: [8]uint64{uint64(min(i, 90)) * 24000, 0, 0, uint64(max(i-90, 0)) * 24000}}
		row := FleetObservation{ObservedAt: at, OSBindingSequence: bound.Sequence, OS: &hostinventory.OSMetrics{ObservedUnixMillis: at.UnixMilli(), CPUNonIdleBP: &busy, CPUWindowMillis: 1000, Counters: c}}
		if err := s.RecordFleetObservations(ctx, 0, at, map[string]FleetObservation{"a": row}, FleetObservationRetention); err != nil {
			t.Fatal(err)
		}
	}
	check := func(held bool, seconds float64) {
		t.Helper()
		snap, err := s.Snapshot(ctx)
		r := snap.FairUse["a"]
		if err != nil || r.Held != held || len(r.Windows) != 1 || r.Windows[0].Remaining != seconds {
			t.Fatalf("status %+v %v", r, err)
		}
	}
	for i := 0; i <= 180; i++ {
		record(i)
	}
	check(true, 0)
	s.Close()
	s = open()
	defer s.Close()
	check(true, 0)
	now = now.Add(time.Minute)
	record(181)
	check(false, 60)
}

func TestFairUseMissingEvidenceDoesNotLoseReservation(t *testing.T) {
	ctx := t.Context()
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	first, err := s.Admit(ctx, request("original"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := sqliteSnapshot(t, s).Config
	change := PolicyChange{Revision: PolicyRevision(cfg), Target: "a", Action: "host_fair_use", Reason: "reserve shared CPU", FairUse: &FairUse{Windows: []pressurepolicy.CPUWindow{{Minutes: 180, Limit: 5000}}}}
	if err := s.ApplyAdminPolicyChange(ctx, change, false); err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, s, nil)
	if _, err := s.Admit(ctx, request("second")); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	replay, err := s.Admit(ctx, request("original"))
	if err != nil || !replay.Replay || !replay.Reservation.CreatedAt.Equal(first.Reservation.CreatedAt) {
		t.Fatal(replay, err)
	}
	other := request("second")
	other.Host = "b"
	if _, err := s.Admit(ctx, other); err != nil {
		t.Fatal(err)
	}
	a := sqliteSnapshot(t, s).Allocated
	if a.Global.Runners != 2 || a.Hosts["a"].Runners != 1 || a.Hosts["b"].Runners != 1 {
		t.Fatal(a)
	}
}
