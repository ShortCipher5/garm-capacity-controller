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

func TestHeavySharedHostRestart(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Minute)
	path := filepath.Join(t.TempDir(), "ledger.db")
	cfg := fixture(now)
	h := cfg.Hosts["a"]
	h.FairUse = &FairUse{HeavyCPU: 1000, HeavyMax: 1, Windows: []pressurepolicy.CPUWindow{{Minutes: 5, Limit: 5000}}}
	cfg.Hosts["a"] = h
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
	for i := 0; i <= 5; i++ {
		at := now.Add(time.Duration(i-5) * time.Minute)
		busy := uint64(0)
		c := &hostinventory.CPUCounters{At: at.UnixMilli(), Online: 4, Boot: strings.Repeat("a", 64), Ticks: [8]uint64{3: uint64(i) * 24000}}
		row := FleetObservation{ObservedAt: at, OSBindingSequence: bound.Sequence, OS: &hostinventory.OSMetrics{ObservedUnixMillis: at.UnixMilli(), CPUNonIdleBP: &busy, CPUWindowMillis: 1000, Counters: c}}
		if err := s.RecordFleetObservations(ctx, 0, at, map[string]FleetObservation{"a": row}, FleetObservationRetention); err != nil {
			t.Fatal(err)
		}
	}
	reconcileSQLite(t, s, nil)
	if g := issueStockTestGrant(t, s, "first"); g.Spec.Host != "a" {
		t.Fatal(g.Spec.Host, sqliteSnapshot(t, s).FairUse)
	}
	if redeemed, err := s.AdmitStockProviderPlacement(ctx, placementRequest("first"), stockAuthority(), stockDigest()); err != nil || redeemed.Request.Host != "a" {
		t.Fatal(redeemed, err)
	}
	s.Close()
	s = open()
	defer s.Close()
	reconcileSQLite(t, s, nil)
	second := request("second")
	second.Pool = "api"
	if _, err := s.Admit(ctx, second); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if placed, err := s.AdmitPlacement(ctx, placementRequest("competing")); err != nil || placed.Request.Host != "b" {
		t.Fatal(placed, err)
	}
	second.Resources.CPU--
	if _, err := s.Admit(ctx, second); err != nil {
		t.Fatal(err)
	}
	if got := sqliteSnapshot(t, s).Allocated.Heavy["a"]; got != 1 {
		t.Fatal(got)
	}
}

func TestHeavyLinkedInventory(t *testing.T) {
	cfg := fixture(time.Now())
	h := cfg.Hosts["a"]
	h.FairUse = &FairUse{HeavyCPU: 1500, HeavyMax: 2}
	cfg.Hosts["a"] = h
	req := request("linked")
	item := InventoryResource{ID: "larger", Host: "a", Pool: req.Pool, ReservationKey: req.Key, Resources: req.Resources}
	item.Resources.CPU = 1500
	orphan := item
	orphan.ID, orphan.ReservationKey = "unknown", ""
	for _, cpu := range []int64{1000, 1500, 2000} {
		req.Resources.CPU = cpu
		a, err := sqliteAllocations(cfg, map[string]Reservation{req.Key: {Request: req}}, []InventoryResource{item, orphan}, nil)
		if err != nil || a.Heavy["a"] != 2 {
			t.Fatal(cpu, a, err)
		}
	}
}
