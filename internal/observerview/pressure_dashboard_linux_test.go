//go:build linux

package observerview

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPressureDashboardUsesFixedHostInventoryWithoutPolling(t *testing.T) {
	f, review := newPressurePollFixture(t, false)
	approved := []string{"reviewed", "alpha"}
	sources := map[string]*EnrolledPressureProjection{"reviewed": f.p.source}
	d, err := NewPressureDashboard(approved, sources)
	if err != nil {
		t.Fatal(err)
	}
	delete(sources, "reviewed")
	approved[0] = "unapproved"

	ctx := context.Background()
	rows := d.Snapshot(ctx)
	if len(rows) != 2 || rows[0].Host != "alpha" || rows[0].Status != "unavailable" ||
		rows[0].Readings != nil || rows[1].Host != "reviewed" || rows[1].Status != "current" ||
		rows[1].LastObservedAt == nil || rows[1].SampleExpiresAt == nil {
		t.Fatalf("wrong host-bounded projection: %+v", rows)
	}
	if n, ok := rows[1].Readings["memoryAvailableBytes"]; !ok || n != 0 {
		t.Fatal("lost a measured zero or used the wrong host's reading")
	}
	raw, err := json.Marshal(rows)
	config := f.p.source.config
	if err != nil || !strings.Contains(string(raw), `"host":"reviewed"`) ||
		!strings.Contains(string(raw), `"memoryAvailableBytes":0`) ||
		strings.Contains(string(raw), config.Observer.BootID) ||
		strings.Contains(string(raw), config.Observer.ClientSPKISHA256) ||
		strings.Contains(string(raw), config.Enrollment.ReviewRevision) {
		t.Fatal("incorrect pressure row JSON or private provenance leak")
	}
	rows[1].Readings["memoryAvailableBytes"] = 99
	rows[1].Host = "other"
	if again := d.Snapshot(ctx)[1]; again.Host != "reviewed" || again.Readings["memoryAvailableBytes"] != 0 {
		t.Fatal("caller mutation changed the canonical reading or host")
	}

	review.Withdraw()
	after := d.Snapshot(ctx)[1]
	if after.Status != "unavailable" || after.Readings != nil || after.SampleExpiresAt != nil || f.calls.Load() != 1 {
		t.Fatal("dashboard exposed withdrawn measurements or triggered a poll")
	}
}

func TestPressureDashboardDropsExpiredAndCancelledRows(t *testing.T) {
	f, _ := newPressurePollFixture(t, false)
	d, err := NewPressureDashboard([]string{"reviewed"}, map[string]*EnrolledPressureProjection{"reviewed": f.p.source})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v := d.Snapshot(ctx)[0]; v.Status != "unavailable" || v.Readings != nil || v.SampleExpiresAt != nil {
		t.Fatal("cancelled dashboard snapshot exposed a held reading")
	}

	f.p.mu.Lock()
	f.p.held.lease.localEnd = time.Now()
	f.p.mu.Unlock()
	if v := d.Snapshot(context.Background())[0]; v.Status != "stale" || v.Readings != nil || v.SampleExpiresAt != nil || f.calls.Load() != 1 {
		t.Fatal("elapsed expiry leaked measurements or triggered a poll")
	}
}

func TestPressureDashboardRefusesUnapprovedAndCrossHostSources(t *testing.T) {
	f, _ := newPressurePollFixture(t, false)
	s := f.p.source
	for _, tc := range []struct {
		hosts   []string
		sources map[string]*EnrolledPressureProjection
	}{
		{[]string{"reviewed", "reviewed"}, nil},
		{[]string{"malformed/host"}, nil},
		{make([]string, maxPressureDashboardHosts+1), nil},
		{[]string{"reviewed"}, map[string]*EnrolledPressureProjection{"reviewed": nil}},
		{[]string{"reviewed"}, map[string]*EnrolledPressureProjection{"reviewed": {}}},
		{[]string{"other"}, map[string]*EnrolledPressureProjection{"other": s}},
		{[]string{"other"}, map[string]*EnrolledPressureProjection{"reviewed": s}},
	} {
		if d, err := NewPressureDashboard(tc.hosts, tc.sources); d != nil || !errors.Is(err, ErrPressureDashboardInventory) {
			t.Fatal("invalid pressure dashboard binding was accepted")
		}
	}
	if f.calls.Load() != 1 {
		t.Fatal("invalid dashboard configuration started acquisition")
	}
}
