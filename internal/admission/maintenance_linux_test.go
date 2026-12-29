package admission

import (
	"testing"
	"time"
)

func TestMaintenanceInventoryDuringPause(t *testing.T) {
	now := time.Now().UTC()
	v := ForecastLedger{Config: fixture(now), At: now}
	for _, tt := range []struct {
		complete                               bool
		hold                                   string
		unmatched, paused, inventory, eligible bool
	}{
		{true, "", false, false, true, true},
		{true, "", false, true, true, false},
		{false, "", false, true, false, false},
		{true, "", false, true, true, false},
		{true, "held", false, true, false, false},
		{true, "", true, true, false, false},
	} {
		v.setReadiness(tt.complete, tt.hold, tt.unmatched, tt.paused)
		if v.InventoryReady != tt.inventory || v.Ready != tt.eligible {
			t.Fatal(tt, v.InventoryReady, v.Ready)
		}
	}
	v.At = now.Add(2 * time.Minute)
	v.setReadiness(true, "", false, true)
	if v.InventoryReady || v.Ready {
		t.Fatal("stale inventory accepted")
	}
}
