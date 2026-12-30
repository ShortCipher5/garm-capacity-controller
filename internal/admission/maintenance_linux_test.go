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

func TestMaintenanceWithholdsUnsafePause(t *testing.T) {
	now := time.Now().UTC()
	v := ForecastLedger{Config: fixture(now), At: now, Head: 42}
	for _, host := range []string{"a", "b"} {
		var row FleetScopeRow
		row.Host, row.PoolID, row.RepositoryID = host, host, "repo"
		row.Status, row.SizeProfile = "inventory_unavailable", "large"
		v.Scopes.Scopes = append(v.Scopes.Scopes, row)
	}
	for _, hosts := range [][]string{{"a"}, {"a", "b"}} {
		for _, action := range []string{"preview", "pause"} {
			cmd := MaintenanceCommand{Hosts: hosts, Action: action, Start: now, End: now.Add(time.Hour), Review: "stale"}
			out, err := maintenancePreview(v, TeamRoutes{"a": {"build"}, "b": {"build"}}, cmd, "")
			if err != nil || out.Preview != nil || out.Blocked == nil || out.Blocked.Review != "" || len(out.Routes) != len(hosts) || out.AuditHead != 42 {
				t.Fatal(out, err)
			}
		}
	}
}

func TestMaintenanceRequestReviewTracksInventory(t *testing.T) {
	now := time.Now().UTC()
	v := ForecastLedger{At: now, Config: fixture(now), InventoryEpoch: 1, Head: 1}
	var row FleetScopeRow
	row.Host, row.PoolID, row.RepositoryID = "a", "app", "repo"
	v.Scopes.Scopes = append(v.Scopes.Scopes, row)
	in := TeamInputs{Maintenance: true, Routes: TeamRoutes{"app": {"build"}}}
	r := RequestCase{Kind: "maintenance", Scope: "host/a", Start: now.Unix(), Until: now.Add(time.Hour).Unix()}
	first := caseImpact(r, v, in, MaintenanceRecord{})
	if first.Reason == "" {
		t.Fatal("team approval offered with no alternative")
	}
	v.Head++
	if caseImpact(r, v, in, MaintenanceRecord{}).Digest != first.Digest {
		t.Fatal("approval journal entry invalidated its own evidence")
	}
	v.InventoryEpoch++
	if caseImpact(r, v, in, MaintenanceRecord{}).Digest == first.Digest {
		t.Fatal("new inventory reused prior team impact")
	}
}
