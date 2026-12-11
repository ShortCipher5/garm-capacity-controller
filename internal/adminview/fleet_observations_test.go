package adminview

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestFleetHistoryReadUsesLedgerAndReadAuthorization(t *testing.T) {
	h, store, token := fixture(t)
	ctx := t.Context()
	if err := store.InitFleetObservations(ctx, 0); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	if err := store.RecordFleetObservations(ctx, 0, at, map[string]admission.FleetObservation{
		"host-a": {ObservedAt: at, RunnerObservedAt: &at, RunnerStates: &admission.HostRunnerStates{Held: 1}},
	}, admission.FleetObservationRetention); err != nil {
		t.Fatal(err)
	}
	path := fleetObservationPath + "host-a"
	if response := request(t, h, "GET", path, ""); response.Code != 401 {
		t.Fatal("anonymous history read returned", response.Code)
	}
	for _, query := range []string{"?token=ignored", "?limit=2&limit=3", "?limit=0", "?until=", "?since=tomorrow"} {
		if response := request(t, h, "GET", path+query, token); response.Code != 400 {
			t.Fatalf("invalid query returned %d", response.Code)
		}
	}
	response := request(t, h, "GET", path+"?limit=1", token)
	var rows []admission.FleetObservation
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &rows) != nil || len(rows) != 1 || rows[0].RunnerStates == nil || rows[0].RunnerStates.Held != 1 || rows[0].OS != nil {
		t.Fatalf("retained runner state did not reach the admin endpoint: %d %s", response.Code, response.Body.String())
	}
	response = request(t, h, "GET", fleetObservationPath+"unknown", token)
	if response.Code != 200 || strings.TrimSpace(response.Body.String()) != "[]" {
		t.Fatalf("unknown host yielded telemetry: %d %s", response.Code, response.Body.String())
	}
}
