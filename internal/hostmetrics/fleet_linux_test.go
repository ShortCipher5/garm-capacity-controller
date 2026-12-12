package hostmetrics

import (
	"maps"
	"testing"
)

func TestFleetRosterChangesDiscardInflightObservations(t *testing.T) {
	hosts := map[string]FleetOSSource{}
	read := func() (map[string]FleetOSSource, error) { return maps.Clone(hosts), nil }
	sources, current, err := loadFleetSources(FleetConfiguration{}, read)
	if err != nil || len(sources) != 0 || !current() {
		t.Fatal("empty approved roster", err)
	}
	hosts["host-a"] = FleetOSSource{BindingSequence: 1}
	if current() {
		t.Fatal("changed roster accepted old sweep")
	}
	if sources, _, err := loadFleetSources(FleetConfiguration{}, read); err == nil || sources != nil {
		t.Fatal("uncommissioned SSH reader accepted")
	}
	hosts = nil
	if current() {
		t.Fatal("missing approval retained old sweep")
	}
}
