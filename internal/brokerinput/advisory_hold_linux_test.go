package brokerinput

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurehold"
)

func TestAdvisoryHoldVetoTouchesOnlyNewPlacement(t *testing.T) {
	stock := capacitybroker.Snapshot{Hosts: map[string]capacitybroker.Host{
		"held": {AcceptNew: true}, "clear": {AcceptNew: true},
		"other": {AcceptNew: true}, "already-blocked": {AcceptNew: false},
	}}
	holds := pressurehold.Snapshot{Token: [32]byte{1}, Hosts: []pressurehold.HostRevision{
		{RosterHost: pressurehold.RosterHost{Host: "held"}, Held: true},
		{RosterHost: pressurehold.RosterHost{Host: "clear"}},
	}}
	blocked := map[string]bool{"clear": true}
	used, err := applyAdvisoryHoldVeto(stock, blocked, holds)
	if err != nil || used != (advisoryPressureRevision{1}) {
		t.Fatalf("verification result lost: %v %v", used, err)
	}
	vetoed := vetoedAdvisorySnapshot(stock, blocked)
	if vetoed.Hosts["held"].AcceptNew || vetoed.Hosts["clear"].AcceptNew ||
		!vetoed.Hosts["other"].AcceptNew || vetoed.Hosts["already-blocked"].AcceptNew ||
		!stock.Hosts["held"].AcceptNew {
		t.Fatal("veto lifted pressure, blocked an unrelated host, or changed the original stock")
	}
	holds.Hosts = append(holds.Hosts, pressurehold.HostRevision{RosterHost: pressurehold.RosterHost{Host: "unmapped"}})
	untouched := map[string]bool{}
	if rev, err := applyAdvisoryHoldVeto(stock, untouched, holds); err == nil || rev != (advisoryPressureRevision{}) || len(untouched) != 0 {
		t.Fatal("unmapped roster was not refused atomically", err)
	}
}

func TestConcreteAdvisoryHoldSourceWithholdsUnavailable(t *testing.T) {
	src := &advisoryHoldSource{}
	if _, _, err := captureAdvisoryPlan(context.Background(), func(context.Context) (ReadPlan, error) {
		t.Fatal("unavailable hold authority should not run capture")
		return ReadPlan{}, nil
	}, src); err == nil {
		t.Fatal("missing authority returned an advisory plan")
	}
}

func TestStartAdvisoryLoopRejectsZeroValueReader(t *testing.T) {
	loop, err := StartAdvisoryLoop(context.Background(), &AdvisoryReader{}, 15*time.Second)
	if loop != nil || !errors.Is(err, capacitybroker.ErrSnapshot) {
		t.Fatalf("zero-value reader started loop: %v %v", loop, err)
	}
}
