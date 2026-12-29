package admission

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestUnconstrainedDiskAccountingBound(t *testing.T) {
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	r := request("large")
	r.Resources.Disk = math.MaxInt64
	if _, err := s.Admit(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	r = request("small")
	r.Resources.Disk = 1
	if _, err := s.Admit(t.Context(), r); err == nil {
		t.Fatal("unrepresentable sum admitted")
	}
	v, err := s.Snapshot(t.Context())
	if err != nil || v.Allocated.Global.Disk != math.MaxInt64 {
		t.Fatal(v.Allocated, err)
	}
}
func TestProfileDiskOverage(t *testing.T) {
	for _, used := range []int64{9, 10, 11} {
		b := Resources{CPU: 4, RAM: 4, Runners: 4, Disk: 10}
		if n := profileFitEstimate(Resources{Disk: used}, Resources{CPU: 1, RAM: 1, Runners: 1}, b); (n > 0) != (used <= 10) {
			t.Fatal(used, n)
		}
	}
}
func TestSimulatorRejectsOversizeBeforeReplacement(t *testing.T) {
	s := newStore(t, fixture(time.Now()))
	l, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	h := l.Config.Hosts["a"]
	h.Metadata = &HostMetadata{Notes: strings.Repeat("a", ledgerByteLimit)}
	l.Config.Hosts["a"] = h
	if s.save(l) == nil {
		t.Fatal("oversize persisted")
	}
	if _, err = s.Snapshot(); err != nil {
		t.Fatal(err)
	}
}
