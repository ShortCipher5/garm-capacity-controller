package runnercpu

import (
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
	"strings"
	"testing"
	"time"
)

type testBoundary struct {
	Reading
	writes   int
	mismatch bool
}

func (f *testBoundary) read() (Reading, error) { return f.Reading, nil }
func (f *testBoundary) write(from, to int64) error {
	if f.Limit != from {
		return ErrBoundary
	}
	f.writes++
	if !f.mismatch {
		f.Limit = to
	}
	return nil
}
func approved() Approval {
	return Approval{Boot: strings.Repeat("b", 64), Boundary: 111, Services: map[string]uint64{"garm-runner-a.service": 112}, Floor: 100, Step: 500, Ceiling: 11000, Reserve: 1000, Policy: pressurepolicy.FairUse{Mode: "enforce", Instant: 10000, Preferred: 8000, Burst: 90, Windows: []pressurepolicy.CPUWindow{{Minutes: 180, Limit: 5000}}}}
}
func TestRuntimeSharedHost(t *testing.T) {
	a := approved()
	var j journal
	f := &testBoundary{Reading: Reading{Limit: a.Ceiling}}
	var saved []byte
	save := func(v journal) error { var err error; saved, err = json.Marshal(v); return err }
	zero := uint64(0)
	start := time.Unix(2100000000, 0)
	var samples []pressurepolicy.Counter
	// 90 full-host minutes, then idle. Warm-up is intentionally restrictive.
	var ticks [8]uint64
	step := func(m int, busy, managed int64) pressurepolicy.RuntimeReport {
		at := start.Add(time.Duration(m) * time.Minute)
		ticks[0] += uint64(busy * 6)
		ticks[3] += uint64((12000 - busy) * 6)
		c := pressurepolicy.Counter{Boot: a.Boot, Online: 12, At: at.UnixMilli(), Ticks: ticks, Instant: &zero}
		f.Usage += managed * 60000
		r, err := a.cycle(at, c, f, &j, save)
		if err != nil {
			t.Fatal(err)
		}
		c.Runtime = &r
		samples = append(samples, c)
		return r
	}
	for i := 0; i <= 180; i++ {
		busy := int64(0)
		if i > 0 && i <= 90 {
			busy = 12000
		}
		step(i, busy, 0)
	}
	if f.Limit != 100 || !a.Policy.Evaluate(start.Add(180*time.Minute), samples).Held {
		t.Fatal("exhaustion")
	}
	j = journal{}
	if err := json.Unmarshal(saved, &j); err != nil {
		t.Fatal(err)
	}
	r := step(181, 0, 0)
	if r.Applied != 600 || r.Limited || a.Policy.Evaluate(start.Add(181*time.Minute), samples).Held {
		t.Fatal(r)
	}
	if v := step(182, 0, 0); v.Applied != 1100 {
		t.Fatal(v)
	}
	r = step(183, 9000, 1000)
	if *r.Other != 8000 || r.Applied != 100 || !r.Limited {
		t.Fatal(r)
	}
	if v := step(184, 0, 0); v.Applied != 600 {
		t.Fatal(v)
	}
	a.Policy.Reserve = 500
	if !a.Policy.Evaluate(start.Add(184*time.Minute), samples).Held {
		t.Fatal("stale readback after policy edit")
	}
}
func TestReadbackDriftAndInterruptedQuota(t *testing.T) {
	a := approved()
	now := time.Now()
	c := pressurepolicy.Counter{At: now.UnixMilli(), Online: 12, Boot: a.Boot}
	f := &testBoundary{Reading: Reading{Limit: a.Ceiling}, mismatch: true}
	var j, durable journal
	save := func(v journal) error { durable = v; return nil }
	if _, err := a.cycle(now, c, f, &j, save); err == nil || durable.Pending != 100 {
		t.Fatal(err)
	}
	f.mismatch = false
	f.Limit = 100
	now = now.Add(time.Minute)
	c.At = now.UnixMilli()
	if _, err := a.cycle(now, c, f, &durable, save); err != nil || f.writes != 1 {
		t.Fatal(err)
	}
	f.Limit = 900
	if _, err := a.cycle(now.Add(time.Minute), c, f, &durable, save); err == nil || f.writes != 1 {
		t.Fatal("drift overwritten")
	}
}
