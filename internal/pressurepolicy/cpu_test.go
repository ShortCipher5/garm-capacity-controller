package pressurepolicy

import (
	"testing"
	"time"
)

func TestFairUseBoundary(t *testing.T) {
	now := time.Unix(2000000000, 0)
	p := FairUse{Windows: []CPUWindow{{180, 5000}, {5, 9000}}, Warning: 8500}
	base := now
	var points []Counter
	add := func(sec int64) {
		busy := min(sec, 5400)
		points = append(points, Counter{At: base.Add(time.Duration(sec-10800) * time.Second).UnixMilli(), Online: 4, Boot: "one", Ticks: [8]uint64{uint64(busy) * 400, 0, 0, uint64(sec-busy) * 400}})
	}
	for s := int64(0); s < 10800; s += 75 {
		add(s)
	}
	add(10799)
	if !p.Evaluate(now, points).Held {
		t.Fatal("short history")
	}
	add(10800)
	r := p.Evaluate(now, points)
	if !r.Held || r.Windows[0].Remaining != 0 || r.Windows[0].Average != 5000 || r.Windows[1].Average != 0 || r.Windows[0].Recovery == nil {
		t.Fatal(r)
	}
	add(10801)
	now = now.Add(time.Second)
	if r = p.Evaluate(now, points); r.Held || r.Windows[0].Remaining != 1 || !r.Warning {
		t.Fatal(r)
	}
	p.Reserve = 100
	if !p.Evaluate(now, points).Held {
		t.Fatal("margin")
	}
	p.Reserve = 0
	p.Stabilize = 1
	if !p.Evaluate(now, points).Held {
		t.Fatal("stabilization")
	}
	add(10860)
	now = now.Add(59 * time.Second)
	if r = p.Evaluate(now, points); r.Held || r.Windows[0].Remaining != 60 {
		t.Fatal(r)
	}
	p.Capacity = 2000
	if r = p.Evaluate(now, points); !r.Held || r.Windows[0].Remaining != -5280 {
		t.Fatal(r)
	}
	p.Capacity = 0
	if !p.Evaluate(now.Add(151*time.Second), points).Held {
		t.Fatal("stale")
	}
	for _, mutate := range []func(*Counter){func(c *Counter) { c.Boot = "two" }, func(c *Counter) { c.Online++ }, func(c *Counter) { c.Ticks[0] = 0 }, func(c *Counter) { c.At -= 75000 }} {
		copyPoints := append([]Counter{}, points...)
		mutate(&copyPoints[100])
		if !p.Evaluate(now, copyPoints).Held {
			t.Fatal("discontinuity")
		}
	}
}

func TestFairUseSustainedBurst(t *testing.T) {
	now := time.Unix(2000000000, 0)
	p := FairUse{Windows: []CPUWindow{{5, 5000}}, Preferred: 8000, Burst: 120}
	var data []Counter
	for i := int64(-5); i <= 0; i++ {
		data = append(data, Counter{At: now.Add(time.Duration(i) * time.Minute).UnixMilli(), Boot: "a", Online: 1, Ticks: [8]uint64{uint64(max(i+1, 0)) * 6000, 0, 0, uint64(min(4, i+5)) * 6000}})
	}
	if r := p.Evaluate(now, data); r.Held || !r.Warning || r.Windows[0].Exhaustion == nil || *r.Windows[0].Exhaustion != 90 {
		t.Fatal(r)
	}
	p.Burst = 60
	if !p.Evaluate(now, data).Held {
		t.Fatal("continuous burst expired")
	}
	p.Burst = 120
	p.Instant = 10000
	if !p.Evaluate(now, data).Held {
		t.Fatal("instant reading missing")
	}
}

func TestAccountingDefinitionsAndModes(t *testing.T) {
	now := time.Unix(2100000000, 0)
	var rows []Counter
	for i := int64(0); i <= 1440; i++ {
		n := uint64(i)
		rows = append(rows, Counter{Boot: "one", At: now.Add(time.Duration(i-1440) * time.Minute).UnixMilli(), Online: 1, Uptime: (i + 1) * 60000, Ticks: [8]uint64{20 * n, 0, 10 * n, 40 * n, 20 * n, 0, 0, 10 * n}})
	}
	p := FairUse{}
	for _, n := range []int64{5, 15, 60, 180, 360, 1440, 7} {
		p.Windows = append(p.Windows, CPUWindow{n, 5000})
	}
	r := p.Evaluate(now, rows)
	if !r.Held || r.Current != 6000 || r.Breakdown.Executing != 3000 || r.Breakdown.Wait != 2000 || r.Breakdown.Steal != 1000 || r.Breakdown.System != 1000 {
		t.Fatal(r)
	}
	p.Accounting = "executing"
	r = p.Evaluate(now, rows)
	if r.Held || r.Current != 3000 || len(r.Windows) != 7 {
		t.Fatal(r)
	}
	rows[42].Uptime += 10000
	if !p.Evaluate(now, rows).Held {
		t.Fatal("clock discontinuity")
	}
	for _, mode := range []string{"warn", "observe"} {
		p.Mode = mode
		if v := p.Evaluate(now, rows); v.Held || v.Warning != (mode == "warn") {
			t.Fatal(v)
		}
	}
}
