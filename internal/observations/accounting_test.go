package observations

import (
	"strings"
	"testing"
	"time"
)

func TestAccountingAcrossArchiveRestart(t *testing.T) {
	dir, a := archiveFixture(t, 100)
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	n := func(i int64) *int64 { return &i }
	var events []Event
	add := func(id string, offset int, base Event) {
		base.EventID = id
		base.Synthetic = true
		base.Confidence = "provider"
		base.Server = "host"
		base.OccurredAt = at.Add(time.Second * time.Duration(offset))
		base.ObservedAt = at.Add(4 * time.Minute)
		events = append(events, base)
	}
	for i := int64(0); i < 3; i++ {
		add(string(rune('a'+i)), int(i*60), Event{Kind: "sample", Source: "signed-os-cpu-2", Sample: &Sample{HostBootSHA256: strings.Repeat("a", 64), OnlineCPUs: n(4), HostTicksTotal: n(100 + 24000*i), HostTicksExecuting: n(50 + 12000*i)}})
	}
	for _, id := range []string{"one", "two", "three", "four", "five"} {
		e := Event{Repository: id, Source: "dir-writer", JobID: "1", RunID: "2", Workflow: "build", Group: "historic", RunnerID: id, RequestID: id, Attempt: 1}
		if id == "two" {
			e.RunnerID = "one"
		}
		add(id+"e", 110, withKind(e, "completed"))
		add(id+"s", 1, withKind(e, "execution_started"))
		for i, v := range []float64{5, 65} {
			if id == "four" && i == 1 {
				v = 0
			}
			if id == "five" && i == 1 {
				e.Attempt++
			}
			e.Sample = &Sample{CPUSeconds: &v}
			add(id+string(rune('a'+i)), 5+i*100, withKind(e, "sample"))
		}
	}
	ctx := t.Context()
	for range 2 {
		if _, err := a.Import(ctx, events); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := Open(dir, "site", false)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	f := Filter{Accounting: true, Synthetic: &events[0].Synthetic, From: at, Until: at.Add(4 * time.Minute)}
	p, err := reader.Query(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	r := p.Accounting
	if r.Jobs != 5 || r.Measured != 1 || r.Excluded["Overlapping ownership"] != 2 || r.Excluded["Conflicting attempt"] != 1 || r.Usage[0].Group != "historic" || r.Usage[0].Seconds != 60 || r.Hosts[0].Physical != 240 || r.Hosts[0].Matched != 60 {
		t.Fatalf("%+v", r)
	}
	// All three host rows fall outside the workload evaluator's page budget.
	window, err := reader.Query(ctx, Filter{WorkloadWindow: true, Limit: 20, From: f.From, Until: f.Until, Synthetic: f.Synthetic})
	if err != nil || len(window.Events) != 20 || window.NextBefore != 0 {
		t.Fatalf("job window includes unrelated telemetry: %d %v %v", len(window.Events), window.NextBefore, err)
	}
	for _, e := range window.Events {
		if e.JobID == "" {
			t.Fatal(e)
		}
	}
	f.Repository = "one"
	if _, err = reader.Query(ctx, f); err != ErrInvalid {
		t.Fatal("partial fleet scope", err)
	}
}
func withKind(e Event, k string) Event { e.Kind = k; return e }
