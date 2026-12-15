package adminview

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

func anomalyFixture(at time.Time, i, duration int, cpu int64) []observations.Event {
	id := fmt.Sprint(i)
	start := at.Add(time.Duration(i-40) * 10 * time.Minute)
	event := func(kind string, seconds int) observations.Event {
		return observations.Event{Kind: kind, OccurredAt: start.Add(time.Duration(seconds) * time.Second), Repository: "fixture", JobID: id, Workflow: "test", Revision: "v1", LogicalJob: "unit", Matrix: "none", Group: "build", Profile: "small", ProfileRevision: "v2", Server: "demo", Attempt: 1, RunID: id, Confidence: "provider"}
	}
	completed := event("completed", duration)
	completed.Result = "success"
	events := []observations.Event{event("execution_started", 0), completed}
	for n := 0; n <= 10; n++ {
		e := event("sample", duration*n/10)
		e.Sample = &observations.Sample{CPUMillis: &cpu}
		events = append(events, e)
	}
	return events
}

func TestWorkloadAnomalyJournal(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := IncidentConfig{Directory: dir, FreePercent: 10, QueueSeconds: 30, AnomalyPercent: 30}
	open := func() *IncidentMonitor {
		m, err := OpenIncidents(cfg, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := open()
	now := time.Now().UTC()
	var rows []observations.Event
	run := func(events []observations.Event) []Incident {
		now = now.Add(time.Second)
		signals := map[signal]bool{}
		input := evaluation{measured: map[signal]time.Time{}, evidence: map[signal]string{}}
		m.config.scoreWorkloads(now, events, signals, input)
		if err := m.evaluateInput(now, signals, nil, nil, input); err != nil {
			t.Fatal(err)
		}
		return m.Report().Rows
	}
	for i, d := range []int{100, 100, 100, 100, 400, 30} {
		rows = append(rows, anomalyFixture(now, i, d, 100)...)
	}
	if got := run(rows); len(got) != 1 || !strings.Contains(got[0].Evidence, "fast") || !strings.Contains(got[0].Evidence, "median 100.00") {
		t.Fatal(got)
	}
	m = open()
	if got := run(rows); len(got) != 1 || got[0].Unknown {
		t.Fatal(got)
	}
	if got := run(nil); !got[0].Unknown || got[0].Recovered != nil {
		t.Fatal(got)
	}
	// A revised threshold or losing an older outlier cannot demonstrate recovery.
	cfg.AnomalyPercent = 100
	m = open()
	if got := run(rows); !got[0].Unknown || got[0].Recovered != nil {
		t.Fatal(got)
	}
	rows = append(rows, anomalyFixture(now, 6, 100, 500)...)
	if got := run(rows); len(got) != 2 || got[0].Recovered == nil || !strings.Contains(got[1].Rule, "CPU mCPU") {
		t.Fatal(got)
	}
}

func TestWorkloadAnomalyRatesAndExclusions(t *testing.T) {
	at := time.Now().UTC()
	var rows []observations.Event
	for i := 0; i < 30; i++ {
		events := anomalyFixture(at, i, 100, 100)
		if i >= 28 {
			for n := range events {
				events[n].Attempt = 2
			}
			events[1].Result = "failure"
		}
		rows = append(rows, events...)
	}
	check := func(expected int) {
		signals := map[signal]bool{}
		input := evaluation{measured: map[signal]time.Time{}, evidence: map[signal]string{}}
		IncidentConfig{AnomalyPercent: 30}.scoreWorkloads(at, rows, signals, input)
		count := 0
		for k, v := range signals {
			if v {
				count++
				if !strings.Contains(k.Rule, "%") {
					t.Fatal(k)
				}
			}
		}
		if count != expected {
			t.Fatal(signals)
		}
	}
	check(2)
	rows[0].Synthetic = true
	check(0)
	rows[0].Synthetic = false
	rows[0].ProfileRevision = "conflict"
	check(0)
}

func TestWorkloadAnomalyPlacementChange(t *testing.T) {
	now := time.Now().UTC()
	var rows []observations.Event
	for i := 0; i < 5; i++ {
		rows = append(rows, anomalyFixture(now, i, 100, 100)...)
	}
	latest := anomalyFixture(now, 5, 200, 900)
	for i := range latest {
		latest[i].Server = "other"
	}
	rows = append(rows, latest...)
	signals := map[signal]bool{}
	input := evaluation{measured: map[signal]time.Time{}, evidence: map[signal]string{}}
	IncidentConfig{AnomalyPercent: 30}.scoreWorkloads(now, rows, signals, input)
	if len(signals) != 1 {
		t.Fatal(signals)
	}
	for k, v := range signals {
		if k.Scope != "other" || !v || !strings.Contains(input.evidence[k], "previous host") || !strings.Contains(input.evidence[k], "slow") {
			t.Fatal(k, input.evidence[k])
		}
	}
}

func TestWorkloadAnomalyOptIn(t *testing.T) {
	var cfg IncidentConfig
	if !cfg.defaults() || cfg.AnomalyPercent != 0 {
		t.Fatal("default writer must not score workloads")
	}
	h := Handler{incidents: &IncidentMonitor{config: cfg}, observations: &observations.Archive{}}
	signals := map[signal]bool{}
	h.workloadSignals(t.Context(), time.Now(), signals, evaluation{})
	if len(signals) != 0 {
		t.Fatal(signals)
	}
	for _, percent := range []int{-1, 1, 9, 201} {
		cfg.AnomalyPercent = percent
		if cfg.defaults() {
			t.Fatalf("accepted %d", percent)
		}
	}
}
