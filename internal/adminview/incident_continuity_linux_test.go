package adminview

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestIncidentAcceptedAndMissingTerminalAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("private journal")
	}
	cfg := IncidentConfig{Directory: dir, QueueSeconds: 60, FreePercent: 10}
	base := time.Now().UTC().Add(-time.Minute)
	step := func(at time.Time, seq int64, id, outcome string) IncidentReport {
		t.Helper()
		m, err := OpenIncidents(cfg, "demo")
		if err != nil {
			t.Fatal(err)
		}
		e := Event{At: at, Sequence: seq, Kind: "native_operation_recorded", RequestKey: strings.Repeat(id, 64) + ":" + outcome}
		if err = m.evaluateInput(at, map[signal]bool{}, nil, nil, evaluation{events: []Event{e}}); err != nil {
			t.Fatal(err)
		}
		return m.Report()
	}
	check := func(r IncidentReport, rule string, unknown, recovered bool) {
		t.Helper()
		count := 0
		for _, row := range r.Rows {
			if row.Rule == rule {
				count++
				if row.Unknown != unknown || (row.Recovered != nil) != recovered {
					t.Fatal(row)
				}
			}
		}
		if count != 1 {
			t.Fatal(rule, count)
		}
	}
	step(base, 1, "a", "failed")
	failed := "Repeated provisioning failures in 30 min"
	check(step(base.Add(time.Second), 2, "b", "failed"), failed, false, false)
	r := step(base.Add(2*time.Second), 3, "c", "accepted")
	check(r, failed, false, false)
	for _, row := range r.Rows {
		if row.Rule == "Audit coverage gap" {
			t.Fatal("valid acceptance flagged gap")
		}
	}
	r = step(base.Add(40*time.Minute), 3, "c", "accepted")
	missing := "Provisioning terminal evidence missing"
	check(r, missing, false, false)
	check(r, failed, true, false)
	r = step(base.Add(41*time.Minute), 4, "c", "succeeded")
	check(r, missing, false, true)
	check(r, failed, false, true)
}
