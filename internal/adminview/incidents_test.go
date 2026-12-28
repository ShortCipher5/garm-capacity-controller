package adminview

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestIncidentJournalWithoutBrowser(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	c := IncidentConfig{Directory: d, FreePercent: 10, QueueSeconds: 300}
	m, e := OpenIncidents(c, "fixture")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	v := Overview{Hosts: []Host{{ID: "birch", Fresh: true, Healthy: true, Allocation: Allocation{Budget: admission.Resources{CPU: 8000, RAM: 16000, Disk: 50000, Runners: 4}}, RunnerDiskHealth: []runnerDiskHealthView{{StoragePool: "jobs", State: "current", TotalBytes: "1000", AvailableBytes: "800", TotalInodes: "1000", AvailableInodes: "3"}}}, {ID: "alpine", Fresh: false}}}
	q := []byte(`{"state":"observed","timing":{"attempts":[{"source":"demo","repository_id":"101","run_id":"1","attempt":"1","jobs":[{"id":"301","status":"queued","waiting":{"nanoseconds":"1900000000000"}}]}]}}`)
	run := func() {
		t.Helper()
		if err := m.evaluate(now, m.conditions(v, q), nil); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Second)
	}
	run()
	if len(m.Report().Rows) != 3 {
		t.Fatal(m.Report())
	}
	if path := os.Getenv("FLEET_TEST_REPORT"); path != "" {
		b, _ := json.Marshal(m.Report())
		if err := os.WriteFile(filepath.Join(path, "report.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	m, e = OpenIncidents(c, "fixture")
	if e != nil {
		t.Fatal(e)
	}
	run()
	if len(m.Report().Rows) != 3 {
		t.Fatal("duplicated on restart")
	}
	a := IncidentAction{Revision: m.Report().Revision, ID: 1, Handoff: "review queue", MuteMinutes: 5}
	if m.acknowledgeAt(a, "operator", now) != nil || m.acknowledgeAt(a, "operator", now) == nil {
		t.Fatal("revision conflict")
	}
	q = nil
	v.Hosts = nil
	run()
	for _, row := range m.Report().Rows {
		if !row.Unknown || row.Recovered != nil {
			t.Fatal(row)
		}
	}
	q = []byte(`{"state":"observed","timing":{"attempts":[{"source":"demo","repository_id":"101","run_id":"1","attempt":"1","jobs":[{"id":"301","status":"completed"}]}]}}`)
	run()
	r := m.Report().Rows[0]
	if r.Recovered == nil || r.Ack == "" || r.Muted == nil {
		t.Fatal(r)
	}
	v.Hosts = []Host{{ID: "alpine", Fresh: true, Healthy: true}}
	run()
	v.Hosts[0].Fresh = false
	run()
	rows := m.Report().Rows
	if len(rows) < 4 || rows[len(rows)-1].Prior == 0 {
		t.Fatal(rows)
	}
	if _, e := OpenIncidents(c, "other"); e == nil {
		t.Fatal("cross-site history")
	}
}

func TestIncidentJournalSequentialFailures(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := IncidentConfig{Directory: dir, FreePercent: 10, QueueSeconds: 60}
	now := time.Now().UTC()
	for i, keys := range [][]string{{"one"}, {"one"}, {"two"}, nil, {}} {
		m, e := OpenIncidents(cfg, "test")
		if e != nil {
			t.Fatal(e)
		}
		if i == 3 {
			now = now.Add(20 * time.Minute)
		}
		if e := m.evaluate(now, map[signal]bool{}, keys); e != nil {
			t.Fatal(e)
		}
		rows := m.Report().Rows
		if i < 2 && len(rows) != 0 || i >= 2 && (len(rows) != 1 || rows[0].Unknown != (i == 3) || (rows[0].Recovered != nil) != (i == 4)) {
			t.Fatal(i, rows)
		}
		now = now.Add(time.Minute)
	}
}
