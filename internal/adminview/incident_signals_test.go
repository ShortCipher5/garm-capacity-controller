package adminview

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

func TestIncidentDurableHealthAndPreview(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-4 * time.Minute)
	c := IncidentConfig{Directory: d, QueueSeconds: 120, FreePercent: 10, IntervalSeconds: 30, Maintenance: []MaintenanceWindow{{"demo", now, now.Add(time.Minute)}}}
	m, err := OpenIncidents(c, "demo")
	if err != nil {
		t.Fatal(err)
	}
	k := signal{"demo", "Host unavailable"}
	run := func(at time.Time, failed bool) {
		t.Helper()
		flags := map[signal]bool{}
		if !failed {
			flags[k] = true
		}
		if err := m.evaluateInput(at, flags, nil, nil, evaluation{failed: failed, events: []Event{{Sequence: 1, At: now}}}); err != nil {
			t.Fatal(err)
		}
	}
	run(now, false)
	var notices incidentPreview
	rehearseIncidents(m.Report(), now, &notices)
	if len(notices) != 0 {
		t.Fatal("maintenance delivered", notices)
	}
	run(now.Add(30*time.Second), true)
	r := m.Report()
	if !r.Unavailable || r.LastFailure == nil || !r.LastSuccess.Equal(now) || !r.Rows[0].Unknown {
		t.Fatal(r)
	}
	m, err = OpenIncidents(c, "demo")
	if err != nil {
		t.Fatal(err)
	}
	run(now.Add(3*time.Minute), false)
	r = m.Report()
	if r.Unavailable || r.LastGap == nil || r.Rows[1].Recovered == nil || r.Rows[0].MaintenanceUntil != nil {
		t.Fatal(r)
	}
	rehearseIncidents(r, now.Add(3*time.Minute), &notices)
	if len(notices) != 2 {
		t.Fatal(r, notices)
	}
	c.IntervalSeconds = 5
	if _, err = OpenIncidents(c, "demo"); err == nil {
		t.Fatal("unbounded cadence")
	}
}

func TestIncidentLifecycleEvidence(t *testing.T) {
	now := time.Now().UTC()
	c := IncidentConfig{StageSeconds: 60, TempGrowthMiB: 1}
	sample := func(kind string, seconds int) observations.Event {
		return observations.Event{Kind: kind, RequestID: "one", Server: "demo", Source: "feed", OccurredAt: now.Add(-time.Duration(seconds) * time.Second)}
	}
	a, b := int64(0), int64(2<<20)
	rows := []observations.Event{sample("started", 120), sample("cleanup_failed", 30), sample("cleanup_failed", 20), sample("sample", 10), sample("sample", 50)}
	rows[3].Sample = &observations.Sample{TempBytes: &b}
	rows[4].Sample = &observations.Sample{TempBytes: &a}
	verified := sample("registered", 5)
	verified.Synthetic = true
	rows = append(rows, verified)
	check := func(complete bool, want int) {
		t.Helper()
		out := map[signal]bool{}
		c.lifecycleSignals(now, rows, complete, out, map[signal]string{})
		n := 0
		for _, active := range out {
			if active {
				n++
			}
		}
		if n != want {
			t.Fatal(out)
		}
	}
	check(true, 3)
	check(false, 1)
	rows = append(rows, sample("registered", 8), sample("released", 1))
	check(true, 0)
}

func TestIncidentPressureUsesDistinctBoundObservations(t *testing.T) {
	now := time.Now().UTC()
	high := uint64(9500)
	makePoint := func(at time.Time) admission.FleetObservation {
		return admission.FleetObservation{OSBindingSequence: 2, OS: &hostinventory.OSMetrics{ObservedUnixMillis: at.UnixMilli(), CPUNonIdleBP: &high}}
	}
	p := makePoint(now)
	k := signal{"demo", "Sustained CPU pressure"}
	out := map[signal]bool{}
	check := func(rows ...admission.FleetObservation) {
		pressureSignals(now, Host{ID: "demo", MonitoringBindingSequence: 2}, rows, 10, out, map[signal]string{})
	}
	check(p, p)
	if out[k] {
		t.Fatal("duplicate pressure")
	}
	check(makePoint(now.Add(-time.Minute)), p)
	if !out[k] {
		t.Fatal(out)
	}
	p.OSBindingSequence = 1
	check(p)
	if !out[signal{"demo", "OS feed stale"}] {
		t.Fatal(out)
	}
}

func TestIncidentAuditGapSuppressesRecovery(t *testing.T) {
	now := time.Now().UTC()
	var r IncidentReport
	out := map[signal]bool{}
	k := signal{"Fleet", "Repeated provisioning failures in 30 min"}
	receipt := func(n int64, id string) Event {
		return Event{Sequence: n, Kind: "native_operation_recorded", At: now, RequestKey: strings.Repeat(id, 64) + ":failed"}
	}
	r.nativeFailures(now, []Event{receipt(1, "a")}, out)
	r.nativeFailures(now, []Event{receipt(1, "a"), receipt(2, "b")}, out)
	if !out[k] || len(r.Outcomes) != 2 {
		t.Fatal(out)
	}
	out = map[signal]bool{}
	r.nativeFailures(now.Add(time.Hour), []Event{{Sequence: 5, At: now.Add(time.Hour)}}, out)
	if _, ok := out[k]; ok || r.AuditGap == nil {
		t.Fatal(out)
	}
}

func TestIncidentIdleExcludesGuardedPools(t *testing.T) {
	p := admission.BrokerPolicy{Repositories: []admission.BrokerRepositoryPolicy{{Pools: []admission.BrokerPoolPolicy{{ID: "stock", WarmIdle: 1}, {ID: "guarded", WarmIdle: 1}}}}}
	s := admission.SQLiteSnapshot{Config: admission.Config{Pools: map[string]admission.Pool{"guarded": {}, "stock": {}}}}
	spec := admission.Tier1ActivationSpec{Scopes: []admission.Tier1ScopePin{{PoolID: "guarded", StorageBackend: nativeidentity.DirStorageBackend}}}
	out := map[signal]bool{}
	idleSignals(p, spec, s, out, map[signal]string{})
	if len(out) != 1 || !out[signal{"Fleet", "Below stock idle target · stock"}] {
		t.Fatal(out)
	}
}

func TestIncidentMalformedJournalRejected(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/incidents.json", []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenIncidents(IncidentConfig{Directory: dir, FreePercent: 10, QueueSeconds: 30}, "fixture"); err == nil {
		t.Fatal("accepted missing site")
	}
}

func TestIncidentProviderStorageScopeAndTrend(t *testing.T) {
	now := time.Now().UTC()
	point := func(mins int, free int64) observations.Event {
		total := int64(1000)
		return observations.Event{Kind: "sample", Confidence: "provider", Source: "disk", Server: "demo", Pool: "jobs", OccurredAt: now.Add(-time.Duration(mins) * time.Minute), Sample: &observations.Sample{StorageTotalBytes: &total, StorageAvailableBytes: &free}}
	}
	unrelated := point(0, 500)
	unrelated.JobID = "other"
	rows := []observations.Event{point(2, 300), point(0, 80), point(1, 200), unrelated}
	check := func(at time.Time, want int) {
		t.Helper()
		out := map[signal]bool{}
		IncidentConfig{FreePercent: 10}.storageSignals(at, rows, true, out, map[signal]string{})
		n := 0
		for _, active := range out {
			if active {
				n++
			}
		}
		if n != want {
			t.Fatal(out)
		}
	}
	check(now, 2)
	check(now.Add(4*time.Minute), 1)
}

func TestIncidentLifecyclePartialRecoveryAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := IncidentConfig{Directory: dir, QueueSeconds: 60, FreePercent: 10, StageSeconds: 60, TempGrowthMiB: 1}
	now := time.Now().UTC().Add(-time.Minute)
	event := func(kind string, seconds int) observations.Event {
		return observations.Event{Kind: kind, RequestID: "one", Server: "demo", Source: "feed", Confidence: "provider", OccurredAt: now.Add(time.Duration(seconds) * time.Second)}
	}
	a, b := int64(0), int64(2<<20)
	rows := []observations.Event{event("started", -120), event("cleanup_failed", -60), event("cleanup_failed", -40), event("sample", -30), event("sample", -10)}
	rows[3].Sample = &observations.Sample{TempBytes: &a}
	rows[4].Sample = &observations.Sample{TempBytes: &b}
	check := func(seconds int, complete, wantRecovered bool) {
		t.Helper()
		m, err := OpenIncidents(cfg, "demo")
		if err != nil {
			t.Fatal(err)
		}
		at := now.Add(time.Duration(seconds) * time.Second)
		flags := map[signal]bool{}
		cfg.lifecycleSignals(at, rows, complete, flags, map[signal]string{})
		if err := m.evaluate(at, flags, nil); err != nil {
			t.Fatal(err)
		}
		r := m.Report()
		if len(r.Rows) != 3 {
			t.Fatal(r.Rows)
		}
		for _, row := range r.Rows {
			if row.Unknown != !complete || (row.Recovered != nil) != wantRecovered || !row.Opened.Equal(now) {
				t.Fatalf("at +%ds: %+v", seconds, row)
			}
		}
	}
	check(0, true, false)
	rows = append(rows, event("released", -150))
	check(3, true, false)
	rows = append(rows, event("released", 5))
	check(15, false, false)
	check(30, true, true)
}
