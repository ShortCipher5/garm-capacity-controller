package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
)

func TestFleetCaptureOriginalLifecycle(t *testing.T) {
	now := time.Now().UTC().Add(-time.Hour)
	key := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: "fixture", RepositoryID: 10, WorkflowID: 20, RunID: 30, Attempt: 2}, JobID: 40}
	job := cihealth.JobFacts{Key: key, CreatedAt: now.Add(-time.Minute), Clock: cihealth.Clock{Phase: cihealth.Queued, ObservedAt: now}}
	queued := queueEvidence(job)
	if len(queued) != 1 || queued[0].Kind != "queue_observed" || !queued[0].OccurredAt.Equal(now) {
		t.Fatal(queued)
	}
	job.Clock = cihealth.Clock{Phase: cihealth.Completed, Conclusion: cihealth.ConclusionCancelled, ObservedAt: now.Add(25 * time.Second), CompletedAt: now.Add(24 * time.Second)}
	if got := queueEvidence(job); len(got) != 1 || got[0].Kind != "cancelled" {
		t.Fatal(got)
	}
	row := admission.DirJobHistoryRow{RequestKey: "original", Pool: "pool", Host: "demo", GroupID: "group", Profile: "small", Revision: 5, RunnerID: 50, Job: key, StartedAt: now.Add(8 * time.Second), ObservedAt: now.Add(12 * time.Second), Resources: admission.Resources{CPU: 1000, RAM: 2048, Disk: 4096, Runners: 1},
		Timeline: map[string]time.Time{"lane_reserved": now.Add(time.Second), "create_authorized": now.Add(2 * time.Second), "started_observed": now.Add(4 * time.Second), "registration_observed": now.Add(5 * time.Second), "assignment_observed": now.Add(12 * time.Second)}}
	first := append(queued, originalEvidence(row)...)
	for _, e := range first {
		if e.Kind == "registered" || e.Kind == "created" || e.Kind == "guest_ready" || e.Kind == "completed" || e.Kind == "released" {
			t.Fatalf("fabricated phase %s", e.Kind)
		}
	}
	d := t.TempDir()
	if os.Chmod(d, 0700) != nil || observations.Init(d, "site", 7, 100) != nil {
		t.Fatal("archive init")
	}
	write := func(events []observations.Event, want int) {
		t.Helper()
		a, err := observations.Open(d, "site", true)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		n, err := a.Capture(t.Context(), events, func() bool { return true })
		if err != nil || n != want {
			t.Fatal(n, err, want)
		}
	}
	write(first, len(first))
	write(first, 0)
	row.CompletedAt = now.Add(40 * time.Second)
	row.ObservedAt = now.Add(42 * time.Second)
	row.Conclusion = "success"
	row.Usage = &cihealth.ObservedAllocationUsage{}
	for i := range 2 {
		at := now.Add(time.Duration(10+i*10) * time.Second)
		row.Points = append(row.Points, cihealth.AllocationCounterPoint{Before: at, After: at, CPUTimeNanos: cihealth.ResourceValue{Known: true, Value: uint64(i) * 5e9}, MemoryBytes: cihealth.ResourceValue{Known: true, Value: 512}})
	}
	write(originalEvidence(row), 3)
	row.Timeline["released"] = now.Add(50 * time.Second)
	write(originalEvidence(row), 1)
	write(originalEvidence(row), 0)
	a, err := observations.Open(d, "site", false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	page, err := a.Query(t.Context(), observations.Filter{JobID: "40", Repository: "10", Coverage: true})
	if err != nil || len(page.Coverage) != 1 || page.Coverage[0].Completed != 1 || page.Coverage[0].Sampled != 1 || len(page.Events) != len(first)+4 {
		t.Fatal(page, err)
	}
	if page.Events[0].Kind != "released" || page.Events[0].RequestID != "original" || page.Events[0].RunnerID != "50" || page.Events[0].ProfileRevision != "5" || page.Events[0].Group != "group" || page.Events[0].Attempt != 2 {
		t.Fatal(page.Events[0])
	}
	if p := page.Events[1]; p.Kind != "sample" || p.Sample.CPUMillis == nil || *p.Sample.CPUMillis != 500 {
		t.Fatal(p)
	}
}

func TestFleetCaptureHostScopeAndClocks(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Millisecond)
	total, free, busy := uint64(2048), uint64(0), uint64(9830)
	p := admission.FleetObservation{ObservedAt: at, OSBindingSequence: 3, OS: &hostinventory.OSMetrics{ObservedUnixMillis: at.UnixMilli(), RootKiB: &total, AvailableRootKiB: &free, CPUNonIdleBP: &busy, CPUWindowMillis: 1000}}
	got := hostSample("small", p)
	if len(got) != 1 || got[0].Pool != "" || got[0].Sample.StorageScope != "root" || *got[0].Sample.StorageTotalBytes != 2048*1024 || *got[0].Sample.StorageAvailableBytes != 0 || *got[0].Sample.CPUBusyBP != 9830 {
		t.Fatal(got)
	}
	p.OSBindingSequence++
	if hostSample("small", p)[0].Source == got[0].Source {
		t.Fatal("reused host alias")
	}
	p.OS.ObservedUnixMillis++
	if len(hostSample("small", p)) != 0 {
		t.Fatal("future clock")
	}
	if (fleetCaptureConfig{}).valid() || (fleetCaptureConfig{Workflows: []captureScope{{1, 2}, {1, 2}}}).valid() || !(fleetCaptureConfig{Workflows: []captureScope{{1, 2}}}).valid() {
		t.Fatal("invalid scope acceptance")
	}
}

func TestFleetCaptureDelayedHostReplay(t *testing.T) {
	for _, config := range []fleetCaptureConfig{{HostOS: true, HostReplayMinutes: 2}, {HostOS: true, HostReplayMinutes: 61}, {HostReplayMinutes: 15, Workflows: []captureScope{{1, 2}}}} {
		if config.valid() {
			t.Fatal("accepted invalid replay window", config)
		}
	}
	d := t.TempDir()
	if os.Chmod(d, 0700) != nil || observations.Init(d, "site", 7, 100) != nil {
		t.Fatal("init")
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	point := func(minutes int, seq int64) admission.FleetObservation {
		at := now.Add(-time.Duration(minutes) * time.Minute)
		total := uint64(2048)
		return admission.FleetObservation{ObservedAt: at, OSBindingSequence: seq, OS: &hostinventory.OSMetrics{ObservedUnixMillis: at.Add(-time.Second).UnixMilli(), RootKiB: &total}}
	}
	offline := errors.New("unavailable")
	for i, minutes := range []int{0, 15, 15} {
		a, err := observations.Open(d, "site", true)
		if err != nil {
			t.Fatal(err)
		}
		c := fleetCapture{archive: a, config: fleetCaptureConfig{HostOS: true, HostReplayMinutes: minutes}, current: func(context.Context) bool { return true }}
		if !c.config.valid() {
			t.Fatal(c.config)
		}
		err = c.replayHosts(t.Context(), map[string]admission.HostBinding{"healthy": {Sequence: 3}, "offline": {Sequence: 4}}, now, func(_ context.Context, host string, from, to time.Time, limit int) ([]admission.FleetObservation, error) {
			if host == "offline" {
				return nil, offline
			}
			if limit != max(3, minutes)+1 || !to.Equal(now) || !from.Equal(now.Add(-time.Duration(limit-1)*time.Minute)) {
				t.Fatal(from, to, limit)
			}
			return []admission.FleetObservation{point(16, 3), point(15, 3), point(2, 2), point(1, 3)}, nil
		})
		if !errors.Is(err, offline) {
			t.Fatal(err)
		}
		page, err := a.Query(t.Context(), observations.Filter{})
		a.Close()
		if err != nil || len(page.Events) != min(i+1, 2) {
			t.Fatal(page, err)
		}
		if i > 0 {
			found := false
			for _, e := range page.Events {
				if e.Server == "healthy" && e.ObservedAt.Equal(now.Add(-15*time.Minute)) && e.OccurredAt.Equal(e.ObservedAt.Add(-time.Second)) {
					found = true
				}
			}
			if !found {
				t.Fatal("missing original delayed reading", page)
			}
		}
	}
}

func TestFleetCaptureDedicatedIOUpgradeAndReplay(t *testing.T) {
	now := time.Now().UTC().Add(-time.Hour)
	key := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: "fixture", RepositoryID: 10, WorkflowID: 20, RunID: 30, Attempt: 2}, JobID: 40}
	row := admission.DirJobHistoryRow{RequestKey: "original", Pool: "pool", Host: "first", GroupID: "previous", Profile: "small", Revision: 7, RunnerID: 50, Job: key,
		StartedAt: now, ObservedAt: now.Add(50 * time.Second), CompletedAt: now.Add(40 * time.Second), Usage: &cihealth.ObservedAllocationUsage{}, Timeline: map[string]time.Time{"assignment_observed": now.Add(time.Second)}}
	for i := range 3 {
		at := now.Add(time.Duration(i+1) * time.Second)
		row.Points = append(row.Points, cihealth.AllocationCounterPoint{Before: at, After: at, Device: 11, Inode: 12, CPUTimeNanos: cihealth.ResourceValue{Known: true, Value: 100000000 * uint64(i)}})
	}
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil || observations.Init(dir, "site", 1, 40) != nil {
		t.Fatal("archive")
	}
	save := func(want int) {
		t.Helper()
		a, e := observations.Open(dir, "site", true)
		if e != nil {
			t.Fatal(e)
		}
		defer a.Close()
		count, err := a.Capture(t.Context(), originalEvidence(row), func() bool { return true })
		if err != nil || count != want {
			t.Fatal(count, err)
		}
	}
	save(6)
	for i := range row.Points {
		row.Points[i].DiskReadBytes = cihealth.ResourceValue{Known: true, Value: uint64(i * 100)}
		row.Points[i].DiskWriteBytes = cihealth.ResourceValue{Known: true, Value: uint64(i * 200)}
	}
	// An unknown dimension stays unknown, even on a point with a valid read.
	row.Points[1].DiskWriteBytes = cihealth.ResourceValue{}
	save(3)
	save(0)
	a, err := observations.Open(dir, "site", false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	page, err := a.Query(t.Context(), observations.Filter{Repository: "10", JobID: "40", Coverage: true})
	if err != nil || len(page.Events) != 9 || len(page.Coverage) != 1 || page.Coverage[0].Sampled != 1 {
		t.Fatal(page, err)
	}
	for i, e := range page.Events[:3] {
		if e.Source != "dir-writer-io" || e.JobID != "40" || e.RunnerID != "50" || e.RunID != "30" || e.Attempt != 2 || e.Group != "previous" || e.Server != "first" || e.ProfileRevision != "7" || e.Sample.DiskReadBytes == nil || *e.Sample.DiskReadBytes != int64(200-i*100) || (e.Sample.DiskWriteBytes == nil) != (i == 1) || e.Sample.CPUSeconds != nil {
			t.Fatal(e)
		}
	}
	// Do not include a pre-job baseline in a CPU rate.
	row.Points[0].Before = now.Add(-time.Second)
	for _, e := range originalEvidence(row) {
		if e.OccurredAt.Equal(row.Points[1].After) && e.Sample.CPUMillis != nil {
			t.Fatal("rate crossed assignment start")
		}
	}
}

func TestFleetCaptureSignedHostClocksAndScopes(t *testing.T) {
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	zero, write := uint64(0), uint64(50)
	boot := strings.Repeat("a", 64)
	managed := int64(505)
	r := &pressurepolicy.RuntimeReport{Managed: &managed, Boot: boot, At: at.Add(-time.Second).UnixMilli(), Since: at.Add(-31 * time.Second).UnixMilli(), Boundary: 20, Applied: 1000, Ceiling: 2000}
	c := &hostinventory.CPUCounters{At: at.Add(-time.Millisecond).UnixMilli(), Boot: boot, Online: 4, Uptime: 35000, Inodes: &zero, Runtime: r, Ticks: [8]uint64{20, 5, 10, 30, 10, 2, 3, 20}}
	row := admission.FleetObservation{ObservedAt: at, OSBindingSequence: 3, OS: &hostinventory.OSMetrics{ObservedUnixMillis: at.UnixMilli(), CPUNonIdleBP: &zero, CPUWindowMillis: 1000, Counters: c, DiskWindowMillis: 1000, RootReadPerSecond: &zero, RootWritePerSecond: &write}}
	events := hostSample("demo", row)
	if len(events) != 4 {
		t.Fatal(events)
	}
	root, physical, runner := events[1], events[2], events[3]
	if root.Source != "signed-os-root-3" || *root.Sample.RootReadBytesPerSecond != 0 || *root.Sample.RootWriteBytesPerSecond != 50 || *root.Sample.RootFreeInodes != 0 {
		t.Fatal(root)
	}
	if physical.Source != "signed-os-cpu-3" || physical.OccurredAt.UnixMilli() != c.At || *physical.Sample.HostTicksExecuting != 40 || *physical.Sample.HostTicksTotal != 100 || *physical.Sample.OnlineCPUs != 4 || *physical.Sample.HostUptimeMS != 35000 {
		t.Fatal(physical)
	}
	if runner.Source != "signed-os-managed-3" || *runner.Sample.ManagedSinceMS != r.Since || runner.OccurredAt.UnixMilli() != r.At || *runner.Sample.ManagedCPUMillis != 505 {
		t.Fatal(runner)
	}
	d := t.TempDir()
	if os.Chmod(d, 0700) != nil || observations.Init(d, "site", 1, 100) != nil {
		t.Fatal("init")
	}
	a, err := observations.Open(d, "site", true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	current := func() bool { return true }
	if n, err := a.Capture(t.Context(), events, current); err != nil || n != 4 {
		t.Fatal(n, err)
	}
	row.ObservedAt = at.Add(10 * time.Second)
	if n, err := a.Capture(t.Context(), hostSample("demo", row), current); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	for _, e := range events[1:] {
		e.Repository = "100"
		e.JobID = "200"
		if _, err := a.Import(t.Context(), []observations.Event{e}); !errors.Is(err, observations.ErrInvalid) {
			t.Fatal("host sample misattributed", err)
		}
	}
	r.At = at.Add(time.Second).UnixMilli()
	if got := hostSample("demo", row); len(got) != 3 {
		t.Fatal("clock ahead accepted")
	}
	r.At = at.Add(-time.Second).UnixMilli()
	r.Boot = strings.Repeat("b", 64)
	if got := hostSample("demo", row); len(got) != 3 {
		t.Fatal("wrong boot accepted")
	}
	c.Ticks[0] = 1 << 53
	if got := hostSample("demo", row); len(got) != 2 {
		t.Fatal("unsafe integer")
	}
}

// The producer consumes disposable counters here. Persist the actual event
// stream, reopen it and reconcile the dedicated job against the host clocks.
func TestFleetCaptureMinuteReplayToAccounting(t *testing.T) {
	d := t.TempDir()
	if os.Chmod(d, 0700) != nil || observations.Init(d, "site", 7, 500) != nil {
		t.Fatal("archive")
	}
	a, err := observations.Open(d, "site", true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	last := time.Now().UTC().Truncate(time.Minute).Add(-time.Minute)
	since := last.Add(-time.Hour)
	zero := uint64(0)
	managed := int64(1000)
	boot := strings.Repeat("b", 64)
	const host = "shared"
	var points []admission.FleetObservation
	for i := 0; i <= 60; i++ {
		at := since.Add(time.Duration(i) * time.Minute)
		r := &pressurepolicy.RuntimeReport{Boot: boot, Boundary: 17, Applied: 1250, Ceiling: 2000, Since: at.Add(-30 * time.Second).UnixMilli(), At: at.UnixMilli(), Managed: &managed}
		counters := &hostinventory.CPUCounters{At: at.UnixMilli(), Boot: boot, Online: 4, Uptime: int64(i+1) * 60000, Runtime: r, Ticks: [8]uint64{uint64(i+1) * 12000, 0, 0, uint64(i+1) * 12000}}
		points = append(points, admission.FleetObservation{ObservedAt: at, OSBindingSequence: 2, OS: &hostinventory.OSMetrics{ObservedUnixMillis: at.UnixMilli(), CPUNonIdleBP: &zero, CPUWindowMillis: 1000, Counters: counters, DiskWindowMillis: 1000, RootReadPerSecond: &zero, RootWritePerSecond: &zero}})
	}
	c := fleetCapture{archive: a, config: fleetCaptureConfig{HostOS: true, HostReplayMinutes: 60}, current: func(context.Context) bool { return true }}
	for range 2 {
		err = c.replayHosts(t.Context(), map[string]admission.HostBinding{host: {Sequence: 2}}, last, func(_ context.Context, id string, from, to time.Time, limit int) ([]admission.FleetObservation, error) {
			if id != host || !since.Equal(from) || !last.Equal(to) || limit != len(points) {
				t.Fatal("wrong replay interval")
			}
			return points, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	start := since.Add(2 * time.Minute)
	key := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: "fixture", RepositoryID: 10, WorkflowID: 20, RunID: 30, Attempt: 2}, JobID: 40}
	row := admission.DirJobHistoryRow{RequestKey: "original", Pool: "pool", Host: host, GroupID: "first", Profile: "small", Revision: 7, RunnerID: 50, Job: key,
		StartedAt: start, ObservedAt: start.Add(50 * time.Second), CompletedAt: start.Add(40 * time.Second), Usage: &cihealth.ObservedAllocationUsage{}, Timeline: map[string]time.Time{"assignment_observed": start.Add(time.Second)}}
	for i := range 2 {
		at := start.Add(time.Duration(10+i*20) * time.Second)
		row.Points = append(row.Points, cihealth.AllocationCounterPoint{Before: at, After: at, Device: 11, Inode: 12, CPUTimeNanos: cihealth.ResourceValue{Known: true, Value: uint64(5+i*10) * 1e9}, DiskReadBytes: cihealth.ResourceValue{Known: true, Value: uint64(i) * 10000}})
	}
	if _, err = a.Capture(t.Context(), originalEvidence(row), func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if err = a.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := observations.Open(d, "site", false)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	fixture := false // Raw writer output in this disposable database has the normal source flag.
	q, err := reader.Query(t.Context(), observations.Filter{Accounting: true, Synthetic: &fixture, From: since, Until: last.Add(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	r := q.Accounting
	if r == nil || r.Jobs != 1 || r.Measured != 1 || len(r.Hosts) != 1 || len(r.Usage) != 1 || r.Usage[0].Group != "first" || r.Usage[0].Seconds != 10 || r.Hosts[0].Covered != 3600 || r.Hosts[0].Physical != 7200 || r.Hosts[0].Managed != 1800 || r.Hosts[0].ManagedCoverage != 1800 || r.Hosts[0].Matched != 10 {
		t.Fatalf("%+v", r)
	}
}
