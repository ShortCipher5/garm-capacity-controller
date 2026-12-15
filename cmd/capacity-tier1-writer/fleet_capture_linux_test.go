package main

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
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
