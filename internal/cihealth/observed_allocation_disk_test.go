package cihealth

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestAllocationObservationDiskProjectionAndCoverage(t *testing.T) {
	start, scope := allocationTestScope()
	points := []AllocationCounterPoint{
		allocationCounterPoint(start, 2*time.Second, 3*time.Second, 1e9, 20),
		allocationCounterPoint(start, 5*time.Second, 6*time.Second, 4e9, 40),
		allocationCounterPoint(start, 8*time.Second, 9*time.Second, 10e9, 30),
	}
	points[0].DiskReadBytes = ResourceValue{Known: true, Value: 100}
	points[0].DiskWriteBytes = ResourceValue{Known: true, Value: 50}
	points[0].DiskUsedBytes = ResourceValue{Known: true, Value: 4096}
	points[1].DiskReadBytes = ResourceValue{Known: true, Value: 400}
	points[1].DiskWriteBytes = ResourceValue{Known: true, Value: 50}
	points[1].DiskUsedBytes = ResourceValue{Known: true, Value: 8192}
	points[2].DiskReadBytes = ResourceValue{Known: true, Value: 700}
	points[2].DiskWriteBytes = ResourceValue{Known: true, Value: 250}
	points[2].DiskUsedBytes = ResourceValue{Known: true, Value: 6144}

	out, err := SummarizeObservedAllocationWindow(scope, AllocationCounterSeries{RunnerIncarnation: scope.RunnerIncarnation, Points: points})
	if err != nil {
		t.Fatal(err)
	}
	if !out.DiskSupported || out.DiskRead == nil || out.DiskRead.Bytes != 600 || out.DiskRead.Coverage.Duration != 6*time.Second || out.DiskRead.Coverage.Complete ||
		out.DiskWrite == nil || out.DiskWrite.Bytes != 200 || out.DiskWrite.Coverage.Duration != 6*time.Second ||
		out.DiskUsed == nil || out.DiskUsed.SampleMax != 8192 || out.DiskUsed.Latest != 6144 || out.DiskUsed.Samples != 3 {
		t.Fatalf("unexpected disk summary: %+v", out)
	}
	wire := out.MeasuredAllocationWire()
	if wire == nil || wire.Disk.State != VerifiedUsageVerified || wire.Disk.Version != DiskWireVersion ||
		wire.Disk.Read == nil || wire.Disk.Read.Bytes != "600" || wire.Disk.Read.CoveredNanoseconds != "6000000000" || wire.Disk.Read.Complete ||
		wire.Disk.Write == nil || wire.Disk.Write.Bytes != "200" || wire.Disk.Write.Complete ||
		wire.Disk.Used == nil || wire.Disk.Used.SamplePeakBytes != "8192" || wire.Disk.Used.GaugeSamples != 3 ||
		!wire.Disk.Used.PeakAt.Equal(points[1].After) || !wire.Disk.Used.LatestSampleAt.Equal(points[2].After) {
		t.Fatalf("unexpected disk wire: %+v", wire)
	}
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded["disk"].(map[string]any)["reason"] != nil {
		t.Fatalf("measured disk wire must not carry an omission reason: %s", raw)
	}
}

func TestAllocationObservationDiskResetAndUnknown(t *testing.T) {
	start, scope := allocationTestScope()
	base := func() []AllocationCounterPoint {
		p := []AllocationCounterPoint{
			allocationCounterPoint(start, 2*time.Second, 3*time.Second, 1e9, 20),
			allocationCounterPoint(start, 5*time.Second, 6*time.Second, 4e9, 40),
			allocationCounterPoint(start, 8*time.Second, 9*time.Second, 10e9, 30),
		}
		for i := range p {
			p[i].DiskReadBytes = ResourceValue{Known: true, Value: uint64(100 * (i + 1))}
			p[i].DiskWriteBytes = ResourceValue{Known: true, Value: uint64(200 * (i + 1))}
			p[i].DiskUsedBytes = ResourceValue{Known: true, Value: uint64(1000 * (i + 1))}
		}
		return p
	}
	for name, bend := range map[string]func([]AllocationCounterPoint){
		"read reset":         func(p []AllocationCounterPoint) { p[2].DiskReadBytes.Value = 50 },
		"write reset":        func(p []AllocationCounterPoint) { p[2].DiskWriteBytes.Value = 100 },
		"unknown with value": func(p []AllocationCounterPoint) { p[1].DiskUsedBytes = ResourceValue{Value: 7} },
	} {
		t.Run(name, func(t *testing.T) {
			points := base()
			bend(points)
			if _, err := SummarizeObservedAllocationWindow(scope, AllocationCounterSeries{RunnerIncarnation: scope.RunnerIncarnation, Points: points}); !errors.Is(err, ErrAllocationWindow) {
				t.Fatalf("expected refusal, got %v", err)
			}
		})
	}

	withoutDisk := base()
	for i := range withoutDisk {
		withoutDisk[i].DiskReadBytes = ResourceValue{}
		withoutDisk[i].DiskWriteBytes = ResourceValue{}
		withoutDisk[i].DiskUsedBytes = ResourceValue{}
	}
	out, err := SummarizeObservedAllocationWindow(scope, AllocationCounterSeries{RunnerIncarnation: scope.RunnerIncarnation, Points: withoutDisk})
	if err != nil || out.DiskSupported || out.DiskRead != nil || out.DiskWrite != nil || out.DiskUsed != nil {
		t.Fatalf("unexpected unsupported disk summary: %+v, %v", out, err)
	}
	wire := out.MeasuredAllocationWire()
	if wire.Disk.State != VerifiedUsageUnavailable || wire.Disk.Read != nil || wire.Disk.Write != nil || wire.Disk.Used != nil {
		t.Fatalf("unsupported disk must not project zero counters: %+v", wire.Disk)
	}

	// Historical rows encoded before disk fields existed decode as unknown, not zero.
	var legacy AllocationCounterPoint
	if err := json.Unmarshal([]byte(`{"Before":"2026-12-01T00:00:02Z","After":"2026-12-01T00:00:03Z","Device":3,"Inode":4,"CPUTimeNanos":{"Known":true,"Value":5}}`), &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.DiskReadBytes.Known || legacy.DiskWriteBytes.Known || legacy.DiskUsedBytes.Known {
		t.Fatalf("legacy row invented disk measurements: %+v", legacy)
	}
}

func TestObservedRiskOnlyUsesFullyBracketedJobReadings(t *testing.T) {
	start, scope := allocationTestScope()
	point := func(offset time.Duration, risk uint64) AllocationCounterPoint {
		p := allocationCounterPoint(start, offset, offset+time.Second, uint64(offset+time.Second), 256)
		p.ThrottledNanos = ResourceValue{Known: true, Value: risk}
		p.OOMKills = ResourceValue{Known: true, Value: risk}
		p.DiskAvailableBytes = ResourceValue{Known: true, Value: 1024}
		return p
	}
	points := []AllocationCounterPoint{point(-time.Second, 0), point(2*time.Second, 1), point(5*time.Second, 1), point(8*time.Second, 1), point(10*time.Second, 2)}
	points[0].DiskReadBytes = ResourceValue{Known: true, Value: 1}
	check := func(known bool, risks JobSizingRisk) {
		t.Helper()
		u, err := SummarizeObservedAllocationWindow(scope, AllocationCounterSeries{RunnerIncarnation: scope.RunnerIncarnation, Points: points})
		if err != nil || u.Risks != risks || u.RiskKnown != known || u.DiskSupported {
			t.Fatalf("unexpected risk or disk attribution: %+v %v", u, err)
		}
	}
	check(true, 0)
	points[2].DiskAvailableBytes = ResourceValue{}
	check(false, 0)
	points[3].OOMKills.Value = 2
	check(false, JobSizingOOM)
	points[2].DiskAvailableBytes = ResourceValue{Known: true}
	points[3].ThrottledNanos.Value = 2
	check(true, JobSizingOOM|JobSizingThrottled|JobSizingDiskFull)
	points[1].OOMKills, points[1].ThrottledNanos = ResourceValue{}, ResourceValue{}
	points[2].DiskAvailableBytes.Value = 1024
	check(false, JobSizingOOM|JobSizingThrottled)
	points[3].OOMKills.Value, points[3].ThrottledNanos.Value = 1, 1
	check(false, 0) // A pre-job counter cannot supply either baseline.
}
