package cihealth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/neutralcapture/contract"
)

func allocationTestScope() (time.Time, JobResourceScope) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	return start, JobResourceScope{
		Job:               JobKey{Attempt: AttemptKey{Source: "fixture", RepositoryID: 12, WorkflowID: 4, RunID: 16, Attempt: 1}, JobID: 9},
		RunnerIncarnation: strings.Repeat("a", 64), StartedAt: start, EndAt: start.Add(10 * time.Second), AsOf: start.Add(20 * time.Second), MaxGap: 5 * time.Second,
	}
}
func allocationCounterPoint(start time.Time, before, after time.Duration, cpu, ram uint64) AllocationCounterPoint {
	return AllocationCounterPoint{Before: start.Add(before), After: start.Add(after), Device: 3, Inode: 4, CPUTimeNanos: ResourceValue{Known: true, Value: cpu}, MemoryBytes: ResourceValue{Known: true, Value: ram}}
}
func TestAllocationObservationUsesOnlyBracketedInteriorAndLabelsOverhead(t *testing.T) {
	start, scope := allocationTestScope()
	points := []AllocationCounterPoint{
		allocationCounterPoint(start, -time.Second, time.Second, 0, 8000), // straddles start, omitted
		allocationCounterPoint(start, 2*time.Second, 3*time.Second, 1e9, 20),
		allocationCounterPoint(start, 5*time.Second, 6*time.Second, 4e9, 40),
		allocationCounterPoint(start, 8*time.Second, 9*time.Second, 10e9, 30),
		allocationCounterPoint(start, 10*time.Second, 11*time.Second, 100e9, 10000), // after end, omitted
	}
	r, err := SummarizeObservedAllocationWindow(scope, AllocationCounterSeries{RunnerIncarnation: scope.RunnerIncarnation, Points: points})
	if err != nil || r.Semantics != DedicatedAllocationMetric || r.Job != scope.Job || r.Window != 10*time.Second || r.Samples != 3 || r.MaxReadBracket != time.Second || !r.Partial {
		t.Fatal("expected one labelled observed allocation", r, err)
	}
	if r.Sampling.BeforeFirstSample != 3*time.Second || r.Sampling.AfterLastSample != time.Second || r.Sampling.CadenceGaps != 0 {
		t.Fatal("edge coverage inferred or hidden", r.Sampling)
	}
	if r.CPU == nil || r.CPU.AverageMilliCPU != 1500 || r.CPU.PeakIntervalMilliCPU != 2000 || r.CPU.Coverage.Complete || r.CPU.Coverage.Duration != 6*time.Second {
		t.Fatal("CPU outside observed pairs counted", r.CPU)
	}
	if r.RAM == nil || r.RAM.SampleMax != 40 || r.RAM.Latest != 30 || r.RAM.Samples != 3 ||
		r.RAMMean == nil || r.RAMMean.Bytes != 32 || r.RAMMean.Coverage.Complete {
		t.Fatal("RAM gauge was extrapolated or included outside the window", r.RAM, r.RAMMean)
	}
}

func TestAllocationObservationRefusesLostIdentityOrTime(t *testing.T) {
	start, scope := allocationTestScope()
	tests := map[string]func(*JobResourceScope, *AllocationCounterSeries){
		"missing capture incarnation":   func(_ *JobResourceScope, s *AllocationCounterSeries) { s.RunnerIncarnation = "" },
		"different capture incarnation": func(_ *JobResourceScope, s *AllocationCounterSeries) { s.RunnerIncarnation = strings.Repeat("b", 64) },
		"runner name is not an incarnation": func(q *JobResourceScope, s *AllocationCounterSeries) {
			q.RunnerIncarnation = "runner"
			s.RunnerIncarnation = "runner"
		},
		"truncated":         func(_ *JobResourceScope, s *AllocationCounterSeries) { s.Truncated = true },
		"empty":             func(_ *JobResourceScope, s *AllocationCounterSeries) { s.Points = nil },
		"identity replaced": func(_ *JobResourceScope, s *AllocationCounterSeries) { s.Points[1].Inode++ },
		"device replaced":   func(_ *JobResourceScope, s *AllocationCounterSeries) { s.Points[1].Device++ },
		"future point":      func(_ *JobResourceScope, s *AllocationCounterSeries) { s.Points[1].After = start.Add(21 * time.Second) },
		"read reversed": func(_ *JobResourceScope, s *AllocationCounterSeries) {
			s.Points[1].Before = s.Points[1].After.Add(time.Nanosecond)
		},
		"overlap": func(_ *JobResourceScope, s *AllocationCounterSeries) {
			s.Points[1].Before = start.Add(-time.Nanosecond)
		},
		"gap": func(q *JobResourceScope, _ *AllocationCounterSeries) { q.MaxGap = 3 * time.Second },
		"reset during missing counter": func(_ *JobResourceScope, s *AllocationCounterSeries) {
			s.Points[1].CPUTimeNanos = ResourceValue{}
			s.Points[2].CPUTimeNanos.Value = 0
		},
		"invalid absent gauge": func(_ *JobResourceScope, s *AllocationCounterSeries) { s.Points[1].MemoryBytes.Known = false },
		"one contained pair endpoint": func(q *JobResourceScope, _ *AllocationCounterSeries) {
			q.StartedAt = start.Add(3 * time.Second)
			q.EndAt = start.Add(6 * time.Second)
		},
		"unknown job": func(q *JobResourceScope, _ *AllocationCounterSeries) { q.Job.JobID = 0 },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			q := scope
			s := AllocationCounterSeries{RunnerIncarnation: scope.RunnerIncarnation, Points: []AllocationCounterPoint{
				allocationCounterPoint(start, 0, 0, 100, 10),
				allocationCounterPoint(start, 3*time.Second, 4*time.Second, 200, 11),
				allocationCounterPoint(start, 7*time.Second, 8*time.Second, 300, 13),
			}}
			change(&q, &s)
			out, err := SummarizeObservedAllocationWindow(q, s)
			if !errors.Is(err, ErrAllocationWindow) || out != (ObservedAllocationUsage{}) {
				t.Fatal("unproven readings produced allocation metric", out, err)
			}
		})
	}
}

func TestAllocationObservationDoesNotInventMetricOrExactBracket(t *testing.T) {
	start, scope := allocationTestScope()
	scope.EndAt = start.Add(4 * time.Second)
	p0 := allocationCounterPoint(start, 0, 0, 10, 22)
	p1 := allocationCounterPoint(start, 3*time.Second, 4*time.Second, 20, 0)
	r, err := SummarizeObservedAllocationWindow(scope, AllocationCounterSeries{RunnerIncarnation: scope.RunnerIncarnation, Points: []AllocationCounterPoint{p0, p1}})
	if err != nil || r.CPU == nil || r.CPU.Coverage.Complete || r.RAMMean == nil || r.RAMMean.Coverage.Complete || r.RAM.Latest != 0 {
		t.Fatal("nonzero clock bracket was upgraded, or observed zero lost", r, err)
	}
	p0.CPUTimeNanos, p1.CPUTimeNanos = ResourceValue{}, ResourceValue{}
	r, err = SummarizeObservedAllocationWindow(scope, AllocationCounterSeries{RunnerIncarnation: scope.RunnerIncarnation, Points: []AllocationCounterPoint{p0, p1}})
	if err != nil || r.CPU != nil || r.RAM == nil {
		t.Fatal("absent CPU manufactured or memory discarded", r, err)
	}
}

func TestAllocationObservationCoverageStatusAndReplacement(t *testing.T) {
	start, scope := allocationTestScope()
	scope.EndAt = start.Add(4 * time.Second)
	snapshot := AllocationCounterSeries{RunnerIncarnation: scope.RunnerIncarnation, Points: []AllocationCounterPoint{
		allocationCounterPoint(start, 0, 0, 10, 20),
		allocationCounterPoint(start, 4*time.Second, 4*time.Second, 20, 30),
	}}
	r, err := SummarizeObservedAllocationWindow(scope, snapshot)
	if err != nil || r.Partial || !r.CPU.Coverage.Complete || !r.RAMMean.Coverage.Complete ||
		r.Semantics != DedicatedAllocationMetric {
		t.Fatal("complete sampled allocation was lost or labelled as worker data", r, err)
	}
	// A same-name replacement may give very similar points, CPU and RAM; the
	// exact independent scope digest must still agree with retained capture.
	replacement := scope
	replacement.RunnerIncarnation = strings.Repeat("b", 64)
	if got, err := SummarizeObservedAllocationWindow(replacement, snapshot); !errors.Is(err, ErrAllocationWindow) || got != (ObservedAllocationUsage{}) {
		t.Fatal("detached numeric series rebound to a replacement", got, err)
	}
}

func TestAllocationObservationEnforcesExactNeutralPointLimit(t *testing.T) {
	start, scope := allocationTestScope()
	limit := contract.MaxAllocationWindowPoints
	points := make([]AllocationCounterPoint, 0, limit+1)
	for i := 0; i <= limit; i++ {
		at := time.Duration(i) * 10 * time.Millisecond
		points = append(points, allocationCounterPoint(start, at, at, uint64(i), uint64(i)))
	}
	if points[limit].After.After(scope.EndAt) {
		t.Fatal("control points must all stay inside the validated job window")
	}
	series := AllocationCounterSeries{RunnerIncarnation: scope.RunnerIncarnation, Points: points[:limit]}
	out, err := SummarizeObservedAllocationWindow(scope, series)
	if err != nil || out.Samples != limit || out.CPU == nil || out.RAM == nil || !out.Partial {
		t.Fatalf("valid series at protocol point limit refused or incorrectly classified: %v", err)
	}
	series.Points = points
	if got, err := SummarizeObservedAllocationWindow(scope, series); !errors.Is(err, ErrAllocationWindow) || got != (ObservedAllocationUsage{}) {
		t.Fatal("otherwise valid series over protocol point limit was not withheld")
	}
}
