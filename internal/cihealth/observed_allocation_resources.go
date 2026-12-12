package cihealth

import (
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/neutralcapture/contract"
)

// DedicatedAllocationMetric distinguishes an allocation observation from
// job/worker resource attribution. It includes protected init, runner
// listener, worker and all other processes in the measured allocation.
const DedicatedAllocationMetric = "dedicated_runner_allocation_including_runner_overhead"

var ErrAllocationWindow = errors.New("dedicated allocation observation unavailable")

// AllocationCounterPoint is an owner's bounded read of one held cgroup. A
// read took place within [Before, After]; neither time is a GitHub event.
type AllocationCounterPoint struct {
	Before, After             time.Time
	Device, Inode             uint64
	CPUTimeNanos, MemoryBytes ResourceValue
	DiskReadBytes             ResourceValue `json:",omitempty"`
	DiskWriteBytes            ResourceValue `json:",omitempty"`
	DiskUsedBytes             ResourceValue `json:",omitempty"`
	DiskAvailableBytes        ResourceValue `json:",omitempty"`
	ThrottledNanos            ResourceValue `json:",omitempty"`
	OOMKills                  ResourceValue `json:",omitempty"`
}

type AllocationCounterSeries struct {
	// Independently bound capture incarnation, not a mutable runner name.
	// Equality with the scope is checked but cannot mint an owner proof.
	RunnerIncarnation string
	Points            []AllocationCounterPoint // oldest first
	Truncated         bool                     // sampler evicted earlier observations
}

// ObservedAllocationUsage is advisory measured-allocation data, not
// VerifiedJobUsageRecord, a decision, or a worker-only metric. Time coverage
// follows eligible sample completion timestamps. The bracket width records
// their timing uncertainty. Unobserved edges remain unmeasured.
type ObservedAllocationUsage struct {
	Semantics      string
	Job            JobKey
	Window         time.Duration
	Scope          JobResourceScope
	Partial        bool
	Samples        int
	Sampling       ResourceSamplingCoverage
	MaxReadBracket time.Duration
	CPU            *JobCPURates
	RAM            *ResourceGaugeSummary
	RAMMean        *JobRAMAverage
	DiskSupported  bool
	DiskRead       *JobResourceCounterDelta
	DiskWrite      *JobResourceCounterDelta
	DiskUsed       *ResourceGaugeSummary
	RiskKnown      bool
	Risks          JobSizingRisk
}

// SummarizeObservedAllocationWindow reduces CPU/RAM for the dedicated runner
// allocation during an independently authenticated, completed job window.
// It cannot authenticate its arguments or establish job exclusivity. Before
// use the owner must positively join the exact source/runner/guest identity,
// single-use protected launch, retained capture and exact job start/end.
// Directory runner history supplies that join from its retained START and exact assignment. Never use this function as
// a fallback publisher, autoscaling input, or source of authority to write or
// retire an allocation.
func SummarizeObservedAllocationWindow(scope JobResourceScope, series AllocationCounterSeries) (ObservedAllocationUsage, error) {
	fail := func() (ObservedAllocationUsage, error) { return ObservedAllocationUsage{}, ErrAllocationWindow }
	if !stockJobDigest(series.RunnerIncarnation) || series.RunnerIncarnation != scope.RunnerIncarnation ||
		series.Truncated || len(series.Points) < 2 || len(series.Points) > contract.MaxAllocationWindowPoints {
		return fail()
	}
	start, end, asOf := scope.StartedAt.UTC(), scope.EndAt.UTC(), scope.AsOf.UTC()
	if !validTime(start) || !validTime(end) || !validTime(asOf) || !end.After(start) ||
		end.After(asOf) || end.Sub(start) > MaxJobResourceWindow || scope.MaxGap <= 0 || scope.MaxGap > MaxJobResourceGap {
		return fail()
	}
	first := series.Points[0]
	samples := make([]JobResourceSample, 0, len(series.Points))
	var maxBracket time.Duration
	var lastCPU, lastDiskRead, lastDiskWrite, lastThrottled, lastOOM ResourceValue
	diskSupported := false
	riskKnown := true
	var risks JobSizingRisk
	var baseline AllocationCounterPoint
	var prev AllocationCounterPoint
	for i, p := range series.Points {
		before, after := p.Before.UTC(), p.After.UTC()
		if !validTime(before) || !validTime(after) || after.Before(before) || after.After(asOf) ||
			after.Sub(before) > scope.MaxGap || p.Inode == 0 || p.Inode != first.Inode || p.Device != first.Device ||
			!validResourceValue(p.CPUTimeNanos) || !validResourceValue(p.MemoryBytes) ||
			!validResourceValue(p.DiskReadBytes) || !validResourceValue(p.DiskWriteBytes) || !validResourceValue(p.DiskUsedBytes) ||
			!validResourceValue(p.DiskAvailableBytes) || !validResourceValue(p.ThrottledNanos) || !validResourceValue(p.OOMKills) ||
			!p.CPUTimeNanos.Known && !p.MemoryBytes.Known && !p.DiskReadBytes.Known && !p.DiskWriteBytes.Known && !p.DiskUsedBytes.Known ||
			i > 0 && (before.Before(prev.After) || !after.After(prev.After) || after.Sub(prev.Before) > scope.MaxGap) {
			return fail()
		}
		if p.CPUTimeNanos.Known {
			if lastCPU.Known && p.CPUTimeNanos.Value < lastCPU.Value {
				return fail()
			}
			lastCPU = p.CPUTimeNanos
		}
		for _, pair := range [...][2]ResourceValue{
			{lastDiskRead, p.DiskReadBytes}, {lastDiskWrite, p.DiskWriteBytes},
			{lastThrottled, p.ThrottledNanos}, {lastOOM, p.OOMKills},
		} {
			if pair[0].Known && pair[1].Known && pair[1].Value < pair[0].Value {
				return fail()
			}
		}
		if p.DiskReadBytes.Known {
			lastDiskRead = p.DiskReadBytes
		}
		if p.DiskWriteBytes.Known {
			lastDiskWrite = p.DiskWriteBytes
		}
		if p.ThrottledNanos.Known {
			lastThrottled = p.ThrottledNanos
		}
		if p.OOMKills.Known {
			lastOOM = p.OOMKills
		}
		prev = p
		// Straddling either authenticated endpoint is not a basis for any
		// numerical extrapolation, even if the CPU counter is monotonic.
		if before.Before(start) || after.After(end) {
			continue
		}
		diskSupported = diskSupported || p.DiskReadBytes.Known || p.DiskWriteBytes.Known || p.DiskUsedBytes.Known
		if !p.ThrottledNanos.Known || !p.OOMKills.Known || !p.DiskAvailableBytes.Known {
			riskKnown = false
		}
		// Cumulative counters include runner boot. Only increases between
		// fully bracketed readings belong to this job's observed interval.
		// Missing initial counters prevent a clean risk assessment. Later
		// readings can still prove an increase within the job.
		if !baseline.ThrottledNanos.Known {
			baseline.ThrottledNanos = p.ThrottledNanos
		}
		if !baseline.OOMKills.Known {
			baseline.OOMKills = p.OOMKills
		}
		if baseline.ThrottledNanos.Known && p.ThrottledNanos.Known && p.ThrottledNanos.Value > baseline.ThrottledNanos.Value {
			risks |= JobSizingThrottled
		}
		if baseline.OOMKills.Known && p.OOMKills.Known && p.OOMKills.Value > baseline.OOMKills.Value {
			risks |= JobSizingOOM
		}
		if p.DiskAvailableBytes.Known && p.DiskAvailableBytes.Value == 0 {
			risks |= JobSizingDiskFull
		}
		maxBracket = max(maxBracket, after.Sub(before))
		samples = append(samples, JobResourceSample{
			Job: scope.Job, RunnerIncarnation: scope.RunnerIncarnation, At: after,
			CPUTimeNanos: p.CPUTimeNanos, RAMBytes: p.MemoryBytes,
			DiskReadBytes: p.DiskReadBytes, DiskWriteBytes: p.DiskWriteBytes, DiskUsedBytes: p.DiskUsedBytes,
		})
	}
	if len(samples) < 2 {
		return fail()
	}
	reduced, err := SummarizeJobResources(scope, samples)
	if err != nil || reduced.CPU == nil && reduced.RAM == nil && reduced.DiskRead == nil && reduced.DiskWrite == nil && reduced.DiskUsed == nil {
		return fail()
	}
	// Complete coverage in the timing reducer means nominal sample
	// completions meet both edges. If a read has a nonzero bracket, do
	// not expose that as exact continuous coverage.
	if maxBracket != 0 {
		if reduced.CPU != nil {
			reduced.CPU.Coverage.Complete = false
		}
		if reduced.RAMMean != nil {
			reduced.RAMMean.Coverage.Complete = false
		}
		if reduced.DiskRead != nil {
			reduced.DiskRead.Coverage.Complete = false
		}
		if reduced.DiskWrite != nil {
			reduced.DiskWrite.Coverage.Complete = false
		}
	}
	return ObservedAllocationUsage{
		Semantics: DedicatedAllocationMetric, Job: scope.Job, Window: reduced.Window, Scope: scope, Samples: reduced.Samples,
		Partial:  reduced.CPU == nil || !reduced.CPU.Coverage.Complete || reduced.RAMMean == nil || !reduced.RAMMean.Coverage.Complete,
		Sampling: reduced.Sampling, MaxReadBracket: maxBracket,
		CPU: reduced.CPU, RAM: reduced.RAM, RAMMean: reduced.RAMMean,
		DiskSupported: diskSupported, DiskRead: reduced.DiskRead, DiskWrite: reduced.DiskWrite, DiskUsed: reduced.DiskUsed,
		RiskKnown: riskKnown, Risks: risks,
	}, nil
}

// JobResourceSummary returns the reduced window facts for comparable-cohort
// review. It carries no additional attribution authority.
func (u ObservedAllocationUsage) JobResourceSummary() JobResourceSummary {
	return JobResourceSummary{
		Scope: u.Scope, Window: u.Window, Samples: u.Samples, Sampling: u.Sampling,
		CPU: u.CPU, RAM: u.RAM, RAMMean: u.RAMMean,
		DiskRead: u.DiskRead, DiskWrite: u.DiskWrite, DiskUsed: u.DiskUsed,
	}
}

// MeasuredAllocationWire keeps the dedicated runner cgroup semantics distinct
// from isolated job-process usage. Disk appears only when bound to the same
// original allocation; unsupported or unmeasured disk stays explicitly absent.
func (u ObservedAllocationUsage) MeasuredAllocationWire() *MeasuredWire {
	if u.Semantics != DedicatedAllocationMetric || u.CPU == nil && u.RAM == nil && u.DiskRead == nil && u.DiskWrite == nil && u.DiskUsed == nil {
		return nil
	}
	summary := &JobResourceSummary{
		Scope: u.Scope, Samples: u.Samples, Window: u.Window, CPU: u.CPU, RAM: u.RAM, RAMMean: u.RAMMean,
		DiskRead: u.DiskRead, DiskWrite: u.DiskWrite, DiskUsed: u.DiskUsed,
	}
	m := wireMeasuredCPURAM(summary)
	m.Disk = wireDiskSummary(summary, u.Scope.AsOf, u.DiskSupported, false)
	return m
}
