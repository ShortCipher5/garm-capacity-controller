//go:build linux

package cihealthsource

import (
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestCompletedCollectorAcceptsLongNativeSeriesWithoutPromotingMissingEdges(t *testing.T) {
	f := newCounterFixture()
	start := f.reg.execution.StartedAt
	end := start.Add(cihealth.MaxJobResourceWindow - time.Minute)
	f.reg.execution.EndedAt = end
	f.reg.execution.ObservedAt = end.Add(2 * time.Second)
	f.reg.row.ObservedAt = end.Add(time.Second)
	f.w.origin.Row = f.reg.row
	f.w.execution = f.reg.execution
	f.w.closing.ObservedAt = end
	f.now = end.Add(3 * time.Second)
	f.points = f.points[:0]
	f.epochs = f.epochs[:0]
	f.matrix.Sources[len(f.matrix.Sources)-1].Proves = []cihealth.AttributionFact{
		cihealth.FactProviderOriginJoin, cihealth.FactProcessEpoch, cihealth.FactExclusiveJobWindow,
		cihealth.FactCPUCounters, cihealth.FactRAMCounters,
	}
	latest := end.Sub(start) - cihealth.NativeOwnerCounterCadence
	for offset := cihealth.NativeOwnerCounterCadence; offset <= latest; offset += cihealth.NativeOwnerCounterCadence {
		f.points = append(f.points, cihealth.JobResourceSample{
			Job: f.w.initial.Job, RunnerIncarnation: f.w.initial.RunnerIncarnation, At: start.Add(offset),
			CPUTimeNanos: cihealth.ResourceValue{Known: true, Value: uint64(offset)}, RAMBytes: cihealth.ResourceValue{Known: true, Value: 128},
		})
		f.epochs = append(f.epochs, f.w.initial.Runtime)
	}
	f.w.count = len(f.points)
	if reason := f.collect(t.Context()); reason != cihealth.UsageOmissionNone || f.commits != 1 || f.reads != f.w.count || f.w.count < 2800 {
		t.Fatalf("long synthetic collection rejected or clipped: %q, %d/%d", reason, f.reads, f.w.count)
	}
	measured := f.result.Measured
	if f.result.State != cihealth.VerifiedUsagePartial || measured == nil || measured.CPU == nil || measured.RAM == nil ||
		measured.CPU.Complete || measured.RAM.Complete || measured.Samples != f.w.count {
		t.Fatalf("missing edges were mislabeled as complete: %+v", f.result)
	}
}
