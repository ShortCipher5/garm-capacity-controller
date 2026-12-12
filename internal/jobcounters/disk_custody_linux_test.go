//go:build linux

package jobcounters

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestProducerDiskCustodyCaptureAndWindow(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	stubEpoch(t, "boot-disk", 42)
	oldConfirmer, oldAlive, oldCapture := cgroupConfirmer, cgroupAliveChecker, pointCapturer
	cgroupConfirmer = func(*os.File, int) (uint64, uint64, error) { return 11, 22, nil }
	cgroupAliveChecker = func(*os.File, uint64, uint64) bool { return true }
	read, write, cpu := uint64(100), uint64(200), uint64(1_000_000_000)
	used := uint64(8192)
	pointCapturer = func(_ context.Context, _ *os.File, device string) (Point, error) {
		now := time.Now().UTC()
		if device != "7:9" {
			t.Fatalf("unexpected device %q", device)
		}
		read += 50
		write += 25
		cpu += 1_000_000_000
		return Point{Before: now, After: now, CgroupDev: 11, CgroupIno: 22, Device: device,
			CPUNanos: &cpu, DiskReadBytes: &read, DiskWriteBytes: &write}, nil
	}
	t.Cleanup(func() { cgroupConfirmer, cgroupAliveChecker, pointCapturer = oldConfirmer, oldAlive, oldCapture })

	d := producerDossier(t, dir, os.Getpid(), "boot-disk", 42)
	d.Disk = &DiskCustody{Device: "7:9", UsedBytes: func() (uint64, bool) { used += 1024; return used, true }}
	p, err := Open(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	if !p.DiskQualified() {
		t.Fatal("expected disk-qualified producer")
	}
	start := time.Now().UTC()
	if err := p.Sample(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := p.Sample(t.Context()); err != nil {
		t.Fatal(err)
	}
	end := time.Now().UTC()
	stop := end
	execution := cihealth.StockJobExecutionObservation{
		Job: producerJob, RunnerAgentID: p.agent, State: cihealth.StockJobObservedEnded,
		StartedAt: start, EndedAt: end, ObservedAt: end,
	}
	if err := p.Close(execution, &stop); err != nil {
		t.Fatal(err)
	}
	w, ok := p.ExactWindow()
	if !ok || w.Count != 2 {
		t.Fatalf("exact window unavailable: %v", ok)
	}
	for i := range w.Count {
		s, _, err := w.Read(t.Context(), i)
		if err != nil || !s.DiskReadBytes.Known || !s.DiskWriteBytes.Known || !s.DiskUsedBytes.Known || s.DiskUsedBytes.Value != uint64(10240+i*1024) {
			t.Fatalf("disk sample %d lost: %+v, %v", i, s, err)
		}
	}
}

func TestProducerRefusesInvalidDiskCustody(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	stubEpoch(t, "boot-disk", 42)
	oldConfirmer, oldAlive := cgroupConfirmer, cgroupAliveChecker
	cgroupConfirmer = func(*os.File, int) (uint64, uint64, error) { return 11, 22, nil }
	cgroupAliveChecker = func(*os.File, uint64, uint64) bool { return true }
	t.Cleanup(func() { cgroupConfirmer, cgroupAliveChecker = oldConfirmer, oldAlive })

	for name, disk := range map[string]*DiskCustody{
		"bad device":      {Device: "sda1", UsedBytes: func() (uint64, bool) { return 1, true }},
		"missing reader":  {Device: "7:9"},
		"reader no proof": {Device: "7:9", UsedBytes: func() (uint64, bool) { return 0, false }},
		"orphan reader":   {UsedBytes: func() (uint64, bool) { return 1, true }},
	} {
		t.Run(name, func(t *testing.T) {
			d := producerDossier(t, dir, os.Getpid(), "boot-disk", 42)
			d.Disk = disk
			if _, err := Open(t.Context(), d); err == nil {
				t.Fatal("invalid disk custody accepted")
			}
		})
	}
}

func TestProvisionalRingDiskMonotonicityAndDeviceBinding(t *testing.T) {
	key := provisionalKernelKey{bootID: [16]byte{1}, initPID: 10, startTicks: 5, cgroupDev: 11, cgroupIno: 22, device: "7:9"}
	base := time.Now()
	mk := func(offset time.Duration, r, w, used uint64) provisionalRingPoint {
		before := base.Add(offset)
		after := before.Add(time.Millisecond)
		return provisionalRingPoint{
			point:       Point{Before: before.UTC(), After: after.UTC(), CgroupDev: 11, CgroupIno: 22, Device: "7:9", DiskReadBytes: &r, DiskWriteBytes: &w, DiskUsedBytes: &used},
			localBefore: before, localAfter: after,
		}
	}
	var ring provisionalPointRing
	if err := ring.append(key, mk(0, 100, 200, 1000)); err != nil {
		t.Fatal(err)
	}
	if err := ring.append(key, mk(time.Second, 99, 250, 1100)); err == nil {
		t.Fatal("disk read reset accepted")
	}
	var unbound provisionalPointRing
	if err := unbound.append(provisionalKernelKey{bootID: [16]byte{1}, initPID: 10, startTicks: 5, cgroupDev: 11, cgroupIno: 22}, mk(0, 100, 200, 1000)); err == nil {
		t.Fatal("disk point accepted without a bound device")
	}
}
