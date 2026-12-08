//go:build linux

package jobcounters

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestOwnerProvisionalWindowAndFailureLatching(t *testing.T) {
	const boot = "11111111-2222-4333-8444-555555555555"
	const ticks uint64 = 424242

	t.Run("valid opening bracket, in-window measured zero, excludes straddling and post-end points", func(t *testing.T) {
		alive := &atomic.Bool{}
		alive.Store(true)
		stubEpoch(t, boot, ticks)
		stubHostCgroup(t, 7, 99, alive)
		w := newStubHeldWorkload(t, boot, ticks)

		now := time.Now().UTC().Truncate(time.Millisecond)
		startedAt := now.Add(-6 * time.Second)
		endedAt := now.Add(-1 * time.Second)

		samples := []Point{
			// Pre-start opening observation.
			{Before: startedAt.Add(-2 * time.Second), After: startedAt.Add(-time.Second), CgroupDev: 7, CgroupIno: 99, CPUNanos: u64(0), MemoryBytes: u64(0)},
			// Straddling start: must be dropped.
			{Before: startedAt.Add(-200 * time.Millisecond), After: startedAt.Add(200 * time.Millisecond), CgroupDev: 7, CgroupIno: 99, CPUNanos: u64(0), MemoryBytes: u64(0)},
			// In-window measured zero.
			{Before: startedAt.Add(500 * time.Millisecond), After: startedAt.Add(600 * time.Millisecond), CgroupDev: 7, CgroupIno: 99, CPUNanos: u64(0), MemoryBytes: u64(0)},
			// In-window measured non-zero.
			{Before: endedAt.Add(-500 * time.Millisecond), After: endedAt.Add(-100 * time.Millisecond), CgroupDev: 7, CgroupIno: 99, CPUNanos: u64(2e9), MemoryBytes: u64(64 << 20)},
			// Post-end sample: must be excluded from window.
			{Before: endedAt.Add(100 * time.Millisecond), After: endedAt.Add(200 * time.Millisecond), CgroupDev: 7, CgroupIno: 99, CPUNanos: u64(3e9), MemoryBytes: u64(80 << 20)},
		}
		idx := 0
		stubPointCapturer(t, func(context.Context, *os.File, string) (Point, error) {
			p := samples[idx]
			idx++
			return p, nil
		})

		prov, err := OpenOwnerProvisional(t.Context(), w)
		if err != nil {
			t.Fatalf("OpenOwnerProvisional failed: %v", err)
		}
		defer prov.Close()
		for range samples {
			if err := prov.Sample(t.Context()); err != nil {
				t.Fatalf("Sample failed: %v", err)
			}
		}

		win, err := prov.SnapshotWindow(t.Context(), startedAt, endedAt)
		if err != nil {
			t.Fatalf("SnapshotWindow failed: %v", err)
		}
		if !win.OpeningObservedAt.Equal(startedAt.Add(-time.Second)) || len(win.Points) != 2 {
			t.Fatalf("unexpected window: open=%v points=%d", win.OpeningObservedAt, len(win.Points))
		}
		if win.Points[0].CPUNanos == nil || *win.Points[0].CPUNanos != 0 || win.Points[0].MemoryBytes == nil || *win.Points[0].MemoryBytes != 0 {
			t.Fatalf("measured zero lost in OwnerCounterWindow: %+v", win.Points[0])
		}
		if win.Points[1].CPUNanos == nil || *win.Points[1].CPUNanos != 2e9 {
			t.Fatalf("second in-window point mismatch: %+v", win.Points[1])
		}

		// Close must close the held duplicated descriptor.
		if err := prov.Close(); err != nil {
			t.Fatal(err)
		}
		if _, statErr := w.openedFile.Stat(); statErr == nil {
			t.Fatal("Close did not close duplicated workload descriptor")
		}
		if prov.Current() {
			t.Fatal("closed OwnerProvisional reported current")
		}
	})

	t.Run("counter reset revokes and closes held descriptor immediately", func(t *testing.T) {
		alive := &atomic.Bool{}
		alive.Store(true)
		stubEpoch(t, boot, ticks)
		stubHostCgroup(t, 7, 99, alive)
		w := newStubHeldWorkload(t, boot, ticks)

		base := time.Now().UTC().Add(-2 * time.Second)
		seq := 0
		stubPointCapturer(t, func(context.Context, *os.File, string) (Point, error) {
			seq++
			at := base.Add(time.Duration(seq) * 100 * time.Millisecond)
			cpu := uint64(500)
			if seq == 2 {
				cpu = 400 // reset
			}
			return Point{Before: at, After: at.Add(time.Millisecond), CgroupDev: 7, CgroupIno: 99, CPUNanos: u64(cpu), MemoryBytes: u64(1024)}, nil
		})

		prov, err := OpenOwnerProvisional(t.Context(), w)
		if err != nil {
			t.Fatal(err)
		}
		if err := prov.Sample(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := prov.Sample(t.Context()); !errors.Is(err, ErrProducer) {
			t.Fatalf("counter reset accepted: %v", err)
		}
		if prov.Current() {
			t.Fatal("revoked OwnerProvisional still current")
		}
		if _, statErr := w.openedFile.Stat(); statErr == nil {
			t.Fatal("revoked OwnerProvisional leaked workload descriptor")
		}
	})

	t.Run("closing outside completion cadence refused", func(t *testing.T) {
		alive := &atomic.Bool{}
		alive.Store(true)
		stubEpoch(t, boot, ticks)
		stubHostCgroup(t, 7, 99, alive)
		w := newStubHeldWorkload(t, boot, ticks)

		endedAt := time.Now().UTC().Add(-cihealth.MaxJobResourceGap - 5*time.Second)
		startedAt := endedAt.Add(-5 * time.Second)
		stubPointCapturer(t, func(context.Context, *os.File, string) (Point, error) {
			return Point{Before: startedAt.Add(-time.Second), After: startedAt.Add(-500 * time.Millisecond), CgroupDev: 7, CgroupIno: 99, CPUNanos: u64(0), MemoryBytes: u64(0)}, nil
		})
		prov, err := OpenOwnerProvisional(t.Context(), w)
		if err != nil {
			t.Fatal(err)
		}
		defer prov.Close()
		if err := prov.Sample(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := prov.SnapshotWindow(t.Context(), startedAt, endedAt); !errors.Is(err, ErrProducer) {
			t.Fatalf("stale closing window accepted: %v", err)
		}
	})
}
