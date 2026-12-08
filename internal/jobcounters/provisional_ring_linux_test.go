//go:build linux

package jobcounters

import (
	"errors"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func provisionalRingFixture(at time.Time, cpu, ram uint64) (provisionalKernelKey, provisionalRingPoint) {
	key := provisionalKernelKey{bootID: [16]byte{1}, initPID: 31, startTicks: 12, cgroupDev: 7, cgroupIno: 41}
	end := at.Add(time.Millisecond)
	point := Point{Before: at.UTC(), After: end.UTC(), CgroupDev: key.cgroupDev,
		CgroupIno: key.cgroupIno, CPUNanos: &cpu, MemoryBytes: &ram}
	return key, provisionalRingPoint{point: point, localBefore: at, localAfter: end}
}

func TestProvisionalPointRingBoundsAndDetachedInputOutput(t *testing.T) {
	var r provisionalPointRing
	base := time.Now()
	for i := 0; i < provisionalRingCapacity*3+7; i++ {
		key, p := provisionalRingFixture(base.Add(time.Duration(i)*30*time.Second), uint64(i), 0)
		if err := r.append(key, p); err != nil {
			t.Fatal(err)
		}
		*p.point.CPUNanos = 0
		*p.point.MemoryBytes = 17
		if i == 0 {
			if _, err := r.snapshot(key); !errors.Is(err, errProvisionalRing) {
				t.Fatal("single point became a series")
			}
		}
	}
	key, _ := provisionalRingFixture(base, 0, 0)
	s, err := r.snapshot(key)
	if err != nil || !s.truncated || len(s.points) != provisionalRingCapacity {
		t.Fatal("snapshot did not retain bounded ordered suffix", err)
	}
	for i, p := range s.points {
		want := uint64(2*provisionalRingCapacity + 7 + i)
		if *p.point.CPUNanos != want || p.point.MemoryBytes == nil || *p.point.MemoryBytes != 0 {
			t.Fatal("points reordered, changed, or zero discarded")
		}
	}
	*s.points[0].point.CPUNanos = 0
	*s.points[0].point.MemoryBytes = 9
	updated, err := r.snapshot(key)
	if err != nil || *updated.points[0].point.CPUNanos == 0 || *updated.points[0].point.MemoryBytes != 0 {
		t.Fatal("snapshot shared mutable counter storage", err)
	}
	other := key
	other.bootID[1] = 1
	if got, err := r.snapshot(other); !errors.Is(err, errProvisionalRing) || got.points != nil {
		t.Fatal("observations escaped their original epoch")
	}
}

func TestProvisionalPointRingLatchesEpochGapAndReset(t *testing.T) {
	for name, change := range map[string]func(*provisionalKernelKey, *provisionalRingPoint){
		"boot replacement":       func(k *provisionalKernelKey, _ *provisionalRingPoint) { k.bootID[1] = 1 },
		"pid replacement":        func(k *provisionalKernelKey, _ *provisionalRingPoint) { k.initPID++ },
		"epoch replacement":      func(k *provisionalKernelKey, _ *provisionalRingPoint) { k.startTicks++ },
		"directory replacement":  func(k *provisionalKernelKey, p *provisionalRingPoint) { k.cgroupIno++; p.point.CgroupIno++ },
		"wrong point filesystem": func(_ *provisionalKernelKey, p *provisionalRingPoint) { p.point.CgroupDev++ },
		"local gap not disguised by wall": func(_ *provisionalKernelKey, p *provisionalRingPoint) {
			p.localBefore = p.localBefore.Add(cihealth.MaxJobResourceGap)
			p.localAfter = p.localAfter.Add(cihealth.MaxJobResourceGap)
		},
		"comparison without monotonic": func(_ *provisionalKernelKey, p *provisionalRingPoint) { p.localBefore = p.localBefore.UTC() },
		"reversed local endpoints":     func(_ *provisionalKernelKey, p *provisionalRingPoint) { p.localAfter = p.localBefore.Add(-time.Second) },
		"overlap": func(_ *provisionalKernelKey, p *provisionalRingPoint) {
			p.localBefore = p.localBefore.Add(-31 * time.Second)
		},
		"counter reset": func(_ *provisionalKernelKey, p *provisionalRingPoint) { *p.point.CPUNanos = 1 },
		"no accounting": func(_ *provisionalKernelKey, p *provisionalRingPoint) {
			p.point.CPUNanos, p.point.MemoryBytes = nil, nil
		},
		"foreign disk": func(_ *provisionalKernelKey, p *provisionalRingPoint) { p.point.Device = "8:0" },
	} {
		t.Run(name, func(t *testing.T) {
			var r provisionalPointRing
			base := time.Now()
			key, first := provisionalRingFixture(base, 20, 0)
			_, second := provisionalRingFixture(base.Add(30*time.Second), 22, 0)
			if r.append(key, first) != nil || r.append(key, second) != nil {
				t.Fatal("fixture could not establish continuous prefix")
			}
			nextKey, p := provisionalRingFixture(base.Add(time.Minute), 25, 0)
			change(&nextKey, &p)
			if err := r.append(nextKey, p); !errors.Is(err, errProvisionalRing) {
				t.Fatal("accepted discontinuous or mixed input")
			}
			if got, err := r.snapshot(key); !errors.Is(err, errProvisionalRing) || got.points != nil {
				t.Fatal("poisoned series yielded the previous points")
			}
			_, fresh := provisionalRingFixture(base.Add(90*time.Second), 26, 0)
			if err := r.append(key, fresh); !errors.Is(err, errProvisionalRing) {
				t.Fatal("poisoned ring silently restarted")
			}
		})
	}
}

func TestProvisionalPointRingPreservesMissingAndDetectsHiddenReset(t *testing.T) {
	var r provisionalPointRing
	base := time.Now()
	key, first := provisionalRingFixture(base, 20, 0)
	_, second := provisionalRingFixture(base.Add(30*time.Second), 0, 0)
	second.point.CPUNanos = nil
	if r.append(key, first) != nil || r.append(key, second) != nil {
		t.Fatal("missing CPU should not invalidate an independent memory point")
	}
	s, err := r.snapshot(key)
	if err != nil || s.points[1].point.CPUNanos != nil || *s.points[1].point.MemoryBytes != 0 {
		t.Fatal("missing and measured zero must remain distinct", err)
	}
	_, reset := provisionalRingFixture(base.Add(time.Minute), 10, 0)
	if err := r.append(key, reset); !errors.Is(err, errProvisionalRing) {
		t.Fatal("missing CPU point erased the previous counter high-water")
	}
}
