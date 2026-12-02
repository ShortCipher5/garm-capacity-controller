//go:build linux

package jobcounters

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
)

func provisionalPoint(t time.Time, cpu uint64) Point {
	return Point{Before: t, After: t.Add(time.Millisecond), CgroupDev: 7, CgroupIno: 41, CPUNanos: &cpu}
}

func TestProvisionalRingIsBoundedAndSnapshotsDetached(t *testing.T) {
	var r provisionalRing
	base := time.Now().UTC()
	if _, err := r.snapshot(); !errors.Is(err, ErrProvisional) {
		t.Fatal("empty snapshot")
	}
	for i := 0; i < provisionalCapacity*3+7; i++ {
		if err := r.append(provisionalPoint(base.Add(time.Duration(i)*provisionalCadence), uint64(i))); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if _, err := r.snapshot(); !errors.Is(err, ErrProvisional) {
				t.Fatal("single observation masqueraded as a series")
			}
		}
	}
	s, err := r.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !s.Truncated || len(s.Points) != provisionalCapacity {
		t.Fatal("missing cap/eviction")
	}
	for i, p := range s.Points {
		if *p.CPUNanos != uint64(2*provisionalCapacity+7+i) || p.MemoryBytes != nil {
			t.Fatal("points reordered, zero substituted or wrong eviction")
		}
	}
	*s.Points[0].CPUNanos = 0
	next, _ := r.snapshot()
	if *next.Points[0].CPUNanos == 0 {
		t.Fatal("returned mutable ring storage")
	}
}

func TestProvisionalRejectsMixedOrInterruptedSeries(t *testing.T) {
	base := time.Now().UTC()
	for name, mut := range map[string]func(*Point){
		"new directory":  func(p *Point) { p.CgroupIno++ },
		"new filesystem": func(p *Point) { p.CgroupDev++ },
		"read gap":       func(p *Point) { p.Before = p.Before.Add(cihealth.MaxJobResourceGap); p.After = p.Before },
		"reversed read":  func(p *Point) { p.After = p.Before.Add(-time.Second) },
		"overlap":        func(p *Point) { p.Before = base },
		"reset counter":  func(p *Point) { *p.CPUNanos = 1 },
		"no accounting":  func(p *Point) { p.CPUNanos = nil },
		"foreign device": func(p *Point) { p.Device = "8:0" },
	} {
		t.Run(name, func(t *testing.T) {
			var r provisionalRing
			if err := r.append(provisionalPoint(base, 20)); err != nil {
				t.Fatal(err)
			}
			p := provisionalPoint(base.Add(provisionalCadence), 25)
			mut(&p)
			if err := r.append(p); !errors.Is(err, ErrProvisional) {
				t.Fatalf("accepted: %v", p)
			}
		})
	}
	var r provisionalRing
	_ = r.append(provisionalPoint(base, 20))
	p := provisionalPoint(base.Add(provisionalCadence), 25)
	p.MemoryBytes = p.CPUNanos
	p.CPUNanos = nil
	if err := r.append(p); err != nil {
		t.Fatal("missing CPU is valid as missing", err)
	}
	if err := r.append(provisionalPoint(base.Add(2*provisionalCadence), 10)); !errors.Is(err, ErrProvisional) {
		t.Fatal("lost high-water at missing CPU sample")
	}
}

func TestProvisionalNoPublicUnobservedCapability(t *testing.T) {
	var id nativecapsule.CounterIdentity
	if _, err := OpenProvisional(context.Background(), id); !errors.Is(err, ErrProvisional) {
		t.Fatal(err)
	}
	if _, err := OpenProvisional(nil, id); !errors.Is(err, ErrProvisional) {
		t.Fatal(err)
	}
	if _, err := new(Provisional).Seal(id); !errors.Is(err, ErrProvisional) {
		t.Fatal(err)
	}
}

func TestProvisionalOwnerLifecycle(t *testing.T) {
	var id nativecapsule.CounterIdentity
	for _, mode := range []string{"before-first", "replacement-during-read", "after-samples", "canceled", "seal", "stale"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var live atomic.Bool
			live.Store(mode != "before-first")
			var released atomic.Int32
			base := time.Now().UTC().Add(-time.Minute)
			if mode == "stale" {
				base = base.Add(-cihealth.MaxJobResourceGap)
			}
			reads := 0
			p, err := startProvisional(ctx, id, live.Load, func(context.Context) (Point, error) {
				reads++
				if mode == "replacement-during-read" && reads == 2 {
					live.Store(false)
				}
				return provisionalPoint(base.Add(time.Duration(reads)*time.Second), uint64(reads)), nil
			}, func() error { released.Add(1); return nil }, time.Hour)
			if mode == "before-first" {
				if p != nil || !errors.Is(err, ErrProvisional) || reads != 0 || released.Load() != 1 {
					t.Fatalf("opened stale original: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			switch mode {
			case "replacement-during-read":
				if err := p.sample(); !errors.Is(err, ErrProvisional) {
					t.Fatal(err)
				}
				live.Store(true) // replacement appearing alive cannot resume revoked custody.
			case "canceled":
				cancel()
			case "seal":
				s, err := p.Seal(id)
				if err != nil || len(s.Points) != 2 || s.Truncated {
					t.Fatal("seal did not take final point", s, err)
				}
				if _, err = p.Seal(id); !errors.Is(err, ErrProvisional) {
					t.Fatal("seal reusable")
				}
			case "after-samples", "stale":
				if err := p.sample(); err != nil {
					t.Fatal(err)
				}
				if mode == "after-samples" {
					if _, err := p.Snapshot(id); err != nil {
						t.Fatal(err)
					}
					live.Store(false)
				}
			}
			if s, err := p.Snapshot(id); !errors.Is(err, ErrProvisional) || len(s.Points) > 0 {
				t.Fatalf("leaked points after %s: %v %v", mode, s, err)
			}
			if s, err := p.Seal(id); !errors.Is(err, ErrProvisional) || len(s.Points) > 0 {
				t.Fatal("sealed failed stream")
			}
			p.Close()
			p.Close()
			if released.Load() != 1 {
				t.Fatal("fd release not exactly once", released.Load())
			}
		})
	}
}

func TestProvisionalTicksAndStopsOnReadFailure(t *testing.T) {
	var reads, closed atomic.Int32
	p, err := startProvisional(context.Background(), nativecapsule.CounterIdentity{}, func() bool { return true }, func(context.Context) (Point, error) {
		if reads.Add(1) == 2 {
			return Point{}, errors.New("read failed")
		}
		return provisionalPoint(time.Now().Add(-time.Second), 0), nil
	}, func() error { closed.Add(1); return nil }, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	select {
	case <-p.done:
	case <-time.After(time.Second * 5):
		t.Fatal("cadence did not stop after failed read")
	}
	if reads.Load() != 2 || closed.Load() != 1 {
		t.Fatal(reads.Load(), closed.Load())
	}
}
