package observerview

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostpressurehistory"
)

func TestActiveHistoryLookupBracketsExactEnrollmentWithoutSampling(t *testing.T) {
	opt, review, approve := pressureProjectionReview(t)
	history, err := hostpressurehistory.New(1, 120)
	if err != nil {
		t.Fatal(err)
	}
	sampleCalls := 0
	sampler := pressureProjectionSampler(func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
		sampleCalls++
		n := uint64(42)
		return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{Observer: opt.Observer, ObservedAt: time.Now(),
			Value: hosthealth.HostPressureWireV1{BootID: opt.Observer.BootID, MemoryAvailableBytes: &n}}, nil
	})
	defaultSource, err := NewEnrolledPressureProjection(opt, review, sampler)
	if err != nil {
		t.Fatal(err)
	}
	if defaultSource.ActiveHistoryLookup() != nil {
		t.Fatal("default source published a lookup")
	}
	roster := PressureHistoryRoster(func(context.Context, string) (enrolledmonitoring.Enrollment, uint64, error) {
		return opt.Enrollment, 7, nil
	})
	source, err := NewEnrolledPressureProjectionWithHistory(opt, review, sampler, history,
		func(ctx context.Context, host string) (enrolledmonitoring.Enrollment, uint64, error) {
			return roster(ctx, host)
		}, 7)
	if err != nil {
		t.Fatal(err)
	}
	approve()
	if _, err := source.Capture(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := source.historyReader.Capture(t.Context()); !errors.Is(err, hostpressurehistory.ErrInvalid) {
		t.Fatalf("sampler-free reader attempted capture: %v", err)
	}
	host := opt.Enrollment.HostID
	for _, mode := range []string{"valid", "changed generation", "revoked", "wrong enrollment", "zero generation", "wrong host", "restored identical enrollment"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			roster = func(_ context.Context, got string) (enrolledmonitoring.Enrollment, uint64, error) {
				if got != host {
					t.Fatal("foreign host reached roster")
				}
				calls++
				enrollment, generation, err := opt.Enrollment, uint64(7), error(nil)
				switch mode {
				case "changed generation":
					if calls == 2 {
						generation++
					}
				case "revoked":
					if calls == 2 {
						err = hostpressurehistory.ErrInactive
					}
				case "wrong enrollment":
					enrollment.ConnectionRevision++
				case "restored identical enrollment":
					generation++
				case "zero generation":
					generation = 0
				}
				return enrollment, generation, err
			}
			lookup := source.ActiveHistoryLookup()
			target := host
			if mode == "wrong host" {
				target = "other"
			}
			points, err := hostpressurehistory.ReadActiveProjection(t.Context(), lookup, target, time.Time{}, 120, time.Minute)
			if mode == "valid" {
				if err != nil || calls != 2 || len(points) != 1 || points[0].MemoryAvailableBytes.Value != 42 {
					t.Fatalf("exact scoped read failed: %+v, %v", points, err)
				}
			} else if !errors.Is(err, hostpressurehistory.ErrInactive) || points != nil {
				t.Fatalf("read escaped %s: %+v, %v", mode, points, err)
			}
			if sampleCalls != 1 {
				t.Fatalf("history read sampled again: %d", sampleCalls)
			}
		})
	}
}

func TestHistoryCaptureDiscardsCrossEpochReceipt(t *testing.T) {
	opt, review, approve := pressureProjectionReview(t)
	history, err := hostpressurehistory.New(2, 120)
	if err != nil {
		t.Fatal(err)
	}
	epoch := uint64(1)
	shift := false
	roster := func(context.Context, string) (enrolledmonitoring.Enrollment, uint64, error) {
		return opt.Enrollment, epoch, nil
	}
	makeSource := func(expected uint64) *EnrolledPressureProjection {
		t.Helper()
		source, err := NewEnrolledPressureProjectionWithHistory(opt, review, pressureProjectionSampler(func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
			if shift {
				epoch++
			}
			n := epoch
			return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{Observer: opt.Observer, ObservedAt: time.Now(),
				Value: hosthealth.HostPressureWireV1{BootID: opt.Observer.BootID, MemoryAvailableBytes: &n}}, nil
		}), history, roster, expected)
		if err != nil {
			t.Fatal(err)
		}
		return source
	}
	first := makeSource(1)
	approve()
	if _, err := first.Capture(t.Context()); err != nil {
		t.Fatal(err)
	}
	shift = true
	if held, err := first.Capture(t.Context()); err != nil || held == nil {
		t.Fatal("history generation change disrupted the display sample")
	}
	shift = false
	old, err := history.Recent(first.historyScope, time.Time{}, 120)
	if err != nil || len(old) != 1 || old[0].MemoryAvailableBytes.Value != 1 {
		t.Fatal("cross-epoch sample contaminated old history")
	}
	read := func(s *EnrolledPressureProjection) ([]hostpressurehistory.Point, error) {
		return hostpressurehistory.ReadActiveProjection(t.Context(), s.ActiveHistoryLookup(), opt.Enrollment.HostID,
			time.Time{}, 120, time.Minute)
	}
	if rows, err := read(first); !errors.Is(err, hostpressurehistory.ErrInactive) || rows != nil {
		t.Fatal("old scope accepted after restore")
	}
	second := makeSource(2)
	if rows, err := read(second); err != nil || len(rows) != 0 {
		t.Fatal("new scope inherited old rows")
	}
	if _, err := second.Capture(t.Context()); err != nil {
		t.Fatal(err)
	}
	if rows, err := read(second); err != nil || len(rows) != 1 || rows[0].MemoryAvailableBytes.Value != 2 {
		t.Fatal("current scope missed its own receipt")
	}
}
