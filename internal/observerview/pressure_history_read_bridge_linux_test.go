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
	current := func(context.Context, string) (enrolledmonitoring.Enrollment, uint64, error) {
		return opt.Enrollment, 1, nil
	}
	if defaultSource.ActiveHistoryLookup(current) != nil {
		t.Fatal("default source published a lookup")
	}
	source, err := NewEnrolledPressureProjectionWithHistory(opt, review, sampler, history)
	if err != nil {
		t.Fatal(err)
	}
	if source.ActiveHistoryLookup(nil) != nil {
		t.Fatal("roster-less lookup")
	}
	approve()
	if _, err := source.Capture(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := source.historyReader.Capture(t.Context()); !errors.Is(err, hostpressurehistory.ErrInvalid) {
		t.Fatalf("sampler-free reader attempted capture: %v", err)
	}
	host := opt.Enrollment.HostID
	for _, mode := range []string{"valid", "changed generation", "revoked", "wrong enrollment", "zero generation", "wrong host"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			lookup := source.ActiveHistoryLookup(func(_ context.Context, got string) (enrolledmonitoring.Enrollment, uint64, error) {
				if got != host {
					t.Fatal("foreign host reached roster")
				}
				calls++
				enrollment, generation, err := opt.Enrollment, uint64(7), error(nil)
				switch mode {
				case "changed generation":
					generation += uint64(calls)
				case "revoked":
					if calls == 2 {
						err = hostpressurehistory.ErrInactive
					}
				case "wrong enrollment":
					enrollment.ConnectionRevision++
				case "zero generation":
					generation = 0
				}
				return enrollment, generation, err
			})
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
