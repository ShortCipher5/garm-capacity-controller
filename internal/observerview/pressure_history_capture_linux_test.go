package observerview

import (
	"context"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostpressurehistory"
)

func TestPressureHistoryCapturesOnlyAcceptedSample(t *testing.T) {
	opt, review, approve := pressureProjectionReview(t)
	history, err := hostpressurehistory.New(1, 120)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	var first, last time.Time
	var mismatch, stale, withdraw bool
	source, err := NewEnrolledPressureProjectionWithHistory(opt, review, pressureProjectionSampler(func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
		calls++
		boot := opt.Observer.BootID
		at := time.Now()
		if first.IsZero() {
			first = at
		}
		last = at
		if mismatch {
			boot = "foreign-boot"
		}
		if stale {
			at = at.Add(-time.Hour)
		}
		if withdraw {
			review.Withdraw()
		}
		zero := uint64(0)
		return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{Observer: opt.Observer, ObservedAt: at,
			Value: hosthealth.HostPressureWireV1{BootID: boot, MemoryAvailableBytes: &zero}}, nil
	}), history, func(context.Context, string) (enrolledmonitoring.Enrollment, uint64, error) {
		return opt.Enrollment, 7, nil
	}, 7)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := source.Capture(ctx); err == nil || calls != 0 {
		t.Fatal("unapproved acquisition")
	}
	approve()
	for range 121 {
		if _, err := source.Capture(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 121 {
		t.Fatalf("second acquisition occurred: %d", calls)
	}
	tail := last
	rows, err := history.Recent(source.historyScope, time.Time{}, 120)
	if err != nil || len(rows) != 120 || !rows[0].ObservedAt.After(first) ||
		!rows[119].ObservedAt.Equal(tail) || rows[119].BootID != opt.Observer.BootID ||
		!rows[119].MemoryAvailableBytes.Available || rows[119].MemoryAvailableBytes.Value != 0 || rows[119].IOFullAvg10Hundredths.Available {
		t.Fatalf("retention or receipt mismatch: %v (%d rows)", err, len(rows))
	}
	mismatch = true
	if _, err := source.Capture(ctx); err == nil {
		t.Fatal("mismatched boot accepted")
	}
	mismatch, stale = false, true
	if _, err := source.Capture(ctx); err == nil {
		t.Fatal("stale receipt accepted")
	}
	stale, withdraw = false, true
	if _, err := source.Capture(ctx); err == nil {
		t.Fatal("revoked read accepted")
	}
	rows, err = history.Recent(source.historyScope, time.Time{}, 120)
	if err != nil || len(rows) != 120 || !rows[119].ObservedAt.Equal(tail) {
		t.Fatal("rejected samples mutated history")
	}
	foreign := source.historyScope
	foreign.Host = "foreign-host"
	if rows, err = history.Recent(foreign, time.Time{}, 120); err != nil || len(rows) != 0 {
		t.Fatal("cross-host history exposed")
	}
}
