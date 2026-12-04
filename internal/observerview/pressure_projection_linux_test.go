package observerview

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
)

type pressureProjectionSampler func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error)

func (f pressureProjectionSampler) ReadEnrolledSample(ctx context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
	return f(ctx)
}

func pressureProjectionReview(t *testing.T) (enrolledmonitoring.OptIn, *enrolledmonitoring.Projection, func() time.Time) {
	t.Helper()
	opt := enrolledOptions()
	opt.Observer.Role, opt.Observer.Mode = enrolledmonitoring.PressureObserverRole, enrolledmonitoring.PressureObserverMode
	ePub, eKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	oPub, oKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := enrolledmonitoring.NewPressureProjection(opt, ePub, oPub)
	if err != nil {
		t.Fatal(err)
	}
	return opt, projection, func() time.Time {
		t.Helper()
		challenge, err := projection.Begin()
		if err != nil {
			t.Fatal(err)
		}
		sign := func(role enrolledmonitoring.ReviewRole, key ed25519.PrivateKey) enrolledmonitoring.Attestation {
			t.Helper()
			at := challenge.Issued
			msg, err := enrolledmonitoring.PressureAttestationMessage(role, challenge, at)
			if err != nil {
				t.Fatal(err)
			}
			return enrolledmonitoring.Attestation{Observed: at, Signature: ed25519.Sign(key, msg)}
		}
		if err := projection.Accept(challenge, sign(enrolledmonitoring.EnrollmentReviewer, eKey),
			sign(enrolledmonitoring.ObserverReviewer, oKey)); err != nil {
			t.Fatal(err)
		}
		return challenge.Issued
	}
}

func TestPressureProjectionCurrentValuesAndWithdrawal(t *testing.T) {
	ctx := context.Background()
	opt, review, approve := pressureProjectionReview(t)
	calls := 0
	s, err := NewEnrolledPressureProjection(opt, review, pressureProjectionSampler(func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
		calls++
		total, available, slab := uint64(math.MaxUint64), uint64(0), uint64(maxSafePressureInteger)
		return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{
			ObservedAt: time.Now(), Observer: opt.Observer, Value: hosthealth.HostPressureWireV1{
				BootID: opt.Observer.BootID, MemoryTotalBytes: &total, MemoryAvailableBytes: &available, SlabUnreclaimableBytes: &slab,
				IOFull: &hosthealth.PressureFullWireV1{Avg60Hundredths: 50},
				Swap:   &hosthealth.SwapWindowWireV1{InPages: math.MaxUint64, ElapsedNanos: 1_000_000_000},
			},
		}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	var empty *HeldPressure
	if v := empty.View(ctx); v.Status != "unavailable" || v.Readings != nil {
		t.Fatalf("missing sample projected data: %+v", v)
	}
	if h, err := s.Capture(ctx); !errors.Is(err, enrolledmonitoring.ErrUnavailable) || h != nil || calls != 0 {
		t.Fatal("sample started without a separate pressure review")
	}

	reviewedAt := approve()
	h, err := s.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	view := h.View(ctx)
	if view.Status != "current" || view.SampleExpiresAt == nil || !view.SampleExpiresAt.Equal(reviewedAt.Add(staleAfter)) ||
		view.LastObservedAt == nil || view.LastObservedAt.Before(reviewedAt) || view.SampleRemainingMS <= 0 ||
		view.SampleRemainingMS > staleAfter.Milliseconds() || calls != 1 {
		t.Fatalf("incorrect lease or published time: %+v, calls=%d", view, calls)
	}
	for _, name := range []string{"memoryAvailableBytes", "ioFullAvg10Hundredths", "swapOutPagesPerSecond"} {
		if n, exists := view.Readings[name]; !exists || n != 0 {
			t.Fatalf("lost measured zero for %s: %+v", name, view)
		}
	}
	if view.Readings["slabUnreclaimableBytes"] != maxSafePressureInteger || view.Readings["ioFullAvg60Hundredths"] != 50 {
		t.Fatalf("reported values damaged: %+v", view)
	}
	for _, name := range []string{"memoryTotalBytes", "memoryFullAvg10Hundredths", "swapInPagesPerSecond"} {
		if _, exists := view.Readings[name]; exists {
			t.Fatalf("missing/unsafe value leaked for %s: %+v", name, view)
		}
	}
	raw, err := json.Marshal(view)
	if err != nil || strings.Contains(string(raw), opt.Observer.BootID) || strings.Contains(string(raw), opt.Observer.ClientSPKISHA256) ||
		!strings.Contains(string(raw), "\"swapOutPagesPerSecond\":0") {
		t.Fatalf("incorrect public projection: %s, %v", raw, err)
	}

	view.Readings["memoryAvailableBytes"] = 3
	if v := h.View(ctx); v.Readings["memoryAvailableBytes"] != 0 || calls != 1 {
		t.Fatal("display changed retained data or started another sample")
	}
	// The review is still valid. Expire only one clock before or across the
	// local Current read; neither case may publish even a single reading.
	for _, domain := range []string{"wall", "elapsed"} {
		for _, stage := range []int{1, 2} {
			now := pressureNow()
			calls := 0
			v := h.viewWithClock(ctx, func() pressureMoment {
				calls++
				if calls >= stage {
					if domain == "wall" {
						now.wall = h.lease.wallEnd
					} else {
						now.local = h.lease.localEnd
					}
				}
				return now
			})
			if calls != stage || v.Status != "stale" || v.SampleExpiresAt != nil || v.Readings != nil {
				t.Fatalf("%s clock, check %d: calls=%d view=%+v", domain, stage, calls, v)
			}
		}
	}
	// Simulate a wall clock rolled backwards before the view. The review
	// deadline is far in the wall-clock future, but elapsed time is nearly out.
	rolledBack := pressureMoment{
		wall:  h.observed.UTC().Add(time.Second),
		local: h.lease.localEnd.Add(-7*time.Millisecond - 999*time.Microsecond),
	}
	if v := h.viewWithClock(ctx, func() pressureMoment { return rolledBack }); v.Status != "current" || v.SampleRemainingMS != 7 {
		t.Fatalf("wall clock extended the elapsed budget or rounding was unsafe: %+v", v)
	}
	rolledBack.local = h.lease.localEnd.Add(-time.Microsecond)
	if v := h.viewWithClock(ctx, func() pressureMoment { return rolledBack }); v.Status != "stale" || v.Readings != nil ||
		v.SampleExpiresAt != nil || v.SampleRemainingMS != 0 {
		t.Fatalf("sub-millisecond sample escaped as a live lease: %+v", v)
	}
	review.Withdraw()
	if v := h.View(ctx); v.Status != "unavailable" || v.Readings != nil || v.SampleExpiresAt != nil || v.SampleRemainingMS != 0 {
		t.Fatalf("withdrawn sample leaked values: %+v", v)
	}
	approve()
	if v := h.View(ctx); v.Status != "unavailable" || v.Readings != nil || calls != 1 {
		t.Fatalf("new generation revived an old span: %+v", v)
	}
}

func TestPressureProjectionRefusesForeignBootOldSampleCancellationAndReviewChanges(t *testing.T) {
	for _, scenario := range []string{"wire boot", "observer boot", "past sample", "withdraw during sample", "replace review", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			opt, review, approve := pressureProjectionReview(t)
			approve()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s, err := NewEnrolledPressureProjection(opt, review, pressureProjectionSampler(func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
				value := uint64(0)
				got := enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{Observer: opt.Observer,
					ObservedAt: time.Now(), Value: hosthealth.HostPressureWireV1{BootID: opt.Observer.BootID, MemoryAvailableBytes: &value}}
				switch scenario {
				case "wire boot":
					got.Value.BootID = "10293847-1234-5678-9abc-def012345679"
				case "observer boot":
					got.Observer.BootID = "10293847-1234-5678-9abc-def012345679"
				case "past sample":
					got.ObservedAt = got.ObservedAt.Add(-time.Second)
				case "withdraw during sample":
					review.Withdraw()
				case "replace review":
					approve()
				case "cancel":
					cancel()
				}
				return got, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			if got, err := s.Capture(ctx); !errors.Is(err, enrolledmonitoring.ErrUnavailable) || got != nil {
				t.Fatalf("invalid sample minted a held view: %+v, %v", got, err)
			}
		})
	}
}

func TestPressureProjectionRejectsMalformedTypedValues(t *testing.T) {
	boot := "10293847-1234-5678-9abc-def012345678"
	total, tooMuch := uint64(4), uint64(5)
	for _, w := range []hosthealth.HostPressureWireV1{
		{BootID: boot},
		{BootID: boot, MemoryTotalBytes: &total, SlabUnreclaimableBytes: &tooMuch},
		{BootID: boot, MemoryFull: &hosthealth.PressureFullWireV1{Avg300Hundredths: 10001}},
		{BootID: boot, Swap: &hosthealth.SwapWindowWireV1{ElapsedNanos: 999_999_999}},
	} {
		if v, ok := pressureReadings(w, boot); ok || v != nil {
			t.Fatalf("malformed measurement left partial readings: %v", v)
		}
	}
}

func TestPressureLeaseBoundsWallAndElapsedIndependently(t *testing.T) {
	wall := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	local := time.Now()
	start := pressureMoment{wall: wall, local: local}
	review := wall.Add(-staleAfter + 5*time.Second)
	l := pressureLeaseAt(start, wall, review)
	if !l.wallEnd.Equal(wall.Add(5*time.Second)) || !l.localEnd.Equal(local.Add(5*time.Second)) {
		t.Fatal("did not carry the shorter review lease into both clock domains")
	}
	for _, tc := range []struct {
		name          string
		wall, elapsed time.Duration
		want          bool
	}{
		{"both before", 4 * time.Second, 4 * time.Second, true},
		{"wall advanced", 5 * time.Second, time.Second, false},
		{"elapsed expired despite wall rollback", -time.Minute, 5 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := l.current(pressureMoment{wall: wall.Add(tc.wall), local: local.Add(tc.elapsed)}); got != tc.want {
				t.Fatalf("current = %t; want %t", got, tc.want)
			}
		})
	}
}
