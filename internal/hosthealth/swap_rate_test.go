package hosthealth

import (
	"errors"
	"math"
	"testing"
	"time"
)

func swapRateSamples() (SwapCounterSample, SwapCounterSample) {
	before := SwapCounterSample{
		Identity: HostBootIdentity{Host: "host-a", Boot: "boot-a"},
		At:       100,
		PageSize: 4096,
		Counters: SwapPageCounters{PagesIn: 25, PagesOut: 105},
	}
	after := before
	after.At += HostMonotonicNanos(1500 * time.Millisecond)
	after.Counters = SwapPageCounters{PagesIn: 28, PagesOut: 111}
	return before, after
}

func TestCalculateSwapRateKeepsExactDeltasAndFractionalInterval(t *testing.T) {
	before, after := swapRateSamples()
	got, err := CalculateSwapRate(&before, after)
	want := SwapRate{Elapsed: 1500 * time.Millisecond, BytesIn: 12288, BytesOut: 24576,
		BytesInPerSecond: 8192, BytesOutPerSecond: 16384}
	if err != nil || got != want {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}

	after.Counters = before.Counters
	got, err = CalculateSwapRate(&before, after)
	if err != nil || got != (SwapRate{Elapsed: 1500 * time.Millisecond}) {
		t.Fatalf("known zero became unavailable: %+v, %v", got, err)
	}

	before.PageSize, after.PageSize = 65536, 65536
	after.At = before.At + 1
	after.Counters.PagesIn++
	got, err = CalculateSwapRate(&before, after)
	if err != nil || got.Elapsed != time.Nanosecond || got.BytesIn != 65536 ||
		math.Abs(got.BytesInPerSecond/65536e9-1) > 1e-12 {
		t.Fatalf("large base page or subsecond duration mishandled: %+v, %v", got, err)
	}
}

func TestCalculateSwapRateRefusesInvalidPairWithoutPartialResult(t *testing.T) {
	before, after := swapRateSamples()
	if got, err := CalculateSwapRate(nil, after); !errors.Is(err, ErrSwapRateUnavailable) || got != (SwapRate{}) {
		t.Fatalf("no baseline became a rate: %+v, %v", got, err)
	}
	for _, tc := range []struct {
		name  string
		alter func(a, b *SwapCounterSample)
	}{
		{"missing host", func(a, b *SwapCounterSample) { a.Identity.Host, b.Identity.Host = "", "" }},
		{"missing boot", func(a, b *SwapCounterSample) { a.Identity.Boot, b.Identity.Boot = "", "" }},
		{"different host, same boot label", func(a, b *SwapCounterSample) { b.Identity.Host = "host-b" }},
		{"same host, different boot", func(a, b *SwapCounterSample) { b.Identity.Boot = "boot-b" }},
		{"clock regression", func(a, b *SwapCounterSample) { b.At = a.At - 1 }},
		{"zero elapsed", func(a, b *SwapCounterSample) { b.At = a.At }},
		{"interval overflow", func(a, b *SwapCounterSample) { a.At, b.At = 0, math.MaxInt64+1 }},
		{"unknown page size", func(a, b *SwapCounterSample) { a.PageSize, b.PageSize = 0, 0 }},
		{"page size changed", func(a, b *SwapCounterSample) { b.PageSize = 65536 }},
		{"non-power-of-two page size", func(a, b *SwapCounterSample) { a.PageSize, b.PageSize = 4097, 4097 }},
		{"out-of-range page size", func(a, b *SwapCounterSample) { a.PageSize, b.PageSize = 1<<40, 1<<40 }},
		{"input reset", func(a, b *SwapCounterSample) { b.Counters.PagesIn = a.Counters.PagesIn - 1 }},
		{"output reset", func(a, b *SwapCounterSample) { b.Counters.PagesOut = a.Counters.PagesOut - 1 }},
		{"input bytes overflow", func(a, b *SwapCounterSample) { b.Counters.PagesIn = math.MaxUint64 }},
		{"output bytes overflow", func(a, b *SwapCounterSample) { b.Counters.PagesOut = math.MaxUint64 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := before, after
			tc.alter(&a, &b)
			got, err := CalculateSwapRate(&a, b)
			if !errors.Is(err, ErrSwapRateUnavailable) || got != (SwapRate{}) {
				t.Fatalf("invalid pair became a rate: %+v, %v", got, err)
			}
		})
	}
}
