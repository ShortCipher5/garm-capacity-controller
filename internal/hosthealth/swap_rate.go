package hosthealth

import (
	"errors"
	"math"
	"math/bits"
	"time"
)

// ErrSwapRateUnavailable means there is no valid rate for this pair. A zero
// rate is a measurement only when the calculation succeeds.
var ErrSwapRateUnavailable = errors.New("Linux swap rate unavailable for counter pair")

// HostBootIdentity is the exact host and boot identity already established by
// the caller from its authenticated source. These strings are compared for
// continuity only. Constructing this value does not attest a host or boot.
type HostBootIdentity struct {
	Host string
	Boot string
}

// HostMonotonicNanos is a reading from the same host's monotonic clock within
// a single authenticated boot, not a wall clock or a controller receive time.
// No clock is read here; the caller must establish that provenance.
type HostMonotonicNanos uint64

// SwapCounterSample adds explicit caller-verified provenance and base page
// size to the cumulative swap counters. At is the time of the host reading,
// in the same monotonic clock domain for both samples. Never use UnixNano or
// substitute a guessed page size.
type SwapCounterSample struct {
	Identity HostBootIdentity
	At       HostMonotonicNanos
	PageSize uint64
	Counters SwapPageCounters
}

// SwapPageCounterSample is an authenticated caller's sample without a
// required page size. Its clock and identity contracts match SwapCounterSample.
type SwapPageCounterSample struct {
	Identity HostBootIdentity
	At       HostMonotonicNanos
	Counters SwapPageCounters
}

// SwapPageInterval retains exact page deltas with their positive monotonic interval.
// A caller can report pages per second without knowing the host's base page size.
type SwapPageInterval struct {
	Elapsed           time.Duration
	PagesIn           uint64
	PagesOut          uint64
	PagesInPerSecond  float64
	PagesOutPerSecond float64
}

// MeasureSwapPageInterval joins two already-authenticated samples in the
// same host, boot and monotonic clock domain. Missing baselines, identities,
// resets, non-positive and unrepresentable durations return unavailable.
// This is not the polling-window policy; a producer may require narrower
// intervals before exposing a measurement.
func MeasureSwapPageInterval(baseline *SwapPageCounterSample, current SwapPageCounterSample) (SwapPageInterval, error) {
	if baseline == nil || current.Identity.Host == "" || current.Identity.Boot == "" ||
		baseline.Identity != current.Identity || current.At <= baseline.At ||
		current.Counters.PagesIn < baseline.Counters.PagesIn ||
		current.Counters.PagesOut < baseline.Counters.PagesOut {
		return SwapPageInterval{}, ErrSwapRateUnavailable
	}

	ns := current.At - baseline.At
	if ns > math.MaxInt64 {
		return SwapPageInterval{}, ErrSwapRateUnavailable
	}
	elapsed := time.Duration(ns)
	in := current.Counters.PagesIn - baseline.Counters.PagesIn
	out := current.Counters.PagesOut - baseline.Counters.PagesOut
	return SwapPageInterval{
		Elapsed: elapsed,
		PagesIn: in, PagesOut: out,
		PagesInPerSecond:  float64(in) / elapsed.Seconds(),
		PagesOutPerSecond: float64(out) / elapsed.Seconds(),
	}, nil
}

// SwapRate keeps exact byte differences alongside approximate bytes/sec. A
// successful zero-byte difference is an observed zero, not missing data.
type SwapRate struct {
	Elapsed           time.Duration
	BytesIn           uint64
	BytesOut          uint64
	BytesInPerSecond  float64
	BytesOutPerSecond float64
}

// CalculateSwapRate computes a read-only rate for two already-authenticated
// host observations. A nil baseline, identity change, page size change,
// clock regression, unrepresentable interval, counter reset or byte overflow
// all leave the complete rate unavailable, including the other direction.
func CalculateSwapRate(baseline *SwapCounterSample, current SwapCounterSample) (SwapRate, error) {
	if baseline == nil || baseline.PageSize != current.PageSize || !validBasePageSize(current.PageSize) {
		return SwapRate{}, ErrSwapRateUnavailable
	}
	before := SwapPageCounterSample{Identity: baseline.Identity, At: baseline.At, Counters: baseline.Counters}
	after := SwapPageCounterSample{Identity: current.Identity, At: current.At, Counters: current.Counters}
	interval, err := MeasureSwapPageInterval(&before, after)
	if err != nil {
		return SwapRate{}, err
	}

	inHigh, in := bits.Mul64(interval.PagesIn, current.PageSize)
	outHigh, out := bits.Mul64(interval.PagesOut, current.PageSize)
	if inHigh != 0 || outHigh != 0 {
		return SwapRate{}, ErrSwapRateUnavailable
	}

	seconds := interval.Elapsed.Seconds()
	return SwapRate{
		Elapsed:           interval.Elapsed,
		BytesIn:           in,
		BytesOut:          out,
		BytesInPerSecond:  float64(in) / seconds,
		BytesOutPerSecond: float64(out) / seconds,
	}, nil
}

func validBasePageSize(n uint64) bool {
	// Sanity check only. An arithmetically plausible power of two still
	// requires independent confirmation from the actual sampled host.
	return n >= 1<<10 && n <= 1<<20 && n&(n-1) == 0
}
