package observerview

import (
	"context"
	"maps"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
)

const maxSafePressureInteger = 1<<53 - 1

// PressureDashboardView contains only display data. Times are local to the
// controller; observer credentials, boot and review details are never exported.
type PressureDashboardView struct {
	Status          string             `json:"status"`
	LastObservedAt  *time.Time         `json:"last_observed_at,omitempty"`
	SampleExpiresAt *time.Time         `json:"sample_expires_at,omitempty"`
	Readings        map[string]float64 `json:"readings,omitempty"`
}

// EnrolledPressureProjection connects an independently operated pressure
// review to a same-session sampler. It does not own a cache or a polling
// goroutine; a future background owner may retain only its latest held view.
type EnrolledPressureProjection struct {
	config     enrolledmonitoring.OptIn
	projection *enrolledmonitoring.Projection
	gate       *enrolledmonitoring.Gate[hosthealth.HostPressureWireV1]
}

func NewEnrolledPressureProjection(config enrolledmonitoring.OptIn, projection *enrolledmonitoring.Projection, sampler enrolledmonitoring.Sampler[hosthealth.HostPressureWireV1]) (*EnrolledPressureProjection, error) {
	if projection == nil || !hostID.MatchString(config.Enrollment.HostID) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	gate, err := enrolledmonitoring.NewPressure(config, projection, sampler)
	if err != nil {
		return nil, err
	}
	return &EnrolledPressureProjection{config: config, projection: projection, gate: gate}, nil
}

// HeldPressure can only be populated by Capture. Its retained data neither
// grants permission to poll nor remains visible after its captured review
// is replaced, revoked or expired.
type HeldPressure struct {
	source     *EnrolledPressureProjection
	generation uint64
	observed   time.Time
	expires    time.Time
	readings   map[string]float64
}

// Capture is for a background worker, never a dashboard request. Separately
// check the generation surrounding the gate read to bind the expiry to the
// exact review; neither a newer review nor later rendering extends the sample.
func (s *EnrolledPressureProjection) Capture(ctx context.Context) (*HeldPressure, error) {
	if s == nil || s.gate == nil || ctx == nil || ctx.Err() != nil {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	before, err := s.projection.Current(ctx, s.config.Enrollment.HostID)
	if err != nil || !s.matches(before) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	sample, err := s.gate.Read(ctx)
	if err != nil {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	readings, ok := pressureReadings(sample.Value, sample.Observer.BootID)
	if !ok {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	after, err := s.projection.Current(ctx, s.config.Enrollment.HostID)
	now := time.Now()
	deadline, _ := ctx.Deadline()
	if err != nil || ctx.Err() != nil || !now.Before(deadline) || !s.matches(after) ||
		before.Generation != after.Generation || sample.Observer != before.Observer ||
		sample.ObservedAt.Before(start) || sample.ObservedAt.After(now) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	expiry := start.Add(staleAfter)
	for _, reviewed := range []time.Time{before.IncusAt, before.ObserverAt, after.IncusAt, after.ObserverAt} {
		if until := reviewed.Add(staleAfter); until.Before(expiry) {
			expiry = until
		}
	}
	if !now.Before(expiry) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	return &HeldPressure{s, before.Generation, sample.ObservedAt, expiry, readings}, nil
}

func (s *EnrolledPressureProjection) matches(r enrolledmonitoring.Review) bool {
	return r.Allowed && r.Generation > 0 && r.Enrollment == s.config.Enrollment && r.Observer == s.config.Observer
}

// View never samples or starts a review. It reads only the local review
// projection and removes readings on expiry or any loss of exact authority.
func (h *HeldPressure) View(ctx context.Context) PressureDashboardView {
	return h.viewAt(ctx, time.Now())
}

func (h *HeldPressure) viewAt(ctx context.Context, now time.Time) PressureDashboardView {
	const unavailable = "unavailable"
	if h == nil || h.source == nil || ctx == nil || ctx.Err() != nil {
		return PressureDashboardView{Status: unavailable}
	}
	observed := h.observed
	if now.Before(observed) || !now.Before(h.expires) {
		return PressureDashboardView{Status: "stale", LastObservedAt: &observed}
	}
	v := maps.Clone(h.readings)
	s := h.source
	r, err := s.projection.Current(ctx, s.config.Enrollment.HostID)
	if err != nil || ctx.Err() != nil || !s.matches(r) || r.Generation != h.generation {
		return PressureDashboardView{Status: unavailable, LastObservedAt: &observed}
	}
	finished := time.Now()
	if finished.Before(now) || !finished.Before(h.expires) {
		return PressureDashboardView{Status: "stale", LastObservedAt: &observed}
	}
	expiry := h.expires
	return PressureDashboardView{Status: "current", LastObservedAt: &observed, SampleExpiresAt: &expiry, Readings: v}
}

func pressureReadings(w hosthealth.HostPressureWireV1, boot string) (map[string]float64, bool) {
	total, available, slab := w.MemoryTotalBytes, w.MemoryAvailableBytes, w.SlabUnreclaimableBytes
	if boot == "" || w.BootID != boot ||
		(total == nil && available == nil && slab == nil && w.MemoryFull == nil && w.IOFull == nil && w.Swap == nil) ||
		(total != nil && (*total == 0 || (available != nil && *available > *total) || (slab != nil && *slab > *total))) {
		return nil, false
	}

	out := make(map[string]float64, 11)
	put := func(key string, n *uint64) {
		if n != nil && *n <= maxSafePressureInteger {
			out[key] = float64(*n)
		}
	}
	put("memoryTotalBytes", total)
	put("memoryAvailableBytes", available)
	put("slabUnreclaimableBytes", slab)
	for _, pressure := range []struct {
		prefix string
		full   *hosthealth.PressureFullWireV1
	}{{"memory", w.MemoryFull}, {"io", w.IOFull}} {
		f := pressure.full
		if f != nil {
			if f.Avg10Hundredths > 10000 || f.Avg60Hundredths > 10000 || f.Avg300Hundredths > 10000 {
				return nil, false
			}
			out[pressure.prefix+"FullAvg10Hundredths"] = float64(f.Avg10Hundredths)
			out[pressure.prefix+"FullAvg60Hundredths"] = float64(f.Avg60Hundredths)
			out[pressure.prefix+"FullAvg300Hundredths"] = float64(f.Avg300Hundredths)
		}
	}
	if w.Swap != nil {
		swap := w.Swap
		if swap.ElapsedNanos < 1_000_000_000 || swap.ElapsedNanos > 5_000_000_000 {
			return nil, false
		}
		seconds := float64(swap.ElapsedNanos) / 1_000_000_000
		if swap.InPages <= maxSafePressureInteger {
			out["swapInPagesPerSecond"] = float64(swap.InPages) / seconds
		}
		if swap.OutPages <= maxSafePressureInteger {
			out["swapOutPagesPerSecond"] = float64(swap.OutPages) / seconds
		}
	}
	return out, true
}
