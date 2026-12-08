package observerview

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostpressurehistory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurehold"
)

const maxSafePressureInteger = 1<<53 - 1

// PressureDashboardView contains only display data. Times are local to the
// controller; observer credentials, boot and review details are never exported.
// PressureStage is a fixed current-only operator diagnostic, not an error
// detail or a placement signal. Unreviewed views leave it unset.
type PressureStage string

const (
	PressureAwaitingReview     PressureStage = "awaiting_review"
	PressureReviewUnavailable  PressureStage = "review_unavailable"
	PressureAwaitingCapture    PressureStage = "awaiting_capture"
	PressureCaptureUnavailable PressureStage = "capture_unavailable"
	PressureCurrent            PressureStage = "current"
	PressureStale              PressureStage = "stale"
)

type PressureDashboardView struct {
	Stage             PressureStage      `json:"stage,omitempty"`
	Status            string             `json:"status"`
	LastObservedAt    *time.Time         `json:"last_observed_at,omitempty"`
	SampleExpiresAt   *time.Time         `json:"sample_expires_at,omitempty"`
	SampleRemainingMS int64              `json:"sample_remaining_ms,omitempty"`
	Readings          map[string]float64 `json:"readings,omitempty"`
}

// EnrolledPressureProjection connects an independently operated pressure
// review to a same-session sampler and owns its one pressure poller. Neither
// construction nor rendering starts a goroutine or a remote acquisition.
type EnrolledPressureProjection struct {
	config        enrolledmonitoring.OptIn
	projection    *enrolledmonitoring.Projection
	gate          *enrolledmonitoring.Gate[hosthealth.HostPressureWireV1]
	poller        *PressurePoller
	history       *hostpressurehistory.History
	historyScope  hostpressurehistory.Scope
	historyReader *hostpressurehistory.Recorder
	historyRoster PressureHistoryRoster
	historyEpoch  uint64
}

func NewEnrolledPressureProjection(config enrolledmonitoring.OptIn, projection *enrolledmonitoring.Projection, sampler enrolledmonitoring.Sampler[hosthealth.HostPressureWireV1]) (*EnrolledPressureProjection, error) {
	return newEnrolledPressureProjection(config, projection, sampler, nil, nil, 0)
}

// NewEnrolledPressureProjectionWithHistory records the already accepted
// sample in a bounded store. It publishes no reader or current authority.
func NewEnrolledPressureProjectionWithHistory(config enrolledmonitoring.OptIn, projection *enrolledmonitoring.Projection, sampler enrolledmonitoring.Sampler[hosthealth.HostPressureWireV1], history *hostpressurehistory.History, roster PressureHistoryRoster, epoch uint64) (*EnrolledPressureProjection, error) {
	if history == nil || roster == nil || epoch == 0 {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	return newEnrolledPressureProjection(config, projection, sampler, history, roster, epoch)
}

func newEnrolledPressureProjection(config enrolledmonitoring.OptIn, projection *enrolledmonitoring.Projection, sampler enrolledmonitoring.Sampler[hosthealth.HostPressureWireV1], history *hostpressurehistory.History, roster PressureHistoryRoster, epoch uint64) (*EnrolledPressureProjection, error) {
	if projection == nil || !hostID.MatchString(config.Enrollment.HostID) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	gate, err := enrolledmonitoring.NewPressure(config, projection, sampler)
	if err != nil {
		return nil, err
	}
	s := &EnrolledPressureProjection{config: config, projection: projection, gate: gate, history: history, historyRoster: roster, historyEpoch: epoch}
	if history != nil {
		s.historyScope, err = hostpressurehistory.ScopeForEnrollment(config.Enrollment)
		if err != nil {
			return nil, err
		}
		// The digest is fixed-length hexadecimal. The colon-delimited roster
		// generation isolates even an identical enrollment after restore.
		s.historyScope.Enrollment += ":" + strconv.FormatUint(epoch, 16)
		s.historyReader, err = hostpressurehistory.NewScopedReader(history, s.historyScope)
		if err != nil {
			return nil, err
		}
	}
	// Initialize once before publishing s; concurrent constructors never race.
	s.poller = &PressurePoller{&pressurePollState{source: s}}
	return s, nil
}

// PressureHistoryRoster resolves the exact current enrollment and its
// deployment-owned generation. It must fail on uncertainty or revocation and
// must never reuse a generation across replacement, revocation, or restore.
type PressureHistoryRoster func(context.Context, string) (enrolledmonitoring.Enrollment, uint64, error)

// ActiveHistoryLookup does not publish a route or grant authority. Its caller
// must supply a trusted read-time roster, not the captured review generation
// or the startup configuration. ReadActiveProjection brackets the history
// read by invoking this lookup again after collecting the rows.
func (s *EnrolledPressureProjection) ActiveHistoryLookup() hostpressurehistory.ActiveLookup {
	if s == nil || s.historyReader == nil || s.historyRoster == nil {
		return nil
	}
	return func(ctx context.Context, host string) (hostpressurehistory.ActiveBinding, error) {
		if !observerlease.Live(ctx) || host != s.config.Enrollment.HostID {
			return hostpressurehistory.ActiveBinding{}, hostpressurehistory.ErrInactive
		}
		if !s.historyIsCurrent(ctx) {
			return hostpressurehistory.ActiveBinding{}, hostpressurehistory.ErrInactive
		}
		return hostpressurehistory.ActiveBinding{Scope: s.historyScope, Generation: s.historyEpoch, Recorder: s.historyReader}, nil
	}
}

func (s *EnrolledPressureProjection) historyIsCurrent(ctx context.Context) bool {
	if s.historyRoster == nil || !observerlease.Live(ctx) {
		return false
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	enrollment, epoch, err := s.historyRoster(lookupCtx, s.config.Enrollment.HostID)
	return err == nil && observerlease.Live(lookupCtx) && epoch == s.historyEpoch && enrollment == s.config.Enrollment
}

// HeldPressure can only be populated by Capture. Its retained data neither
// grants permission to poll nor remains visible after its captured review
// is replaced, revoked or expired.
type HeldPressure struct {
	source     *EnrolledPressureProjection
	generation uint64
	observed   time.Time
	lease      pressureLease
	readings   map[string]float64
	psi        *pressurehold.PressureReceipt
}

// wall is for checking signed review timestamps. local preserves the process
// monotonic reading and is never converted to UTC or sent to the dashboard.
type pressureMoment struct {
	wall  time.Time
	local time.Time
}

func pressureNow() pressureMoment {
	now := time.Now()
	return pressureMoment{wall: now.UTC(), local: now}
}

type pressureLease struct {
	wallEnd  time.Time
	localEnd time.Time
}

func pressureLeaseAt(start pressureMoment, reviews ...time.Time) pressureLease {
	wallEnd := start.wall.Add(staleAfter)
	for _, reviewed := range reviews {
		if end := reviewed.UTC().Add(staleAfter); end.Before(wallEnd) {
			wallEnd = end
		}
	}
	// Convert the remaining wall budget at capture, never at render time.
	// Adding it to the untouched local snapshot retains monotonic comparison.
	return pressureLease{wallEnd: wallEnd, localEnd: start.local.Add(wallEnd.Sub(start.wall))}
}

func (l pressureLease) current(now pressureMoment) bool {
	return now.wall.Before(l.wallEnd) && now.local.Before(l.localEnd)
}

// Capture is for a background worker, never a dashboard request. Separately
// check the generation surrounding the gate read to bind the expiry to the
// exact review; neither a newer review nor later rendering extends the sample.
func (s *EnrolledPressureProjection) Capture(ctx context.Context) (*HeldPressure, error) {
	if s == nil || s.gate == nil || !observerlease.Live(ctx) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	start := pressureNow()
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	before, err := s.projection.Current(ctx, s.config.Enrollment.HostID)
	if err != nil || !observerlease.Live(ctx) || !s.matches(before) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	lease := pressureLeaseAt(start, before.IncusAt, before.ObserverAt)
	if !lease.current(pressureNow()) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	historyCurrent := s.history != nil && s.historyIsCurrent(ctx)
	if !observerlease.Live(ctx) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	sample, err := s.gate.Read(ctx)
	if err != nil || !observerlease.Live(ctx) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	readings, ok := pressureReadings(sample.Value, sample.Observer.BootID)
	if !ok {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	if !lease.current(pressureNow()) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	after, err := s.projection.Current(ctx, s.config.Enrollment.HostID)
	now := pressureNow()
	deadline, _ := ctx.Deadline()
	if err != nil || !observerlease.Live(ctx) || !now.local.Before(deadline) || !s.matches(after) ||
		before.Generation != after.Generation || sample.Observer != before.Observer ||
		sample.ObservedAt.Before(start.local) || sample.ObservedAt.After(now.local) ||
		sample.ObservedAt.UTC().Before(start.wall) || sample.ObservedAt.UTC().After(now.wall) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	lease = pressureLeaseAt(start, before.IncusAt, before.ObserverAt, after.IncusAt, after.ObserverAt)
	if !lease.current(now) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	if historyCurrent && s.historyIsCurrent(ctx) {
		// The roster check can block on independent authority; recheck the
		// capture lease after it before retaining this historical receipt.
		latest, err := s.projection.Current(ctx, s.config.Enrollment.HostID)
		if err == nil && observerlease.Live(ctx) && s.matches(latest) &&
			latest.Generation == before.Generation && lease.current(pressureNow()) {
			s.recordHistory(ctx, sample)
		}
	}
	retained := &HeldPressure{source: s, generation: before.Generation, observed: sample.ObservedAt, lease: lease, readings: readings}
	if m, io := sample.Value.MemoryFull, sample.Value.IOFull; m != nil && io != nil {
		wire, err := json.Marshal(sample)
		if err == nil {
			digest := sha256.Sum256(wire)
			retained.psi = &pressurehold.PressureReceipt{
				ObservedAt: sample.ObservedAt, EvidenceDigest: hex.EncodeToString(digest[:]),
				MemoryFull: m.Avg10Hundredths, IOFull: io.Avg10Hundredths,
				MemoryAvailable: true, IOAvailable: true,
			}
		}
	}
	if !observerlease.Live(ctx) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	return retained, nil
}

func (s *EnrolledPressureProjection) recordHistory(ctx context.Context, sample enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]) {
	// Preserve raw integer values and the exact gate receipt. The append
	// is historical and is not atomic with subsequent lease withdrawal.
	// A retention failure never changes the live display's acceptance.
	w := sample.Value
	o := hostpressurehistory.Observation{BootID: w.BootID, ObservedAt: sample.ObservedAt}
	if w.MemoryAvailableBytes != nil {
		o.MemoryAvailableBytes = hostpressurehistory.Measurement{Available: true, Value: *w.MemoryAvailableBytes}
	}
	if w.MemoryFull != nil {
		o.MemoryFullAvg10Hundredths = hostpressurehistory.Measurement{Available: true, Value: uint64(w.MemoryFull.Avg10Hundredths)}
	}
	if w.IOFull != nil {
		o.IOFullAvg10Hundredths = hostpressurehistory.Measurement{Available: true, Value: uint64(w.IOFull.Avg10Hundredths)}
	}
	if o.MemoryAvailableBytes.Available || o.MemoryFullAvg10Hundredths.Available || o.IOFullAvg10Hundredths.Available {
		_ = s.history.RecordGuarded(ctx, s.historyScope, o)
	}
}

func (s *EnrolledPressureProjection) matches(r enrolledmonitoring.Review) bool {
	return r.Allowed && r.Generation > 0 && r.Enrollment == s.config.Enrollment && r.Observer == s.config.Observer
}

// View never samples or starts a review. It reads only the local review
// projection and removes readings on expiry or any loss of exact authority.
func (h *HeldPressure) View(ctx context.Context) PressureDashboardView {
	return h.viewWithClock(ctx, pressureNow)
}

func (h *HeldPressure) viewWithClock(ctx context.Context, clock func() pressureMoment) PressureDashboardView {
	const unavailable = "unavailable"
	if h == nil || h.source == nil || !observerlease.Live(ctx) {
		return PressureDashboardView{Status: unavailable}
	}
	observed := h.observed
	now := clock()
	if now.wall.Before(observed.UTC()) || !h.lease.current(now) {
		return PressureDashboardView{Status: "stale", LastObservedAt: &observed}
	}
	v := maps.Clone(h.readings)
	s := h.source
	r, err := s.projection.Current(ctx, s.config.Enrollment.HostID)
	if err != nil || !observerlease.Live(ctx) || !s.matches(r) || r.Generation != h.generation {
		return PressureDashboardView{Status: unavailable, LastObservedAt: &observed}
	}
	finished := clock()
	// During passive serialization the client must receive the earlier of
	// the two deadlines, not reconstruct it from a wall timestamp. Round
	// down so a sub-millisecond remainder cannot escape as a live lease.
	remaining := min(staleAfter, h.lease.wallEnd.Sub(finished.wall), h.lease.localEnd.Sub(finished.local)).Milliseconds()
	if finished.wall.Before(now.wall) || finished.local.Before(now.local) || remaining <= 0 {
		return PressureDashboardView{Status: "stale", LastObservedAt: &observed}
	}
	expiry := h.lease.wallEnd
	return PressureDashboardView{
		Status: "current", LastObservedAt: &observed, SampleExpiresAt: &expiry, SampleRemainingMS: remaining, Readings: v,
	}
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
