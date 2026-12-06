// Package hostpressurehistory retains a bounded, process-local window of
// host observations supplied by a trusted caller. It does not authenticate
// input, persist across restarts, or confer placement authority.
package hostpressurehistory

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
)

var (
	ErrInvalid    = errors.New("invalid host pressure history input")
	ErrCapacity   = errors.New("host pressure history scope capacity reached")
	ErrOutOfOrder = errors.New("host pressure observation is not newer than the retained tail")
	ErrConflict   = errors.New("conflicting host pressure observation")
	ErrExpired    = errors.New("host pressure observation predates retention cutoff")
)

// Scope identifies an enrollment, not just a reusable host name.
type Scope struct{ Host, Enrollment string }

// Measurement preserves a distinction between observed zero and unknown.
type Measurement struct {
	Available bool
	Value     uint64
}

// Observation is an already-normalized host-only observation. PSI values
// are hundredths of one percentage point, in the range 0..10000.
type Observation struct {
	BootID                                                                 string
	ObservedAt                                                             time.Time
	MemoryAvailableBytes, MemoryFullAvg10Hundredths, IOFullAvg10Hundredths Measurement
}

type History struct {
	mu                    sync.RWMutex
	scopes                map[Scope]*window
	maxScopes, maxSamples int
	retainedSince         time.Time
}
type window struct {
	samples []Observation
	next    int
}

// New bounds both retained observations and retained enrollment identities.
// The overall ceiling is 65,536 observations.
func New(maxScopes, maxSamples int) (*History, error) {
	if maxScopes < 1 || maxSamples < 1 || maxScopes > 65536/maxSamples {
		return nil, ErrInvalid
	}
	return &History{scopes: make(map[Scope]*window), maxScopes: maxScopes, maxSamples: maxSamples}, nil
}
func validID(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == ':') {
			return false
		}
	}
	return true
}
func validScope(s Scope) bool { return validID(s.Host) && validID(s.Enrollment) }
func validMeasurement(m Measurement, max uint64) bool {
	return (!m.Available && m.Value == 0) || (m.Available && m.Value <= max)
}

// Record appends in measurement-time order across boots. Exact retries of
// retained observations are idempotent. Older arrivals never evict newer rows.
// The caller owns trustworthy time, enrollment binding and freshness policy.
func (h *History) Record(s Scope, o Observation) error {
	return h.RecordGuarded(context.Background(), s, o)
}

// RecordGuarded rechecks an installed observer's lease under the store lock.
func (h *History) RecordGuarded(ctx context.Context, s Scope, o Observation) error {
	if !validScope(s) || !validID(o.BootID) || o.ObservedAt.IsZero() ||
		!validMeasurement(o.MemoryAvailableBytes, ^uint64(0)) ||
		!validMeasurement(o.MemoryFullAvg10Hundredths, 10000) || !validMeasurement(o.IOFullAvg10Hundredths, 10000) {
		return ErrInvalid
	}
	o.ObservedAt = o.ObservedAt.UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := observerlease.Check(ctx); err != nil {
		return err
	}
	if !h.retainedSince.IsZero() && o.ObservedAt.Before(h.retainedSince) {
		return ErrExpired
	}
	w := h.scopes[s]
	if w == nil {
		if len(h.scopes) >= h.maxScopes {
			return ErrCapacity
		}
		w = &window{}
		h.scopes[s] = w
	}
	n := len(w.samples)
	if n > 0 {
		last := w.samples[(w.next+n-1)%n]
		if !o.ObservedAt.After(last.ObservedAt) {
			for _, prev := range w.samples {
				if prev.ObservedAt.Equal(o.ObservedAt) {
					if prev == o {
						return nil
					}
					return ErrConflict
				}
			}
			return ErrOutOfOrder
		}
	}
	if n < h.maxSamples {
		w.samples = append(w.samples, o)
	} else {
		w.samples[w.next] = o
		w.next = (w.next + 1) % n
	}
	return nil
}

// Recent returns newest bounded observations in chronological order, at or
// after since, with no invented rows. It returns a detached snapshot.
func (h *History) Recent(s Scope, since time.Time, limit int) ([]Observation, error) {
	if !validScope(s) || limit < 1 || limit > h.maxSamples {
		return nil, ErrInvalid
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := []Observation{}
	w := h.scopes[s]
	if w == nil {
		return out, nil
	}
	n := len(w.samples)
	for i := max(0, n-limit); i < n; i++ {
		o := w.samples[(w.next+i)%n]
		if !o.ObservedAt.Before(since) {
			out = append(out, o)
		}
	}
	return out, nil
}

// PruneBefore evicts observations strictly older than cutoff; observations
// at the cutoff remain eligible. The trusted caller owns the cutoff clock and
// policy. The cutoff never moves backward, and pruned receipts cannot be
// written back. Pruning reserves existing scope identities, including empty
// scopes, so it never frees capacity for a different enrollment. It does not
// run by itself, alter read authority, or persist a deletion across restarts.
func (h *History) PruneBefore(cutoff time.Time) (int, error) {
	return h.pruneBefore(context.Background(), cutoff)
}

func (h *History) pruneBefore(ctx context.Context, cutoff time.Time) (int, error) {
	if h == nil || cutoff.IsZero() {
		return 0, ErrInvalid
	}
	cutoff = cutoff.UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := observerlease.Check(ctx); err != nil {
		return 0, err
	}
	if !h.retainedSince.IsZero() && !cutoff.After(h.retainedSince) {
		return 0, nil
	}
	h.retainedSince = cutoff
	removed := 0
	for _, w := range h.scopes {
		n := len(w.samples)
		start := 0
		for start < n && w.samples[(w.next+start)%n].ObservedAt.Before(cutoff) {
			start++
		}
		if start == 0 {
			continue
		}
		var kept []Observation
		if start < n {
			// Normalize any wrapped ring before the next append. The
			// allocation is bounded by the existing retained sample cap.
			kept = make([]Observation, n-start)
			for i := range kept {
				kept[i] = w.samples[(w.next+start+i)%n]
			}
		}
		clear(w.samples)
		w.samples, w.next = kept, 0
		removed += start
	}
	return removed, nil
}
