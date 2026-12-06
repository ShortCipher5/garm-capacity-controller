package hostpressurehistory

import (
	"errors"
	"sync"
	"time"
)

var ErrRetentionClock = errors.New("host pressure retention clock invalid or regressed")

// Retention is an explicitly ticked, process-local age policy for one store.
// It neither reads the clock nor schedules work. A trusted owner supplies
// one wall anchor and monotonic elapsed time measured since that anchor.
type Retention struct {
	mu            sync.Mutex
	history       *History
	ttl           time.Duration
	anchor        time.Time
	lastEffective time.Time
	lastElapsed   time.Duration
}

// NewRetention does not prune or choose a default age. The caller must use
// the same live monotonic origin for every Tick; neither value may come from
// a receipt, a remote host clock, or a different process lifetime.
func NewRetention(history *History, ttl time.Duration, wallAnchor time.Time) (*Retention, error) {
	if history == nil || ttl <= 0 {
		return nil, ErrInvalid
	}
	if wallAnchor.IsZero() {
		return nil, ErrRetentionClock
	}
	anchor := wallAnchor.UTC()
	return &Retention{history: history, ttl: ttl, anchor: anchor, lastEffective: anchor}, nil
}

// Tick prunes observations strictly older than effective wall time minus TTL.
// Effective time cannot exceed either observed wall time or the trusted
// anchor advanced by monotonic elapsed time. A forward wall jump therefore
// cannot cause early eviction. Invalid or regressing clock inputs return an
// error without pruning; the owner may retry on its next independent tick.
// The store also enforces its own monotonic cutoff if another owner pruned it.
func (r *Retention) Tick(wall time.Time, elapsed time.Duration) (int, error) {
	if r == nil || r.history == nil {
		return 0, ErrInvalid
	}
	if wall.IsZero() || elapsed < 0 {
		return 0, ErrRetentionClock
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if elapsed < r.lastElapsed {
		return 0, ErrRetentionClock
	}
	r.lastElapsed = elapsed
	effective := wall.UTC()
	if bound := r.anchor.Add(elapsed); effective.After(bound) {
		effective = bound
	}
	if effective.Before(r.lastEffective) {
		return 0, ErrRetentionClock
	}
	cutoff := effective.Add(-r.ttl)
	if cutoff.IsZero() {
		return 0, ErrRetentionClock
	}
	r.lastEffective = effective
	return r.history.PruneBefore(cutoff)
}
