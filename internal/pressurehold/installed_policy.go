package pressurehold

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
)

// PolicyStatus is advisory for new placement only. Available distinguishes
// an adjudicated window from interrupted, missing, stale, or refused input.
type PolicyStatus struct {
	Status    string    `json:"status"`
	Held      bool      `json:"held"`
	Available bool      `json:"available"`
	Revision  int64     `json:"revision"`
	Observed  time.Time `json:"observed_at,omitempty"`
}

// InstalledPolicy owns one transient series. A restart discards the series
// and requires fresh evidence. Holds are read from the independently retained
// store and survive loss or replacement of the collector generation.
type InstalledPolicy struct {
	mu       sync.Mutex
	store    *Store
	host     string
	window   []PressureReceipt
	identity WindowIdentity
	last     State
	broken   bool
}

func NewInstalledPolicy(store *Store, host string, retained State) (*InstalledPolicy, error) {
	if store == nil || !hostID.MatchString(host) || retained.Revision < 0 {
		return nil, ErrInvalid
	}
	return &InstalledPolicy{store: store, host: host, last: retained}, nil
}

func (p *InstalledPolicy) Observe(ctx context.Context, r *PressureReceipt, now time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := observerlease.Check(ctx); err != nil {
		p.window = nil
		return err
	}
	if r == nil || r.Identity.Host != p.host || !r.MemoryAvailable || !r.IOAvailable ||
		r.ObservedAt.IsZero() || r.ObservedAt.After(now) || now.Sub(r.ObservedAt) > maxLatestSampleAge ||
		!digest.MatchString(r.EvidenceDigest) {
		p.window = nil
		return nil
	}
	if len(p.window) > 0 {
		last := p.window[len(p.window)-1]
		if !r.ObservedAt.After(last.ObservedAt) || r.EvidenceDigest == last.EvidenceDigest {
			p.window = nil
			return ErrInvalid
		}
		if r.Identity != p.identity || r.ObservedAt.Sub(last.ObservedAt) > maxWindowGap || receiptBand(*r) != receiptBand(last) {
			p.window = nil
		}
	}
	p.identity = r.Identity
	p.window = append(p.window, *r)
	for len(p.window) > maxWindowReceipts || r.ObservedAt.Sub(p.window[0].ObservedAt) > maxWindowDuration {
		p.window = p.window[1:]
	}
	decision := EvaluatePressureWindow(p.identity, p.window, now)
	if decision.Band() != WindowSustainedHigh {
		return nil
	}
	state, err := p.readCurrent(ctx)
	if err != nil {
		return err
	}
	if err := observerlease.Check(ctx); err != nil {
		p.window = nil
		return err
	}
	if state.Held {
		return nil
	}
	if err := p.store.LatchPressureWindow(ctx, p.identity, state.Revision, decision, now); err != nil {
		// Expiry before the commit rolls back; it is not ambiguous.
		if !errors.Is(err, observerlease.ErrExpired) {
			p.broken = true
		}
		p.window = nil
		return err
	}
	return p.followTransition(ctx)
}

func (p *InstalledPolicy) readCurrent(ctx context.Context) (State, error) {
	if p.broken {
		return State{}, ErrConflict
	}
	state, err := p.store.Current(ctx, p.host)
	if errors.Is(err, ErrUninitialized) && p.last.Revision == 0 {
		return State{}, nil
	}
	if err != nil || state != p.last {
		p.broken = true
		p.window = nil
		return State{}, ErrConflict
	}
	return state, nil
}

func (p *InstalledPolicy) followTransition(ctx context.Context) error {
	next, err := p.store.Current(ctx, p.host)
	if err != nil || next.Revision != p.last.Revision+1 {
		p.broken = true
		p.window = nil
		return ErrConflict
	}
	p.last = next
	return nil
}

func (p *InstalledPolicy) Status(ctx context.Context, now time.Time) (PolicyStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := observerlease.Check(ctx); err != nil {
		return PolicyStatus{}, err
	}
	state, err := p.readCurrent(ctx)
	if err != nil {
		return PolicyStatus{}, err
	}
	if err := observerlease.Check(ctx); err != nil {
		return PolicyStatus{}, err
	}
	view := PolicyStatus{Status: "awaiting_current_pressure_window", Held: state.Held, Revision: state.Revision}
	d := EvaluatePressureWindow(p.identity, p.window, now)
	if state.Held {
		view.Status = "sustained_pressure_held"
		view.Available = true
		if d.Band() == WindowSustainedLow && d.first.After(state.RecordedAt) {
			view.Status = "healthy_recovery_requires_operator"
			view.Observed = d.last
		}
	} else if d.Band() == WindowSteady || d.Band() == WindowSustainedLow {
		view.Status = "not_blocked_by_pressure"
		view.Available = true
		view.Observed = d.last
	}
	return view, nil
}

// Recover requires an independently authenticated actor and the exact hold
// revision they observed. Revalidation and the durable CAS are serialized
// with sample ingestion.
func (p *InstalledPolicy) Recover(ctx context.Context, revision int64, actor string, now time.Time) error {
	started := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := observerlease.Check(ctx); err != nil {
		p.window = nil
		return err
	}
	state, err := p.readCurrent(ctx)
	if err != nil || state.Revision != revision || !state.Held {
		return ErrConflict
	}
	if err := observerlease.Check(ctx); err != nil {
		p.window = nil
		return err
	}
	now = now.Add(time.Since(started))
	d := EvaluatePressureWindow(p.identity, p.window, now)
	if err := p.store.RecoverPressureWindow(ctx, p.identity, revision, d, actor, now); err != nil {
		if errors.Is(err, observerlease.ErrExpired) {
			p.window = nil
		}
		return err
	}
	return p.followTransition(ctx)
}

func receiptBand(r PressureReceipt) WindowBand {
	if r.MemoryFull >= pressureHigh || r.IOFull >= pressureHigh {
		return WindowSustainedHigh
	}
	if r.MemoryFull <= pressureLow && r.IOFull <= pressureLow {
		return WindowSustainedLow
	}
	return WindowSteady
}
