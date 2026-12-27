package adminview

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"sync"
	"time"
)

// Worker callbacks own their durable claims and must observe cancellation.
// The scheduler has no provider identity and never replays an action.
type WorkerSpec struct {
	Name, Owner          string
	Enabled, Manual      bool
	Interval, Timeout    int
	Last, Source, Expiry time.Time
	Run                  func(context.Context) WorkerOutcome
}
type WorkerOutcome struct {
	Source, Expiry time.Time
	Failure        string
}
type WorkerState struct {
	Name      string    `json:"name"`
	Owner     string    `json:"owner"`
	Interval  int       `json:"interval_seconds"`
	Timeout   int       `json:"timeout_seconds"`
	State     string    `json:"state"`
	Next      time.Time `json:"next,omitzero"`
	Started   time.Time `json:"started,omitzero"`
	Finished  time.Time `json:"finished,omitzero"`
	Published time.Time `json:"last_success,omitzero"`
	Source    time.Time `json:"source_at,omitzero"`
	Expiry    time.Time `json:"source_until,omitzero"`
	Age       *int64    `json:"source_age_seconds,omitempty"`
	Lag       *int64    `json:"lag_seconds,omitempty"`
	Late      int64     `json:"overdue_seconds"`
	Retry     string    `json:"retry"`
	Failures  int       `json:"consecutive_failures"`
	Failure   string    `json:"failure,omitempty"`
	Muted     int       `json:"muted_alerts"`
	Revision  string    `json:"revision,omitempty"`
	Actions   []string  `json:"actions,omitempty"`
}
type WorkerView struct {
	Version    int           `json:"version"`
	Generation uint64        `json:"generation"`
	At         time.Time     `json:"observed_at"`
	Until      time.Time     `json:"valid_until"`
	Rows       []WorkerState `json:"rows"`
}
type WorkerChange struct {
	Generation uint64 `json:"generation"`
	Name       string `json:"name"`
	Revision   string `json:"revision"`
	Action     string `json:"action"`
	Operation  string `json:"operation"`
}
type managedWorker struct {
	WorkerState
	spec                 WorkerSpec
	wake                 chan struct{}
	paused, busy, queued bool
}
type Workers struct {
	mu              sync.Mutex
	generation      uint64
	active, started bool
	current         func(context.Context) bool
	jobs            []*managedWorker
	heavy           chan struct{}
	incidents       *IncidentMonitor
}

func versionID() string {
	var b [32]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (h *Handler) ConfigureWorkers(gen uint64, current func(context.Context) bool, specs ...WorkerSpec) *Workers {
	w := &Workers{generation: gen, current: current, heavy: make(chan struct{}, 1), incidents: h.incidents}
	h.workers = w
	report := WorkerSpec{Name: "reports", Owner: "Analysis publisher", Enabled: h.reports != nil, Manual: true}
	if r := h.reports; r != nil {
		report.Interval, report.Timeout = r.config.Interval, r.config.Timeout
		if samples := r.state.Load().History.Samples; len(samples) > 0 {
			sample := samples[len(samples)-1]
			report.Last, report.Source = sample.Ledger.At, sample.QueueAt
			if !sample.QueueAt.IsZero() {
				report.Expiry = sample.QueueAt.Add(ciDisplayLifetime)
			}
		}
		report.Run = func(ctx context.Context) WorkerOutcome {
			h.runReport(ctx, current)
			st := r.state.Load()
			if st.Error != "" {
				return WorkerOutcome{Failure: st.Error}
			}
			sample := st.History.Samples[len(st.History.Samples)-1]
			out := WorkerOutcome{Source: sample.QueueAt}
			if !sample.QueueAt.IsZero() {
				out.Expiry = sample.QueueAt.Add(ciDisplayLifetime)
			}
			if st.PlanningError != "" {
				out.Failure = "planning_incomplete"
			}
			if st.Playback == nil {
				out.Failure = "playback_unavailable"
			}
			if st.SummaryError != "" {
				out.Failure = st.SummaryError
			}
			if st.RetentionError != "" {
				out.Failure = st.RetentionError
			}
			if st.Pressure.Version == 0 {
				out.Failure = "pressure_unavailable"
			}
			return out
		}
	}
	alerts := WorkerSpec{Name: "incidents", Owner: "Incident monitor", Enabled: h.incidents != nil, Timeout: 10}
	if m := h.incidents; m != nil {
		base := m.config
		alerts.Interval = int(base.IntervalSeconds)
		alerts.Run = func(ctx context.Context) WorkerOutcome { return h.checkIncidents(ctx, current, base) }
	}
	for _, s := range append(specs, report, alerts) {
		r := &managedWorker{spec: s, wake: make(chan struct{}, 1)}
		r.Name, r.Owner, r.Interval, r.Timeout = s.Name, s.Owner, s.Interval, s.Timeout
		r.Revision = versionID()
		r.Retry = "scheduled only"
		if s.Manual {
			r.Retry = "exponential up to 4 intervals"
		}
		if s.Name == "recovery" {
			r.Retry = "original journal only, maximum 5 attempts"
		}
		if s.Enabled {
			now := time.Now().UTC()
			r.Next = maxTime(now, s.Last.Add(time.Duration(s.Interval)*time.Second))
			r.Published, r.Source, r.Expiry = s.Last, s.Source, s.Expiry
		}
		w.jobs = append(w.jobs, r)
	}
	return w
}
func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
func (w *Workers) Run(ctx context.Context) {
	w.mu.Lock()
	if w.started {
		w.mu.Unlock()
		return
	}
	w.active, w.started = true, true
	var wg sync.WaitGroup
	for _, r := range w.jobs {
		if r.spec.Enabled {
			wg.Add(1)
			go func() { defer wg.Done(); w.watch(ctx, r) }()
		}
	}
	w.mu.Unlock()
	<-ctx.Done()
	w.mu.Lock()
	w.active = false
	w.mu.Unlock()
	wg.Wait()
}
func (w *Workers) watch(ctx context.Context, r *managedWorker) {
	for ctx.Err() == nil {
		w.mu.Lock()
		now := time.Now().UTC()
		if r.paused || now.Before(r.Next) {
			delay := time.Until(r.Next)
			if r.paused {
				delay = time.Hour
			}
			w.mu.Unlock()
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
			case <-r.wake:
			case <-timer.C:
			}
			timer.Stop()
			continue
		}
		r.busy, r.queued, r.Started, r.Revision = true, false, now, versionID()
		w.mu.Unlock()
		out := w.invoke(ctx, r.spec)
		end := time.Now().UTC()
		w.mu.Lock()
		r.busy, r.Finished, r.Failure, r.Revision = false, end, out.Failure, versionID()
		interval := time.Duration(r.Interval) * time.Second
		if out.Failure == "" {
			r.Published, r.Source, r.Expiry, r.Failures = end, out.Source, out.Expiry, 0
		} else {
			r.Failures++
			if r.spec.Manual {
				interval *= 1 << min(2, r.Failures)
			}
		}
		r.Next = now.Add(interval)
		if r.Name == "recovery" || r.Name == "sizing" || !r.Next.After(end) {
			r.Next = end.Add(interval)
		}
		w.mu.Unlock()
	}
}
func (w *Workers) invoke(parent context.Context, s WorkerSpec) WorkerOutcome {
	ctx, cancel := context.WithTimeout(parent, time.Duration(s.Timeout)*time.Second)
	defer cancel()
	if s.Manual {
		select {
		case w.heavy <- struct{}{}:
			defer func() { <-w.heavy }()
		case <-ctx.Done():
			return WorkerOutcome{Failure: "busy"}
		}
	}
	if !w.current(ctx) || ctx.Err() != nil {
		return WorkerOutcome{Failure: "authority_unavailable"}
	}
	out := s.Run(ctx)
	if ctx.Err() != nil {
		return WorkerOutcome{Failure: "timeout"}
	}
	if !w.current(ctx) {
		return WorkerOutcome{Failure: "authority_changed"}
	}
	return out
}
func (r *managedWorker) actions(now time.Time) []string {
	if !r.spec.Enabled || !r.spec.Manual || r.busy || r.queued {
		return nil
	}
	if r.paused {
		return []string{"resume"}
	}
	if now.Before(r.Next) && now.Sub(r.Finished) >= 15*time.Second && r.Failures == 0 {
		return []string{"pause", "run"}
	}
	return []string{"pause"}
}
func (w *Workers) Change(c WorkerChange) bool {
	op, err := hex.DecodeString(c.Operation)
	if err != nil || len(op) != 32 || c.Generation != w.generation {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.active {
		return false
	}
	for _, r := range w.jobs {
		if r.Name != c.Name || r.Revision != c.Revision {
			continue
		}
		now := time.Now().UTC()
		for _, a := range r.actions(now) {
			if c.Action != a {
				continue
			}
			r.paused = a == "pause"
			if a == "run" {
				r.queued = true
				r.Next = now
			}
			r.Revision = versionID()
			select {
			case r.wake <- struct{}{}:
			default:
			}
			return true
		}
	}
	return false
}
func (w *Workers) View(operator bool) WorkerView {
	now := time.Now().UTC()
	v := WorkerView{Version: 1, Generation: w.generation, At: now, Until: now.Add(10 * time.Second)}
	muted := 0
	if m := w.incidents; m != nil {
		m.mu.Lock()
		for _, i := range m.report.Rows {
			if i.Recovered == nil && (i.Muted != nil && i.Muted.After(now) || i.MaintenanceUntil != nil && i.MaintenanceUntil.After(now)) {
				muted++
			}
		}
		m.mu.Unlock()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, r := range w.jobs {
		s := r.WorkerState
		if s.Name == "incidents" {
			s.Muted = muted
		}
		if !operator {
			s.Revision = ""
		} else if w.active {
			s.Actions = r.actions(now)
		}
		if !s.Source.IsZero() && !s.Source.After(now) {
			n := int64(now.Sub(s.Source).Seconds())
			s.Age = &n
		}
		if !s.Published.IsZero() && !s.Published.After(now) {
			n := int64(now.Sub(s.Published).Seconds())
			s.Lag = &n
		}
		switch {
		case !r.spec.Enabled:
			s.State = "disabled"
		case !w.active:
			s.State = "stopped"
		case r.paused:
			s.State = "paused"
			s.Next = time.Time{}
		case r.busy:
			s.State = "running"
			s.Next = time.Time{}
			if deadline := s.Started.Add(time.Duration(s.Timeout) * time.Second); now.After(deadline) {
				s.State = "stuck"
				s.Late = int64(now.Sub(deadline).Seconds())
			}
		case now.Sub(s.Next) > time.Second:
			s.State = "overdue"
			s.Late = int64(now.Sub(s.Next).Seconds())
		case s.Failure != "":
			s.State = "failed"
		default:
			s.State = "idle"
		}
		v.Rows = append(v.Rows, s)
	}
	return v
}
func (w *Workers) metrics(out io.Writer) {
	for _, r := range w.View(false).Rows {
		for name, n := range map[string]int64{"overdue_seconds": r.Late, "failures": int64(r.Failures), "muted": int64(r.Muted), "interval_seconds": int64(r.Interval)} {
			fmt.Fprintf(out, "garm_capacity_worker_%s{worker=%q} %d\n", name, r.Name, n)
		}
		if r.Lag != nil {
			fmt.Fprintf(out, "garm_capacity_worker_lag_seconds{worker=%q} %d\n", r.Name, *r.Lag)
		}
		if r.Age != nil {
			fmt.Fprintf(out, "garm_capacity_worker_source_age_seconds{worker=%q} %d\n", r.Name, *r.Age)
		}
		fmt.Fprintf(out, "garm_capacity_worker_state{worker=%q,state=%q} 1\n", r.Name, r.State)
	}
}
