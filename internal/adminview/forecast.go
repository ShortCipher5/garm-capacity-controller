package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type ForecastRoute func(string, string, string, admission.FleetScopeRow) bool

func (h *Handler) SetJobRepository(resolve func(string, string) string) { h.jobRepository = resolve }
func (h *Handler) SetForecastRoute(r ForecastRoute)                     { h.forecastRoute = r }

type attemptID struct {
	Source   string `json:"source"`
	Repo     string `json:"repo"`
	Workflow string `json:"workflow"`
	Run      string `json:"run"`
	Attempt  string `json:"attempt"`
	Job      string `json:"job"`
}

func recordedID(j ciRecordedJob) attemptID {
	return attemptID{j.Source, j.Repository, j.Workflow, j.Run, j.Attempt, j.Job}
}
func (a attemptID) cohort(profile, revision string) string {
	return strings.Join([]string{a.Source, a.Repo, a.Workflow, profile, revision}, "/")
}

type forecast struct {
	Key        attemptID      `json:"key"`
	Profile    string         `json:"profile,omitempty"`
	Revision   string         `json:"revision,omitempty"`
	Host       string         `json:"host,omitempty"`
	Pool       string         `json:"pool,omitempty"`
	Observed   time.Time      `json:"observed_at"`
	Until      time.Time      `json:"valid_until,omitzero"`
	Constraint string         `json:"constraint"`
	Confidence string         `json:"confidence"`
	Samples    int            `json:"samples"`
	Candidates int            `json:"comparable"`
	Excluded   map[string]int `json:"excluded,omitempty"`
	Elapsed    *int64         `json:"elapsed_seconds,omitempty"`
	Low        int64          `json:"low_seconds,omitempty"`
	High       int64          `json:"high_seconds,omitempty"`
}
type forecastPair struct {
	Prediction forecast  `json:"prediction"`
	Started    time.Time `json:"started,omitzero"`
	Censored   bool      `json:"censored,omitempty"`
	Skipped    bool      `json:"skipped,omitempty"`
	Conflict   bool      `json:"conflict,omitempty"`
	Corrected  bool      `json:"corrected,omitempty"`
}
type forecastBook struct {
	Site  string         `json:"site"`
	Pairs []forecastPair `json:"pairs"`
}
type accuracy struct {
	Completed int     `json:"completed"`
	Inside    int     `json:"inside"`
	Censored  int     `json:"censored"`
	Pending   int     `json:"pending"`
	Conflicts int     `json:"conflicts"`
	Corrected int     `json:"corrected"`
	MAE       float64 `json:"mean_absolute_error_seconds"`
}
type forecastView struct {
	Head     int64                `json:"-"`
	Feed     time.Time            `json:"feed_at,omitzero"`
	Rows     []forecast           `json:"rows"`
	Accuracy map[string]*accuracy `json:"accuracy"`
	Status   string               `json:"status"`
}

const forecastFile = "forecasts.v1.json"

func (w *reportWorker) loadPairs(site string) (forecastBook, error) {
	book := forecastBook{Site: site}
	path := filepath.Join(w.config.Directory, forecastFile)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return book, nil
	}
	b, err := securefiles.Read(path, 4<<20)
	if err != nil || json.Unmarshal(b, &book) != nil || book.Site != site || len(book.Pairs) > 4096 {
		return book, ErrConfiguration
	}
	return book, nil
}
func (b *forecastBook) update(feed reportTiming, v *forecastView, now time.Time) {
	starts := map[attemptID]time.Time{}
	cancelled, skipped, conflict := map[attemptID]bool{}, map[attemptID]bool{}, map[attemptID]bool{}
	for _, j := range feed.Recorded.Jobs {
		k := recordedID(j)
		if j.StartedAt == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, j.StartedAt)
		if err != nil || t.IsZero() || t.After(now) || !starts[k].IsZero() && !starts[k].Equal(t) {
			conflict[k] = true
			continue
		}
		starts[k] = t.UTC()
	}
	for _, a := range feed.View.Attempts {
		for _, j := range a.Jobs {
			k := attemptID{a.Source, a.RepoID, a.Workflow, a.Run, a.Attempt, j.ID}
			if j.Status == "skipped" || j.Conclusion == "skipped" {
				skipped[k] = true
			}
			if j.Status == "cancelled" || j.Conclusion == "cancelled" {
				cancelled[k] = true
			}
		}
	}
	seen := map[attemptID]bool{}
	pairs := b.Pairs[:0]
	for _, pair := range b.Pairs {
		if !seen[pair.Prediction.Key] {
			pairs = append(pairs, pair)
			seen[pair.Prediction.Key] = true
		}
	}
	b.Pairs = pairs
	for _, r := range v.Rows {
		if r.High > 0 && !seen[r.Key] {
			// Persist just the original interval and cohort, not the display audit.
			r.Excluded, r.Elapsed = nil, nil
			b.Pairs = append(b.Pairs, forecastPair{Prediction: r})
			seen[r.Key] = true
		}
	}
	for i := range b.Pairs {
		p := &b.Pairs[i]
		k := p.Prediction.Key
		t := starts[k]
		p.Skipped = p.Skipped || skipped[k]
		switch {
		case p.Conflict || conflict[k] || p.Skipped && (!p.Started.IsZero() || !t.IsZero()) ||
			!t.IsZero() && (t.Before(p.Prediction.Observed) || !p.Started.IsZero() && !p.Started.Equal(t)):
			p.Conflict, p.Censored = true, true
		case !t.IsZero():
			p.Corrected = p.Corrected || p.Censored
			p.Started, p.Censored = t, false
		case p.Started.IsZero() && (cancelled[k] || p.Skipped || now.Sub(p.Prediction.Observed) > 24*time.Hour):
			p.Censored = true
		}
	}
	b.Pairs = b.Pairs[max(0, len(b.Pairs)-4096):]
	v.Accuracy = map[string]*accuracy{}
	for _, pair := range b.Pairs {
		p := pair.Prediction
		key := p.Key.cohort(p.Profile, p.Revision)
		a := v.Accuracy[key]
		if a == nil {
			a = &accuracy{}
			v.Accuracy[key] = a
		}
		switch {
		case pair.Censored:
			a.Censored++
			if pair.Conflict {
				a.Conflicts++
			}
		case pair.Started.IsZero():
			a.Pending++
		default:
			seconds := pair.Started.Sub(p.Observed).Seconds()
			a.Completed++
			if pair.Corrected {
				a.Corrected++
			}
			if seconds >= float64(p.Low) && seconds <= float64(p.High) {
				a.Inside++
			}
			a.MAE += math.Abs(seconds - float64(p.Low+p.High)/2)
		}
	}
	for _, a := range v.Accuracy {
		if a.Completed != 0 {
			a.MAE /= float64(a.Completed)
		}
	}
}

type durations struct {
	setup, execution, retirement []time.Duration
	candidates                   int
	excluded                     map[string]int
}

func (d durations) enough() bool { return len(d.execution) >= 3 }
func percentileDuration(values []time.Duration, upper bool) time.Duration {
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	n := len(values)
	if upper {
		return values[n-1-(n-1)/10]
	}
	return values[(n-1)/10]
}
func comparable(key attemptID, route admission.FleetScopeRow, history ciRecordedHistory) durations {
	d := durations{excluded: map[string]int{}}
	type sample struct {
		run, attempt, job string
		times             [3]time.Duration
	}
	var valid []sample
	for _, j := range history.Jobs {
		if j.Source != key.Source || j.Repository != key.Repo || j.Workflow != key.Workflow || j.Server != route.Host || j.Profile != route.SizeProfile || j.Revision != route.ProfileSequence {
			continue
		}
		d.candidates++
		start, e := time.Parse(time.RFC3339Nano, j.StartedAt)
		done, f := time.Parse(time.RFC3339Nano, j.CompletedAt)
		reserved, released := j.Timeline["lane_reserved"], j.Timeline["released"]
		switch {
		case j.Conclusion != "success":
			d.excluded["unsuccessful"]++
		case e != nil || f != nil || reserved.IsZero():
			d.excluded["missing_timing"]++
		case released.IsZero():
			d.excluded["missing_retirement"]++
		case start.Before(reserved) || !done.After(start) || released.Before(done) || released.Sub(reserved) > 7*24*time.Hour:
			d.excluded["invalid_timeline"]++
		default:
			valid = append(valid, sample{j.Run, j.Attempt, j.Job, [3]time.Duration{start.Sub(reserved), done.Sub(start), released.Sub(done)}})
		}
	}
	// Select one complete sibling by immutable string ID, preserving the
	// joint durations even when the provider reverses a page of results.
	sort.Slice(valid, func(i, j int) bool {
		a, b := valid[i], valid[j]
		if a.run != b.run {
			return a.run < b.run
		}
		if a.attempt != b.attempt {
			return a.attempt < b.attempt
		}
		if a.job != b.job {
			return a.job < b.job
		}
		return slices.Compare(a.times[:], b.times[:]) < 0
	})
	for i, s := range valid {
		if i > 0 && valid[i-1].run == s.run && valid[i-1].attempt == s.attempt {
			if valid[i-1].job == s.job {
				d.excluded["duplicate"]++
			} else {
				d.excluded["sibling"]++
			}
			continue
		}
		d.setup = append(d.setup, s.times[0])
		d.execution = append(d.execution, s.times[1])
		d.retirement = append(d.retirement, s.times[2])
	}
	return d
}

type predictedJob struct {
	row   forecast
	route admission.FleetScopeRow
	age   time.Duration

	times durations
	prep  []time.Duration
}
type projectedCharge struct {
	charge admission.OutstandingCharge
	end    time.Duration
}

func occupancies(v admission.ForecastLedger, feed reportTiming, upper bool) []projectedCharge {
	charges := []projectedCharge{}
	for _, c := range v.Charges {
		var end time.Duration
		if c.State == "running" && c.Lane != nil && c.Stage == "assigned" {
			l := c.Lane
			for _, j := range feed.Recorded.Jobs {
				if j.Job != l.JobID || j.Run != l.RunID || j.Attempt != l.Attempt || j.Repository != l.RepositoryID || j.Workflow != l.WorkflowID || j.Runner != l.RunnerID || j.Server != c.Host || j.CompletedAt != "" {
					continue
				}
				start, err := time.Parse(time.RFC3339Nano, j.StartedAt)
				if err != nil || start.After(v.At) {
					continue
				}
				for _, route := range v.Scopes.Scopes {
					if route.Host != c.Host || route.PoolID != c.Pool || route.ProfileSequence != j.Revision {
						continue
					}
					d := comparable(recordedID(j), route, feed.Recorded)
					if d.enough() {
						runtime := percentileDuration(d.execution, upper)
						if v.At.Sub(start) < percentileDuration(d.execution, true) {
							end = max(time.Second, runtime-v.At.Sub(start)) + percentileDuration(d.retirement, upper)
						}
					}
				}
			}
		}
		charges = append(charges, projectedCharge{c, end})
	}
	return charges
}

// Project only witnessed, comparable workloads. A zero end retains the charge
// throughout the simulation. Nothing in this model changes an actual lease.
func simulateQueue(ctx context.Context, v admission.ForecastLedger, feed reportTiming, jobs []predictedJob, upper bool) {
	traceQueue(ctx, v, feed, jobs, upper, nil)
}

// Optional in-memory instrumentation for synthetic differential replay.
// Private attempt keys never enter a report.
type projectionStep struct {
	lane, blocked  string
	start, release time.Duration
}

type projectionTrace map[attemptID]projectionStep

func (trace projectionTrace) block(key attemptID, reason string) {
	if trace != nil && reason != "" && trace[key].blocked == "" {
		trace[key] = projectionStep{blocked: reason}
	}
}

func (trace projectionTrace) place(key attemptID, lane string, start, release time.Duration) {
	if trace != nil {
		trace[key] = projectionStep{lane, trace[key].blocked, start, release}
	}
}

func traceQueue(ctx context.Context, v admission.ForecastLedger, feed reportTiming, jobs []predictedJob, upper bool, trace projectionTrace) {
	charges := occupancies(v, feed, upper)
	var now time.Duration
	done := make([]bool, len(jobs))
	blocked := make([]string, len(jobs))
	for {
		var next time.Duration
		var live []admission.OutstandingCharge
		for _, c := range charges {
			if c.end > 0 && c.end <= now {
				continue
			}
			live = append(live, c.charge)
			if c.end > now && (next == 0 || c.end < next) {
				next = c.end
			}
		}
		usage := v.ProjectionUsage(live)
		type entry struct {
			index int
			rank  capacitybroker.ProjectionRank
		}
		var order []entry
		for i, p := range jobs {
			if !done[i] {
				order = append(order, entry{i, usage.Rank(p.route, p.row.Key.Workflow, p.age+now)})
			}
		}
		sort.SliceStable(order, func(i, j int) bool {
			x, y := order[i], order[j]
			if x.rank.Precedes(y.rank) {
				return true
			}
			if y.rank.Precedes(x.rank) {
				return false
			}
			a, b := jobs[x.index].row.Key, jobs[y.index].row.Key
			return a.cohort(a.Run, a.Attempt+"/"+a.Job) < b.cohort(b.Run, b.Attempt+"/"+b.Job)
		})
		placed := false
		var uncertain []admission.FleetScopeRow
		for _, candidate := range order {
			if ctx.Err() != nil {
				return
			}
			i := candidate.index
			p := &jobs[i]
			if !p.times.enough() || p.row.Confidence == "withheld" {
				if p.route.PoolID != "" {
					uncertain = append(uncertain, p.route)
				}
				continue
			}
			if slices.ContainsFunc(uncertain, func(r admission.FleetScopeRow) bool {
				return r.PoolID == p.route.PoolID || r.Host == p.route.Host || r.RepositoryID == p.route.RepositoryID || r.GroupID != "" && r.GroupID == p.route.GroupID
			}) {
				p.row.Confidence, p.row.Constraint = "withheld", "unresolved competing work"
				uncertain = append(uncertain, p.route)
				continue
			}
			active := []admission.OutstandingCharge{}
			prep := time.Duration(0)
			for _, c := range charges {
				if c.end > 0 && c.end <= now {
					continue
				}
				if c.charge.Pool == p.route.PoolID && c.charge.Kind == "preparation" {
					if c.charge.State == "prepared" {
						continue
					}
					if c.charge.State == "preparing" && len(p.prep) >= 3 && !c.charge.Since.IsZero() {
						elapsed := v.At.Sub(c.charge.Since) + now
						if elapsed >= 0 && elapsed < percentileDuration(p.prep, true) {
							prep = max(time.Duration(0), percentileDuration(p.prep, upper)-elapsed)
							continue
						}
					}
				}
				active = append(active, c.charge)
			}
			reason := v.ForecastConstraint(p.route, active)
			trace.block(p.row.Key, reason)
			if reason == "" {
				start := now + prep + percentileDuration(p.times.setup, upper)
				end := start + percentileDuration(p.times.execution, upper) + percentileDuration(p.times.retirement, upper)
				if start > 24*time.Hour {
					p.row.Confidence, p.row.Constraint = "withheld", "outside forecast horizon"
					uncertain = append(uncertain, p.route)
					continue
				}
				if blocked[i] == "" {
					blocked[i] = "provisioning"
				}
				if prep > 0 {
					blocked[i] = "preparation"
				}
				p.row.Constraint = blocked[i]
				if upper {
					p.row.High = max(1, int64(math.Ceil(start.Seconds())))
				} else {
					p.row.Low = int64(start / time.Second)
				}
				remaining := charges[:0]
				for _, c := range charges {
					if c.charge.Kind != "preparation" || c.charge.Pool != p.route.PoolID {
						remaining = append(remaining, c)
					}
				}
				profile := v.Profiles[p.route.PoolID]
				charges = append(remaining, projectedCharge{admission.OutstandingCharge{Host: p.route.Host, Pool: p.route.PoolID, Size: profile.Resources}, end})
				trace.place(p.row.Key, p.route.PoolID, start, end)
				done[i], placed = true, true
				break
			}
			if blocked[i] == "" {
				blocked[i] = reason
			}
			if next == 0 {
				p.row.Constraint, p.row.Confidence = reason+" · no supported retirement time", "withheld"
				uncertain = append(uncertain, p.route)
			}
		}
		if !placed {
			if next == 0 || len(order) == 0 {
				return
			}
			now = next
		}
	}
}

func (h *Handler) forecastJob(v admission.ForecastLedger, feed reportTiming, key attemptID, age time.Duration, event observations.Event) predictedJob {
	p := predictedJob{row: forecast{Key: key, Observed: v.At, Confidence: "withheld", Constraint: "missing or stale route observation"}, age: age}
	r := &p.row
	d := event.Decision
	if !h.provision || !v.Ready {
		r.Constraint = "writer or inventory unavailable"
		return p
	}
	if h.forecastRoute == nil || d == nil || d.SnapshotAt == nil || d.SnapshotValidUntil == nil || d.SnapshotAt.After(v.At) || !d.SnapshotValidUntil.After(v.At) || d.PolicyRevision != ciInt(v.Policy.Revision) {
		return p
	}
	r.Until = *d.SnapshotValidUntil
	for _, deadline := range []time.Time{feed.At.Add(ciDisplayLifetime), feed.Recorded.Expires} {
		if deadline.Before(r.Until) {
			r.Until = deadline
		}
	}
	if feed.Coverage == "bounded_partial" || feed.Recorded.Limited || !r.Until.After(v.At) {
		r.Constraint = "incomplete or expired history"
		return p
	}
	var routes []admission.FleetScopeRow
	for _, c := range d.Candidates {
		allowed := true
		for _, reason := range c.Reasons {
			switch reason {
			case "Group profile ceiling", "Pool resource budget", "Pool stopped or at its effective maximum", "Repository maximum", "Fleet budget", "Host heavy runner limit reached", "Group membership or shared ceiling", "Host CPU", "Host memory", "Host storage", "Host runner slots", "Prepared transfer proposed":
			default:
				if !strings.HasPrefix(reason, "Other pools losing") && !strings.HasPrefix(reason, "Shared server preference") {
					allowed = false
				}
			}
		}
		if !allowed || c.Eligible == nil || !*c.Eligible && len(c.Reasons) == 0 {
			continue
		}
		for _, s := range v.Scopes.Scopes {
			if s.PoolID == c.Pool && s.Host == c.Server && s.SizeProfile == c.Profile && s.GroupID == c.Group && s.Status == "placements_enabled" && h.forecastRoute(key.Source, key.Repo, key.Workflow, s) {
				routes = append(routes, s)
			}
		}
	}
	if len(routes) != 1 {
		r.Constraint = "no eligible host"
		if len(routes) > 1 {
			r.Constraint = "ambiguous routes"
		}
		return p
	}
	p.route = routes[0]
	r.Host, r.Pool, r.Profile, r.Revision = p.route.Host, p.route.PoolID, p.route.SizeProfile, p.route.ProfileSequence
	for _, host := range v.Config.Hosts {
		if host.Mode == "enabled" {
			if deadline := host.ObservedAt.Add(v.Config.MaxObservationAge); deadline.Before(r.Until) {
				r.Until = deadline
			}
		}
	}
	if !r.Until.After(v.At) {
		r.Constraint = "expired inventory"
		return p
	}
	for _, c := range v.Charges {
		if c.Lane != nil && c.Lane.RepositoryID == key.Repo && c.Lane.JobID == key.Job {
			r.Constraint = "existing original awaiting assignment"
			return p
		}
		if c.Host == r.Host && (c.Condition == "conflict" || c.Condition == "missing" || c.Condition == "ownership" || c.Condition == "retiring") {
			r.Constraint = "unresolved ownership or retirement"
			return p
		}
	}
	p.times = comparable(key, p.route, feed.Recorded)
	r.Samples, r.Candidates, r.Excluded = len(p.times.execution), p.times.candidates, p.times.excluded
	if !p.times.enough() {
		r.Constraint = "insufficient comparable history"
		return p
	}
	p.prep = v.Preparations[r.Pool]
	r.Confidence = "limited"
	if r.Samples >= 10 && r.Samples*5 >= 4*r.Candidates {
		r.Confidence = "higher"
	}
	return p
}

func (h *Handler) buildForecasts(ctx context.Context, feed reportTiming, current func(context.Context) bool, targets *targetView) forecastView {
	result := forecastView{Feed: feed.At, Status: "unavailable", Rows: []forecast{}}
	w := h.reports
	if feed.At.IsZero() {
		return result
	}
	ledger, err := h.store.ReadForecastLedger(ctx)
	if err != nil || len(ledger.Charges) > 10000 {
		return result
	}
	result.Head = ledger.Head
	type match = decisionKey
	decisions := map[match]observations.Event{}
	if h.observations != nil {
		simulated := false
		page, err := h.observations.Query(ctx, observations.Filter{Kind: "decision", Synthetic: &simulated, Limit: observations.MaxBatch, From: ledger.At.Add(-time.Minute)})
		if err == nil {
			for _, e := range page.Events {
				k := match{e.Repository, e.Workflow, e.JobID}
				if e.Source == "stock-lane-planner" && e.Confidence == "controller" && e.Decision != nil && e.ObservedAt.After(decisions[k].ObservedAt) && !e.ObservedAt.After(ledger.At) {
					decisions[k] = e
				}
			}
		}
	}
	var jobs []predictedJob
	counts := map[match]int{}
	for _, a := range feed.View.Attempts {
		for _, j := range a.Jobs {
			if j.Status == "queued" {
				counts[match{a.RepoID, a.Workflow, j.ID}]++
			}
		}
	}
	for _, a := range feed.View.Attempts {
		for _, j := range a.Jobs {
			if j.Status != "queued" {
				continue
			}
			key := attemptID{a.Source, a.RepoID, a.Workflow, a.Run, a.Attempt, j.ID}
			k := match{a.RepoID, a.Workflow, j.ID}
			var age int64
			var ageErr error
			if j.ActiveQueue != nil {
				age, ageErr = strconv.ParseInt(j.ActiveQueue.Nanoseconds, 10, 64)
			}
			event := decisions[k]
			if counts[k] != 1 || event.RunID != "" && (event.RunID != a.Run || traceID(event.Attempt) != a.Attempt) || event.AttemptSource != "" && event.AttemptSource != a.Source {
				event = observations.Event{}
			}
			p := h.forecastJob(ledger, feed, key, time.Duration(age), event)
			if j.ActiveQueue == nil || ageErr != nil || age < 0 {
				p.row.Confidence, p.row.Constraint = "withheld", "queue age unknown"
			} else {
				seconds := age / int64(time.Second)
				p.row.Elapsed = &seconds
			}
			jobs = append(jobs, p)
		}
	}

	low := slices.Clone(jobs)
	simulateQueue(ctx, ledger, feed, low, false)
	simulateQueue(ctx, ledger, feed, jobs, true)
	if ctx.Err() != nil {
		return result
	}
	for i, p := range jobs {
		r := p.row
		r.Low = low[i].row.Low
		if low[i].row.Confidence == "withheld" {
			r.Confidence, r.Constraint = "withheld", low[i].row.Constraint
		}
		if r.Confidence == "withheld" || r.High <= 0 || r.High < r.Low || !time.Now().Before(r.Until) {
			r.Confidence = "withheld"
			r.Low, r.High = 0, 0
		}
		result.Rows = append(result.Rows, r)
	}
	*targets = h.buildTargets(ctx, ledger, feed, result.Rows, decisions, current)
	book, err := w.loadPairs(w.state.Load().History.Site)
	if err != nil {
		return forecastView{Status: "history unavailable"}
	}
	book.update(feed, &result, ledger.At)
	if !h.store.ForecastCurrent(ctx, ledger.Head) {
		return forecastView{Status: "ledger changed"}
	}
	if err := w.publish(ctx, forecastFile, book, 4<<20, current); err != nil {
		return forecastView{Status: "history publication failed"}
	}
	result.Status = "observed"
	return result
}

func (h *Handler) readForecasts(ctx context.Context) (any, error) {
	if h.reports == nil {
		return forecastView{Status: "reporting disabled"}, nil
	}
	v := h.reports.state.Load().Forecasts
	if v.Status != "observed" {
		if v.Status == "" {
			v.Status = "awaiting observation"
		}
		return v, nil
	}
	now := time.Now().UTC()
	feed, ok := h.reportTiming(now)
	if !ok || !feed.At.Equal(v.Feed) || !h.reportingView(now).Fresh || !h.store.ForecastCurrent(ctx, v.Head) {
		v.Rows = nil
		v.Status = "stale inputs"
		return v, nil
	}
	v.Rows = append([]forecast{}, v.Rows...)
	for i, r := range v.Rows {
		if r.High > 0 && !now.Before(r.Until) {
			v.Rows[i].Confidence, v.Rows[i].Constraint = "withheld", "expired observation"
			v.Rows[i].Low, v.Rows[i].High = 0, 0
		}
	}
	return v, nil
}

// RequestInputs is private writer input. Only aggregate impact reaches a
// reviewer. The full attempt identity participates in the evidence digest.
func (h *Handler) RequestInputs(routes admission.TeamRoutes, maintenance bool) admission.TeamInputs {
	in := admission.TeamInputs{Routes: routes, Maintenance: maintenance}
	now := time.Now().UTC()
	feed, ok := h.reportTiming(now)
	if !ok || h.jobRepository == nil {
		return in
	}
	in.Observed = feed.At
	estimates := map[attemptID]forecast{}
	if h.reports != nil {
		f := h.reports.state.Load().Forecasts
		if f.Status == "observed" && f.Feed.Equal(feed.At) && h.reportingView(now).Fresh {
			for _, r := range f.Rows {
				if now.Before(r.Until) {
					estimates[r.Key] = r
				}
			}
		}
	}
	for _, a := range feed.View.Attempts {
		for _, job := range a.Jobs {
			if job.Status != "queued" {
				continue
			}
			k := attemptID{a.Source, a.RepoID, a.Workflow, a.Run, a.Attempt, job.ID}
			r := estimates[k]
			repo := h.jobRepository(a.Source, a.RepoID)
			if repo == "" {
				in.Observed = time.Time{}
			}
			in.Jobs = append(in.Jobs, admission.TeamDemand{Repository: repo, Pool: r.Pool, Key: catalogueHash(k), Low: r.Low, High: r.High})
		}
	}
	return in
}
