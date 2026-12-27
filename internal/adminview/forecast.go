package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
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
	Key        attemptID `json:"key"`
	Profile    string    `json:"profile,omitempty"`
	Revision   string    `json:"revision,omitempty"`
	Host       string    `json:"host,omitempty"`
	Pool       string    `json:"pool,omitempty"`
	Observed   time.Time `json:"observed_at"`
	Until      time.Time `json:"valid_until,omitzero"`
	Constraint string    `json:"constraint"`
	Confidence string    `json:"confidence"`
	Samples    int       `json:"samples"`
	Candidates int       `json:"comparable"`
	Low        int64     `json:"low_seconds,omitempty"`
	High       int64     `json:"high_seconds,omitempty"`
}
type forecastPair struct {
	Prediction forecast  `json:"prediction"`
	Started    time.Time `json:"started,omitzero"`
	Censored   bool      `json:"censored,omitempty"`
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
	cancelled := map[attemptID]bool{}
	for _, j := range feed.Recorded.Jobs {
		if t, err := time.Parse(time.RFC3339Nano, j.StartedAt); err == nil {
			starts[recordedID(j)] = t
		}
	}
	for _, a := range feed.View.Attempts {
		for _, j := range a.Jobs {
			if j.Status == "skipped" || string(j.Conclusion) == "cancelled" {
				cancelled[attemptID{a.Source, a.RepoID, a.Workflow, a.Run, a.Attempt, j.ID}] = true
			}
		}
	}
	seen := map[attemptID]bool{}
	for i := range b.Pairs {
		p := &b.Pairs[i]
		k := p.Prediction.Key
		seen[k] = true
		if !p.Started.IsZero() {
			continue
		}
		if t := starts[k]; !t.IsZero() && !t.Before(p.Prediction.Observed) && !t.After(now) {
			p.Started, p.Censored = t, false
		} else if cancelled[k] || now.Sub(p.Prediction.Observed) > 24*time.Hour || !t.IsZero() {
			p.Censored = true
		}
	}
	for _, r := range v.Rows {
		if r.High > 0 && !seen[r.Key] {
			b.Pairs = append(b.Pairs, forecastPair{Prediction: r})
			seen[r.Key] = true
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
		case pair.Started.IsZero():
			a.Pending++
		default:
			seconds := pair.Started.Sub(p.Observed).Seconds()
			a.Completed++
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
	var d durations
	seen := map[[2]string]bool{}
	for _, j := range history.Jobs {
		if j.Source != key.Source || j.Repository != key.Repo || j.Workflow != key.Workflow || j.Server != route.Host || j.Profile != route.SizeProfile || j.Revision != route.ProfileSequence {
			continue
		}
		d.candidates++
		start, e := time.Parse(time.RFC3339Nano, j.StartedAt)
		done, f := time.Parse(time.RFC3339Nano, j.CompletedAt)
		reserved, released := j.Timeline["lane_reserved"], j.Timeline["released"]
		id := [2]string{j.Run, j.Attempt}
		if e != nil || f != nil || seen[id] || reserved.IsZero() || start.Before(reserved) || !done.After(start) || released.Before(done) || released.Sub(reserved) > 7*24*time.Hour || string(j.Conclusion) != "success" {
			continue
		}
		seen[id] = true
		d.setup = append(d.setup, start.Sub(reserved))
		d.execution = append(d.execution, done.Sub(start))
		d.retirement = append(d.retirement, released.Sub(done))
	}
	return d
}

type predictedJob struct {
	reserved         bool
	service          uint32
	row              forecast
	route            admission.FleetScopeRow
	age              time.Duration
	priority, weight uint32
	times            durations
	prep             []time.Duration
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
	charges := occupancies(v, feed, upper)
	var now time.Duration
	for i := range jobs {
		if ctx.Err() != nil {
			return
		}
		p := &jobs[i]
		if !p.times.enough() || p.row.Confidence == "withheld" {
			continue
		}
		uncertain := false
		for _, prior := range jobs[:i] {
			if prior.row.Confidence == "withheld" && prior.route.PoolID != "" && (prior.route.PoolID == p.route.PoolID || prior.route.Host == p.route.Host || prior.route.RepositoryID == p.route.RepositoryID || prior.route.GroupID == p.route.GroupID) {
				uncertain = true
				break
			}
		}
		if uncertain {
			p.row.Confidence, p.row.Constraint = "withheld", "unresolved competing work"
			continue
		}
		var blocked string
		for {
			if ctx.Err() != nil {
				return
			}
			var next time.Duration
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
				if c.end > now && (next == 0 || c.end < next) {
					next = c.end
				}
			}
			reason := v.ForecastConstraint(p.route, active)
			if reason == "" {
				start := now + prep + percentileDuration(p.times.setup, upper)
				end := start + percentileDuration(p.times.execution, upper) + percentileDuration(p.times.retirement, upper)
				if start > 24*time.Hour {
					p.row.Confidence, p.row.Constraint = "withheld", "outside forecast horizon"
					break
				}
				if blocked == "" {
					blocked = "provisioning"
				}
				if prep > 0 {
					blocked = "preparation"
				}
				p.row.Constraint = blocked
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
				break
			}
			if blocked == "" {
				blocked = reason
			}
			if next == 0 {
				p.row.Constraint, p.row.Confidence = reason+" · no supported retirement time", "withheld"
				break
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
	for _, repo := range v.Policy.Repositories {
		if repo.ID == p.route.RepositoryID {
			p.weight, p.priority = max(1, repo.Weight), repo.Priority
		}
	}
	if targets := v.Policy.Targets; targets != nil && targets.Promote {
		if t, ok := targets.Resolve(p.route.GroupID, p.route.RepositoryID, key.Workflow); ok {
			p.service, p.reserved = t.Score(age, p.route.PoolID)
		}
	}
	p.times = comparable(key, p.route, feed.Recorded)
	r.Samples, r.Candidates = len(p.times.execution), p.times.candidates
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

// Prioritize aged work, then compare weighted service already received.
// Ties use exact identities and never depend on map iteration.
func rankForecasts(jobs []predictedJob, v admission.ForecastLedger) {
	used := map[string]int64{}
	for _, c := range v.Charges {
		used[v.Profiles[c.Pool].Repository] += c.Size.Runners
	}
	for i := range jobs {
		rank := func(p predictedJob) float64 { return float64(used[p.route.RepositoryID]+1) / float64(max(1, p.weight)) }
		sort.SliceStable(jobs[i:], func(a, b int) bool {
			x, y := jobs[a+i], jobs[b+i]
			if (x.age >= 30*time.Minute) != (y.age >= 30*time.Minute) {
				return x.age >= 30*time.Minute
			}
			if x.age < 30*time.Minute {
				if x.reserved != y.reserved {
					return x.reserved
				}
				if x.service != y.service {
					return x.service > y.service
				}
				if x.priority != y.priority {
					return x.priority > y.priority
				}
				if rank(x) != rank(y) {
					return rank(x) < rank(y)
				}
			}
			if x.age != y.age {
				return x.age > y.age
			}
			return x.row.Key.cohort(x.row.Key.Run, x.row.Key.Job) < y.row.Key.cohort(y.row.Key.Run, y.row.Key.Job)
		})
		used[jobs[i].route.RepositoryID]++
	}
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
			if j.ActiveQueue != nil {
				age, _ = strconv.ParseInt(j.ActiveQueue.Nanoseconds, 10, 64)
			}
			event := decisions[k]
			if counts[k] != 1 || event.RunID != "" && (event.RunID != a.Run || traceID(event.Attempt) != a.Attempt) || event.AttemptSource != "" && event.AttemptSource != a.Source {
				event = observations.Event{}
			}
			p := h.forecastJob(ledger, feed, key, time.Duration(age), event)
			if j.ActiveQueue == nil || age < 0 {
				p.row.Confidence, p.row.Constraint = "withheld", "queue age unknown"
			}
			jobs = append(jobs, p)
		}
	}
	rankForecasts(jobs, ledger)
	simulateQueue(ctx, ledger, feed, jobs, false)
	simulateQueue(ctx, ledger, feed, jobs, true)
	if ctx.Err() != nil {
		return result
	}
	for _, p := range jobs {
		r := p.row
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
