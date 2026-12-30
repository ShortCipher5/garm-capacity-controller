package adminview

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/delivery"
	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const periodsFile = "periods.v1.json"

type PeriodSchedule struct {
	Period    string `json:"period"`
	Zone      string `json:"zone"`
	Hour      int    `json:"hour"`
	Scope     string `json:"scope"`
	Audience  string `json:"audience"`
	Recipient string `json:"recipient,omitempty"`
	Principal string `json:"principal_sha256,omitempty"`
	Retain    int    `json:"retain"`
	Mode      string `json:"mode"`
	Review    string `json:"review,omitempty"`
}

func (p PeriodSchedule) pin(site string) string {
	p.Mode = ""
	p.Review = ""
	return notify.Hash([]any{"summary/v1", site, p})
}
func (p PeriodSchedule) key() string { return p.Scope + "/" + p.Period }

var periodScope = regexp.MustCompile("^repository/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var periodPrincipal = regexp.MustCompile("^[a-f0-9]{64}$")

func validSchedules(site string, list []PeriodSchedule) bool {
	if len(list) > 16 {
		return false
	}
	seen := map[string]bool{}
	total := 0
	for _, p := range list {
		total += p.Retain
		if total > 512 {
			return false
		}
		if seen[p.key()] || p.Hour < 0 || p.Hour > 23 || p.Zone == "" || p.Zone == "Local" || p.Retain < 3 || p.Retain > 64 || !slices.Contains([]string{"daily", "weekly", "monthly"}, p.Period) || !notify.Identifier(p.Audience) || p.Recipient != "" && (!notify.Identifier(p.Recipient) || !periodPrincipal.MatchString(p.Principal)) || !slices.Contains([]string{"preview", "enabled", "cancelled"}, p.Mode) || p.Mode == "enabled" && p.Review != p.pin(site) {
			return false
		}
		if p.Scope != "fleet" && !periodScope.MatchString(p.Scope) {
			return false
		}
		if _, e := time.LoadLocation(p.Zone); e != nil {
			return false
		}
		seen[p.key()] = true
	}
	return true
}
func (p PeriodSchedule) shift(day time.Time, n int) time.Time {
	switch p.Period {
	case "monthly":
		return day.AddDate(0, n, 0)
	case "weekly":
		return day.AddDate(0, 0, 7*n)
	}
	return day.AddDate(0, 0, n)
}

// Search in UTC order. Pick the first occurrence of a repeated wall hour
// and the first available minute after a nonexistent one.
func (p PeriodSchedule) due(day time.Time, hour int) time.Time {
	guess := time.Date(day.Year(), day.Month(), day.Day(), hour, 0, 0, 0, day.Location())
	for i := -180; i <= 180; i++ {
		x := guess.Add(time.Duration(i) * time.Minute)
		if x.Year() == day.Year() && x.YearDay() == day.YearDay() && x.Hour() >= hour {
			return x.UTC()
		}
	}
	return guess.UTC()
}
func (p PeriodSchedule) window(now time.Time) (time.Time, time.Time) {
	z, _ := time.LoadLocation(p.Zone)
	x := now.In(z)
	d := time.Date(x.Year(), x.Month(), x.Day(), 12, 0, 0, 0, z)
	if p.Period == "weekly" {
		d = d.AddDate(0, 0, -(int(d.Weekday())+6)%7)
	}
	if p.Period == "monthly" {
		d = d.AddDate(0, 0, 1-d.Day())
	}
	if p.due(d, p.Hour).After(now) {
		d = p.shift(d, -1)
	}
	return d, p.due(p.shift(d, 1), p.Hour)
}

type periodJob struct {
	Objective *observedObjective `json:",omitempty"`

	At                    int64
	Repo, Attempt, Result string
	Retry                 bool
	Wait, Target          int64
}
type periodGauge struct {
	At          int64
	Used, Limit int64
	Policy      int64
	Trust       *int
	Partial     bool
}
type periodFacts struct {
	Service *weeklyService `json:",omitempty"`

	From, End                                                                                        time.Time
	Hours, Expected, Partial, Completed, Failures, Retries, Attempts, WaitSamples, Targets, Breaches int
	P95                                                                                              *int64
	Utilization                                                                                      *float64
	Outstanding                                                                                      *int64
	Opened, Recovered, Trust                                                                         *int
	Currency                                                                                         string
	Micros                                                                                           *int64
	CostRevision                                                                                     string
	Missing                                                                                          []string
	Evidence                                                                                         []string
	Actions                                                                                          []string
	Basis                                                                                            string
}
type periodEdition struct {
	Pin, Key, Revision, Replaces string
	Published                    time.Time
	Facts                        periodFacts
	Changes                      map[string]float64
}
type periodStatus struct {
	Scope, Period, Zone, Audience, Mode, Review, Problem string
	Next                                                 time.Time
	Preview                                              *periodEdition
}
type periodBook struct {
	Site      string
	Jobs      map[string]periodJob
	Samples   map[string][]periodGauge
	Incidents map[uint64][2]time.Time
	History   []periodEdition
	Previews  []string
}

func (w *reportWorker) loadPeriods(site string) (periodBook, error) {
	b := periodBook{Site: site, Jobs: map[string]periodJob{}, Samples: map[string][]periodGauge{}, Incidents: map[uint64][2]time.Time{}}
	path := filepath.Join(w.config.Directory, periodsFile)
	if _, e := os.Lstat(path); errors.Is(e, os.ErrNotExist) {
		return b, nil
	}
	raw, e := securefiles.Read(path, 16<<20)
	if e != nil || json.Unmarshal(raw, &b) != nil || b.Site != site || b.Jobs == nil || b.Samples == nil || b.Incidents == nil || len(b.History) > 1024 {
		return b, ErrConfiguration
	}
	for _, x := range b.History {
		if x.Revision != x.digest() {
			return b, ErrConfiguration
		}
	}
	return b, nil
}
func (e periodEdition) digest() string {
	return notify.Hash([]any{e.Pin, e.Key, e.Replaces, e.Facts, e.Changes})
}

// A completion may outlive the live page that supplied queued_at. Only
// recover an exact wait from the same attempt and authorized queued rule.
func (x *periodJob) retainObjective(j ciRecordedJob, sample targetSample) {
	o := periodObjective(x.Repo, j, sample)
	if x.Objective == nil {
		x.Objective = o
	} else if x.Objective.Queued == nil && o.Queued != nil {
		// A transiently unavailable target book can recover on a later poll.
		// Keep the observations made before the end of the reporting week.
		x.Objective.Queued, x.Objective.Assigned = o.Queued, o.Assigned
	}
	if x.Objective.Queued != nil {
		x.Target = x.Objective.Queued.Maximum
		if x.Wait < 0 && o.Queued != nil && *o.Queued == *x.Objective.Queued && sample.Basis == "observed_endpoints" && sample.Wait >= 0 {
			x.Wait = sample.Wait
		}
	}
}

func (h *Handler) observePeriods(b *periodBook, schedules []PeriodSchedule, v admission.ForecastLedger, f reportTiming) {
	now := v.At
	keep := now.AddDate(0, -4, 0).Unix()
	for k, x := range b.Jobs {
		if x.At < keep {
			delete(b.Jobs, k)
		}
	}
	for k, x := range b.Incidents {
		if !x[1].IsZero() && x[1].Unix() < keep {
			delete(b.Incidents, k)
		}
	}
	usable := h.jobRepository != nil && now.Before(f.Recorded.Expires)
	if usable {
		samples := map[string]targetSample{}
		if h.reports != nil {
			if targets, err := h.reports.targetHistory(); err == nil {
				for _, sample := range targets.Samples {
					samples[investmentDigest(sample.Key)] = sample
				}
			}
		}
		for _, j := range f.Recorded.Jobs {
			at, _ := time.Parse(time.RFC3339Nano, j.CompletedAt)
			repo := h.jobRepository(j.Source, j.Repository)
			if at.Unix() < keep || at.IsZero() || at.After(now) || repo == "" || j.Conclusion == "" || j.Conclusion == "cancelled" {
				continue
			}
			key := recordedID(j)
			id := investmentDigest(key)
			key.Job = ""
			x := periodJob{At: at.Unix(), Repo: repo, Attempt: investmentDigest(key), Retry: j.Attempt != "1", Result: string(j.Conclusion), Wait: -1}
			start, _ := time.Parse(time.RFC3339Nano, j.StartedAt)
			if q := j.Timeline["queued_at"]; !q.IsZero() && !start.Before(q) {
				x.Wait = waitSeconds(start.Sub(q))
			}
			if old, ok := b.Jobs[id]; ok {
				// Re-observation after an ownership transfer cannot move the
				// original attempt to another delegated report.
				if old.Repo != repo {
					continue
				}
				x.Target, x.Objective = old.Target, old.Objective
				if x.Wait < 0 {
					x.Wait = old.Wait
				}
			} else if target, ok := v.Policy.Targets.Resolve(j.GroupID, repo, j.Workflow); ok {
				x.Target = target.Max
			}
			x.retainObjective(j, samples[id])
			b.Jobs[id] = x
		}
	}
	observeClosingClasses(b, schedules, v)
	if h.incidents != nil {
		for _, r := range h.incidents.Report().Rows {
			var cleared time.Time
			if r.Recovered != nil {
				cleared = *r.Recovered
			}
			b.Incidents[r.ID] = [2]time.Time{r.Opened, cleared}
		}
	}
	var trust *int
	if h.certificates != nil {
		t := h.certificates.Read(now)
		if t.Provenance == "verified" && t.Freshness == "fresh" {
			n := 0
			for _, c := range t.Entries {
				if c.Status != "current" || c.Until.Before(now.Add(14*24*time.Hour)) {
					n++
				}
			}
			trust = &n
		}
	}
	seen := map[string]bool{}
	for _, p := range schedules {
		if seen[p.Scope] || p.Mode == "cancelled" {
			continue
		}
		seen[p.Scope] = true
		g := periodGauge{At: now.Unix(), Policy: v.Policy.Revision, Partial: !v.Ready || !usable || f.Recorded.Limited || f.Coverage != "observed_subset"}
		if p.Scope == "fleet" {
			g.Trust = trust
			g.Limit = v.Config.Global.Runners
		} else {
			for _, repo := range v.Policy.Repositories {
				if "repository/"+repo.ID == p.Scope {
					g.Limit = repo.MaxRunners
				}
			}
		}
		for _, c := range v.Charges {
			if p.Scope == "fleet" || "repository/"+v.Profiles[c.Pool].Repository == p.Scope {
				g.Used += c.Size.Runners
			}
		}
		samples := b.Samples[p.Scope]
		if len(samples) > 0 && samples[len(samples)-1].At/3600 == g.At/3600 {
			samples = samples[:len(samples)-1]
		}
		samples = append(samples, g)
		b.Samples[p.Scope] = samples[max(0, len(samples)-3000):]
	}
	for scope := range b.Samples {
		if !seen[scope] {
			delete(b.Samples, scope)
		}
	}
}
func (h *Handler) compilePeriod(ctx context.Context, p PeriodSchedule, b periodBook, day time.Time) periodFacts {
	from, to := p.due(p.shift(day, -1), 0), p.due(day, 0)
	a := periodFacts{From: from, End: to, Expected: int(to.Sub(from) / time.Hour), Evidence: []string{"workflow-detail", "chargeback"}}
	var used, limit int64
	var revisions []int64
	for _, point := range b.Samples[p.Scope] {
		if point.At < from.Unix() || point.At >= to.Unix() {
			continue
		}
		a.Hours++
		if point.Partial {
			a.Partial++
		}
		n := point.Used
		a.Outstanding = &n
		a.Trust = point.Trust
		used += n
		limit += point.Limit
		if !slices.Contains(revisions, point.Policy) {
			revisions = append(revisions, point.Policy)
		}
	}
	if limit > 0 {
		x := 100 * float64(used) / float64(limit)
		a.Utilization = &x
	}
	if a.Hours != a.Expected || a.Partial > 0 {
		a.Missing = append(a.Missing, "Incomplete hourly or job coverage")
	}
	var waits []int64
	attempts := map[string]bool{}
	for _, j := range b.Jobs {
		if j.At < from.Unix() || j.At >= to.Unix() || p.Scope != "fleet" && p.Scope != "repository/"+j.Repo {
			continue
		}
		a.Completed++
		if j.Result != "success" {
			a.Failures++
		}
		if !attempts[j.Attempt] {
			a.Attempts++
			attempts[j.Attempt] = true
			if j.Retry {
				a.Retries++
			}
		}
		if j.Wait >= 0 {
			waits = append(waits, j.Wait)
			if j.Target > 0 {
				a.Targets++
				if j.Wait > j.Target {
					a.Breaches++
				}
			}
		}
	}
	a.WaitSamples = len(waits)
	if len(waits) > 0 {
		slices.Sort(waits)
		x := waits[(95*len(waits)-1)/100]
		a.P95 = &x
	}
	if a.WaitSamples < a.Completed || a.Targets < a.Completed || a.Completed == 0 {
		a.Missing = append(a.Missing, "Incomplete queue timestamps or targets")
	}
	if p.Scope == "fleet" {
		a.Evidence = append(a.Evidence, "incidents", "trust", "playback")
		if h.incidents != nil && a.Hours > 0 {
			open, closed := 0, 0
			for _, x := range b.Incidents {
				if !x[0].Before(from) && x[0].Before(to) {
					open++
				}
				if !x[1].Before(from) && x[1].Before(to) {
					closed++
				}
			}
			a.Opened, a.Recovered = &open, &closed
		}
		if a.Trust == nil || a.Opened == nil {
			a.Missing = append(a.Missing, "Trust or incident feed unavailable")
		}
	}
	if p.Period == "weekly" {
		a.Service = weekReview(b.Jobs, p.Scope, from, to)
	}
	if p.Period == "monthly" {
		scope := p.Scope
		if scope == "fleet" {
			scope = ""
		}
		value, e := h.store.Chargeback(ctx, scope, day.AddDate(0, -1, 0).Format("2006-01"))
		if e == nil && value.Start.Equal(from) && value.End.Equal(to) && value.Unknown == 0 && value.CoverageStart.Equal(value.Start) {
			a.Currency = value.Currency
			a.Micros = &value.Spent
			a.CostRevision = value.Revision
		} else {
			a.Missing = append(a.Missing, "No fully priced matching billing month")
		}
	}
	if a.Breaches > 0 {
		a.Actions = append(a.Actions, "Review maximum waits and competing placements.")
	}
	if a.Failures > 0 {
		a.Actions = append(a.Actions, "Compare failed attempts and reruns.")
	}
	if a.Trust != nil && *a.Trust > 0 {
		a.Actions = append(a.Actions, "Review expiring roles with the trust custodian.")
	}
	if len(a.Missing) > 0 {
		a.Actions = append(a.Actions, "Verify source coverage before comparing periods.")
	}
	if len(a.Actions) == 0 {
		a.Actions = append(a.Actions, "Continue observing the same scope.")
	}
	if len(revisions) == 1 && len(a.Missing) == 0 {
		a.Basis = notify.Hash([]any{p.Scope, p.Period, a.Expected, revisions, a.Currency})
	}
	return a
}
func (h *Handler) runPeriods(ctx context.Context, f reportTiming, current func(context.Context) bool, next *reportStatus) {
	w := h.reports
	list := w.config.Schedules
	if len(list) == 0 {
		return
	}
	next.SummaryError = "publication_unavailable"
	b, e := w.loadPeriods(next.History.Site)
	if e != nil {
		return
	}
	v, e := h.store.ReadForecastLedger(ctx)
	if e != nil {
		return
	}
	h.observePeriods(&b, list, v, f)
	if len(b.Jobs) > 36000 || len(b.Incidents) > 10000 {
		return
	}
	previews := b.Previews
	b.Previews = nil
	var status []periodStatus
	var keep []periodEdition
	for _, p := range list {
		pin := p.pin(b.Site)
		day, due := p.window(v.At)
		st := periodStatus{Scope: p.Scope, Period: p.Period, Zone: p.Zone, Audience: p.Audience, Review: pin, Mode: p.Mode, Next: due}
		var rows []periodEdition
		for _, x := range b.History {
			if strings.HasPrefix(x.Key, p.key()+"/") {
				rows = append(rows, x)
			}
		}
		if p.Mode == "enabled" && !slices.Contains(previews, pin) {
			next.SummaryError = "preview_required"
			return
		}
		if p.Mode != "cancelled" {
			b.Previews = append(b.Previews, pin)
			for back := 2; back >= 0; back-- {
				if p.Mode == "preview" && back > 0 {
					continue
				}
				d := p.shift(day, -back)
				key := p.key() + "/" + d.Format("2006-01-02")
				x := periodEdition{Key: key, Pin: pin, Published: v.At, Facts: h.compilePeriod(ctx, p, b, d)}
				var last *periodEdition
				for i := len(rows) - 1; i >= 0; i-- {
					if rows[i].Key == key {
						last = &rows[i]
						x.Replaces = last.Revision
						break
					}
				}
				comparable := false
				for i := len(rows) - 1; i >= 0; i-- {
					prev := rows[i]
					if prev.Facts.End.Equal(x.Facts.From) && prev.Pin == pin {
						comparable = true
						a, c := x.Facts, prev.Facts
						if a.Basis != "" && a.Basis == c.Basis && a.P95 != nil && c.P95 != nil {
							x.Changes = map[string]float64{"p95_seconds": float64(*a.P95 - *c.P95), "completed": float64(a.Completed - c.Completed), "breaches": float64(a.Breaches - c.Breaches)}
							if a.Micros != nil && c.Micros != nil {
								x.Changes["cost_micros"] = float64(*a.Micros - *c.Micros)
							}
						}
						break
					}
				}
				x.Revision = x.digest()
				if p.Mode == "preview" {
					st.Preview = &x
					continue
				}
				if last != nil && last.Pin == pin && notify.Hash(last.Facts) == notify.Hash(x.Facts) && (!comparable || notify.Hash(last.Changes) == notify.Hash(x.Changes)) {
					continue
				}
				rows = append(rows, x)
			}
		} else {
			st.Next = time.Time{}
		}
		status = append(status, st)
		// Keep the newest revision of each recent window before filling
		// remaining space with correction history.
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].Facts.End.After(rows[j].Facts.End) })
		selected := map[int]bool{}
		for i := range rows {
			if len(selected) < 3 && (i+1 == len(rows) || rows[i+1].Key != rows[i].Key) {
				selected[i] = true
			}
		}
		var order []int
		for i := range rows {
			order = append(order, i)
		}
		sort.SliceStable(order, func(i, j int) bool { return rows[order[i]].Published.After(rows[order[j]].Published) })
		for _, i := range order {
			if len(selected) >= p.Retain {
				break
			}
			selected[i] = true
		}
		for i, x := range rows {
			if selected[i] {
				keep = append(keep, x)
			}
		}
	}
	b.History = keep
	if w.publish(ctx, periodsFile, b, 16<<20, current) != nil {
		return
	}
	next.Publications = b.History
	next.Schedules = status
	next.SummaryError = ""
}

func (h *Handler) Periods(ctx context.Context, team *admission.TeamView) (any, error) {
	if h.reports == nil || len(h.reports.config.Schedules) == 0 {
		return nil, ErrConfiguration
	}
	now := time.Now().UTC()
	until := now.Add(time.Minute)
	if team != nil && time.Unix(team.Expires, 0).Before(until) {
		until = time.Unix(team.Expires, 0)
	}
	st := h.reports.state.Load()
	var status []periodStatus
	var history []periodEdition
	problem := st.Error
	if problem == "" {
		problem = st.SummaryError
	}
	if now.Before(st.Attempt) || now.Sub(st.Attempt) > 2*time.Duration(h.reports.config.Interval)*time.Second {
		problem = "report_worker_stale"
	}
	include := map[string]bool{}
	for _, s := range st.Schedules {
		if team != nil {
			if team.Scope != s.Scope || s.Mode == "preview" {
				continue
			}
			s.Review = ""
			s.Audience = ""
		}
		include[s.Scope+"/"+s.Period] = true
		status = append(status, s)
	}
	var csvText strings.Builder
	c := csv.NewWriter(&csvText)
	c.Write([]string{"period", "revision", "replaces", "from", "end", "hours", "expected", "completed", "failed", "attempts", "retries", "p95_seconds", "target_samples", "breaches", "utilization_pct", "outstanding", "opened", "recovered", "expiring", "cost_micros", "currency", "missing"})
	field := func(x any) string {
		b, _ := json.Marshal(x)
		if string(b) == "null" {
			return ""
		}
		return string(b)
	}
	for _, x := range st.Publications {
		k := strings.LastIndexByte(x.Key, '/')
		if k < 0 || !include[x.Key[:k]] {
			continue
		}
		a := x.Facts
		history = append(history, x)
		c.Write([]string{x.Key, x.Revision, x.Replaces, a.From.Format(time.RFC3339), a.End.Format(time.RFC3339), field(a.Hours), field(a.Expected), field(a.Completed), field(a.Failures), field(a.Attempts), field(a.Retries), field(a.P95), field(a.Targets), field(a.Breaches), field(a.Utilization), field(a.Outstanding), field(a.Opened), field(a.Recovered), field(a.Trust), field(a.Micros), a.Currency, strings.Join(a.Missing, " / ")})
	}
	c.Flush()
	if ctx.Err() != nil || c.Error() != nil {
		return nil, ErrConfiguration
	}
	return map[string]any{"version": 1, "observed_at": now, "valid_until": until, "schedules": status, "history": history, "last_error": problem, "csv": csvText.String(), "last_run": st.Attempt}, nil
}

func (h *Handler) periodNotices(now time.Time) []delivery.Notice {
	w := h.reports
	if w == nil {
		return nil
	}
	st := w.state.Load()
	if st == nil || st.Error != "" || st.SummaryError != "" || now.Before(st.Attempt) || now.Sub(st.Attempt) > 2*time.Duration(w.config.Interval)*time.Second {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var out []delivery.Notice
	for _, p := range w.config.Schedules {
		if p.Mode != "enabled" || p.Recipient == "" {
			continue
		}
		t, e := h.store.TeamRead(ctx, h.fleetPolicyGeneration, p.Principal, nil)
		if e != nil || !(t.Role == "fleet_admin" && p.Scope == "fleet" || t.Role == "repository_admin" && t.Scope == p.Scope && h.features != nil && h.features.Team) || !h.store.TeamCurrent(ctx, t, p.Principal) {
			continue
		}
		seen := map[string]bool{}
		for i := len(st.Publications) - 1; i >= 0; i-- {
			x := st.Publications[i]
			if !strings.HasPrefix(x.Key, p.key()+"/") || seen[x.Key] {
				continue
			}
			seen[x.Key] = true
			if x.Pin != p.Review || now.Before(x.Published) || now.Sub(x.Published) >= 24*time.Hour {
				continue
			}
			label := map[string]string{"daily": "Daily", "weekly": "Weekly", "monthly": "Monthly"}[p.Period]
			out = append(out, delivery.Notice{Key: x.Revision, Kind: "report", Recipient: p.Recipient, Audience: p.Audience, Revision: x.Pin, Summary: label + " report available", At: x.Published, Until: x.Published.Add(24 * time.Hour)})
		}
	}
	return out
}
