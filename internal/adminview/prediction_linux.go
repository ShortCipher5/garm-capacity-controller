package adminview

import (
	"context"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
)

type PredictionConfig struct {
	Mode     string `json:"mode"`
	Zone     string `json:"zone"`
	Pool     string `json:"pool"`
	Workflow string `json:"workflow"`
	Days     []int  `json:"days"`
	Minute   *int   `json:"schedule_minute,omitempty"`
	Standby  int    `json:"standby_seconds"`
}
type PredictionView struct {
	Generation    uint64                   `json:"generation"`
	At            time.Time                `json:"observed_at"`
	Until         time.Time                `json:"valid_until"`
	Config        PredictionConfig         `json:"config"`
	Vote          admission.PredictionVote `json:"vote"`
	Review        string                   `json:"review"`
	Scope         admission.FleetScopeRow  `json:"scope"`
	Size          admission.Resources      `json:"size"`
	Forecast      time.Time                `json:"forecast,omitzero"`
	Start         time.Time                `json:"start,omitzero"`
	Stop          time.Time                `json:"stop,omitzero"`
	Lead          int64                    `json:"lead_seconds"`
	Runs          int                      `json:"independent_runs"`
	Days          int                      `json:"matching_days"`
	Opportunities int                      `json:"opportunities"`
	Missing       int                      `json:"missed_or_missing"`
	Excluded      int                      `json:"excluded"`
	Confidence    [2]int                   `json:"confidence_percent"`
	Hits          int                      `json:"hits"`
	Misses        int                      `json:"misses"`
	Other         int                      `json:"other_transfers"`
	Active        string                   `json:"active,omitempty"`
	Unused        int64                    `json:"unused_slot_seconds"`
	Cost          admission.Resources      `json:"unused_resource_seconds"`
	Displaced     int                      `json:"overlapping_waits"`
	Delay         int64                    `json:"overlap_seconds"`
	Cold          *int64                   `json:"cold_start_seconds,omitempty"`
	Warm          *int64                   `json:"prepared_start_seconds,omitempty"`
	Saved         *int64                   `json:"estimated_saved_seconds,omitempty"`
	State         string                   `json:"state"`
	head          int64
	lease         *admission.PredictionLease
}

func (c PredictionConfig) valid() bool {
	n, e := strconv.ParseInt(c.Workflow, 10, 64)
	if e != nil || n < 1 || strconv.FormatInt(n, 10) != c.Workflow || c.Pool == "" || !slices.Contains([]string{"observe", "recommend", "automatic"}, c.Mode) || c.Zone == "" || c.Zone == "Local" || c.Standby < 60 || c.Standby > 1800 || c.Minute != nil && (*c.Minute < 0 || *c.Minute > 1439) || len(c.Days) == 0 || len(c.Days) > 7 {
		return false
	}
	if _, e = time.LoadLocation(c.Zone); e != nil {
		return false
	}
	for _, day := range c.Days {
		if day < 0 || day > 6 {
			return false
		}
	}
	return true
}
func (v *PredictionView) pattern(times []time.Time) bool {
	c := v.Config
	loc, _ := time.LoadLocation(c.Zone)
	now := v.At.In(loc)
	// One vote per local day and quarter hour, independent of matrix width.
	buckets := map[int]map[string]bool{}
	for _, at := range times {
		x := at.In(loc)
		if x.After(now) || x.Before(now.AddDate(0, 0, -28)) || !slices.Contains(c.Days, int(x.Weekday())) {
			continue
		}
		minute := 60*x.Hour() + x.Minute()
		bin := (minute / 15) * 15
		if c.Minute != nil {
			if absMinutes(minute-*c.Minute) > 7 {
				continue
			}
			bin = *c.Minute
		}
		if buckets[bin] == nil {
			buckets[bin] = map[string]bool{}
		}
		buckets[bin][x.Format(time.DateOnly)] = true
	}
	best := -1
	for minute, days := range buckets {
		if best < 0 || len(days) > len(buckets[best]) || len(days) == len(buckets[best]) && minute < best {
			best = minute
		}
	}
	if best < 0 {
		return false
	}
	var recent []bool
	for n := 0; n <= 28; n++ {
		day := now.AddDate(0, 0, -n)
		if !slices.Contains(c.Days, int(day.Weekday())) {
			continue
		}
		due := time.Date(day.Year(), day.Month(), day.Day(), best/60, best%60, 0, 0, loc)
		if !due.Add(time.Duration(c.Standby) * time.Second).Before(now) {
			continue
		}
		recent = append(recent, buckets[best][day.Format(time.DateOnly)])
		if len(recent) >= 7 {
			break
		}
	}
	v.Opportunities = len(recent)
	for _, hit := range recent {
		if hit {
			v.Days++
		} else {
			v.Missing++
		}
	}
	if n := float64(v.Opportunities); n > 0 {
		p := float64(v.Days) / n
		margin := 1.96 * math.Sqrt(p*(1-p)/n+3.8416/(4*n*n))
		v.Confidence = [2]int{max(0, int(100*(p+1.9208/n-margin)/(1+3.8416/n))), min(100, int(math.Ceil(100*(p+1.9208/n+margin)/(1+3.8416/n))))}
	}
	for n := 0; n <= 7; n++ {
		day := now.AddDate(0, 0, n)
		if !slices.Contains(c.Days, int(day.Weekday())) {
			continue
		}
		due := time.Date(day.Year(), day.Month(), day.Day(), best/60, best%60, 0, 0, loc)
		if due.Hour()*60+due.Minute() != best || !due.Add(time.Duration(c.Standby)*time.Second).After(now) {
			continue
		}
		v.Forecast = due.UTC()
		v.Start = v.Forecast.Add(-time.Duration(v.Lead) * time.Second)
		v.Stop = v.Forecast.Add(time.Duration(c.Standby) * time.Second)
		break
	}
	return v.Days >= 3 && v.Days*2 >= v.Opportunities && (recent[0] || recent[1]) && !v.Forecast.IsZero()
}
func absMinutes(x int) int { return max(x, -x) }
func (v *PredictionView) measure(history []admission.PreparationOutcome, feed reportTiming, p admission.BrokerPoolProfile, resolve func(string, string) string) []time.Time {
	var times []time.Time
	jobs := map[string]bool{}
	var cold, warm []int64
	for _, row := range history {
		if row.Job > 0 {
			jobs[ciInt(row.Job)] = true
		}
		if row.Finished.IsZero() {
			v.Active = row.State
		}
		if !row.Predicted || row.Size != p.Resources || row.Started.Before(v.At.AddDate(0, 0, -28)) {
			continue
		}
		end := row.Finished
		if end.IsZero() {
			end = v.At
		}
		if row.State == "transferred" {
			if ciInt(row.Workflow) == v.Config.Workflow {
				v.Hits++
			} else {
				v.Other++
			}
		} else {
			if row.State == "released" {
				v.Misses++
			}
			seconds := max(0, waitSeconds(end.Sub(row.Started)))
			v.Unused += seconds
			v.Cost.Runners += seconds
			v.Cost.CPU += row.Size.CPU * seconds
			v.Cost.RAM += row.Size.RAM * seconds
			v.Cost.Disk += row.Size.Disk * seconds
		}
		for _, j := range feed.Recorded.Jobs {
			if j.Server != v.Scope.Host || j.Job == ciInt(row.Job) {
				continue
			}
			q, r := j.Timeline["queued_at"], j.Timeline["lane_reserved"]
			if q.IsZero() || r.IsZero() {
				continue
			}
			if q.Before(row.Started) {
				q = row.Started
			}
			if r.After(end) {
				r = end
			}
			if r.After(q) {
				v.Displaced++
				v.Delay += waitSeconds(r.Sub(q))
			}
		}
	}
	seen := map[string]bool{}
	for _, j := range feed.Recorded.Jobs {
		if j.Workflow != v.Config.Workflow || j.Server != v.Scope.Host || resolve(j.Source, j.Repository) != p.Repository {
			continue
		}
		start, _ := time.Parse(time.RFC3339Nano, j.StartedAt)
		q, r := j.Timeline["queued_at"], j.Timeline["lane_reserved"]
		if j.Profile != p.SizeProfile || ciInt(p.Sequence) != j.Revision || j.Attempt != "1" || j.Run == "" || seen[j.Run] || q.IsZero() || r.Before(q) || start.Before(r) || start.After(v.At) || j.Conclusion != "success" || q.Before(v.At.AddDate(0, 0, -28)) {
			v.Excluded++
			continue
		}
		seen[j.Run] = true
		times = append(times, q)
		if jobs[j.Job] {
			warm = append(warm, waitSeconds(start.Sub(r)))
		} else {
			cold = append(cold, waitSeconds(start.Sub(r)))
		}
	}
	v.Runs = len(times)
	slices.Sort(cold)
	slices.Sort(warm)
	if len(cold) >= 3 {
		v.Cold = &cold[len(cold)/2]
	}
	if len(warm) > 0 {
		v.Warm = &warm[len(warm)/2]
	}
	if v.Cold != nil && v.Warm != nil {
		saved := (*v.Cold - *v.Warm) * int64(len(warm))
		v.Saved = &saved
	}
	return times
}

func (h *Handler) Prediction(ctx context.Context, gen uint64, c PredictionConfig) (PredictionView, error) {
	ledger, err := h.store.ReadForecastLedger(ctx)
	if err != nil {
		return PredictionView{}, err
	}
	now := ledger.At
	v := PredictionView{Generation: gen, At: now, Until: now.Add(30 * time.Second), Config: c, head: ledger.Head}
	vote, history, eligible, e := h.store.PredictionHistory(ctx, c.Pool)
	if e != nil {
		return v, e
	}
	v.Vote = vote
	stop := func(s string) (PredictionView, error) { v.State = s; return v, nil }
	profile := ledger.Profiles[c.Pool]
	for _, r := range ledger.Scopes.Scopes {
		if r.PoolID == c.Pool {
			v.Scope = r
			break
		}
	}
	v.Size = profile.Resources
	if !eligible || v.Scope.Status != "placements_enabled" || profile.Sequence <= 0 || h.jobRepository == nil || h.forecastRoute == nil {
		return stop("No eligible commissioned lane")
	}
	f, ok := h.reportTiming(now)
	if !ok || !now.Before(f.Recorded.Expires) || f.Recorded.Limited {
		return stop("Stale or incomplete history")
	}
	if w := h.reports; w != nil {
		f, _ = matchArrivals(f, w.state.Load().Arrivals)
		if f.Recorded.Limited {
			return stop("Conflicting queue observations")
		}
	}
	for _, end := range []time.Time{f.Recorded.Expires, f.At.Add(ciDisplayLifetime)} {
		if end.Before(v.Until) {
			v.Until = end
		}
	}
	times := v.measure(history, f, profile, h.jobRepository)
	lead := ledger.Preparations[c.Pool]
	if len(lead) >= 3 {
		v.Lead = waitSeconds(percentileDuration(slices.Clone(lead), true)) + 30
	}
	supported := v.pattern(times)
	if !supported {
		return stop("Sparse pattern, skipped schedule or changed regime")
	}
	if v.Lead < 30 || v.Lead > 1800 || v.Cold == nil {
		return stop("Unknown lead time or missing comparable cold runs")
	}
	if v.Misses >= 2 && v.Misses >= v.Hits || v.Saved != nil && *v.Saved <= v.Delay || v.Displaced > 0 && v.Saved == nil {
		return stop("Suspended after misses, displacement or startup regression")
	}
	if !ledger.Ready || ledger.Fair[v.Scope.Host].Held {
		return stop("Inventory or pressure hold")
	}
	bound := false
	for _, j := range f.Recorded.Jobs {
		if j.Workflow == c.Workflow && h.forecastRoute(j.Source, j.Repository, c.Workflow, v.Scope) {
			bound = true
			break
		}
	}
	if !bound {
		return stop("Workflow authorization unavailable")
	}
	for _, r := range ledger.Policy.Repositories {
		for _, p := range r.Pools {
			if p.ID == c.Pool && (p.WarmIdle != 0 || p.MinPrepared != 0) {
				return stop("Existing fixed standby target")
			}
		}
	}
	if c.Mode == "observe" {
		return stop("Observation only")
	}
	if c.Mode == "recommend" {
		return stop("Recommendation only")
	}
	if vote.Action == "approve" && vote.Until.Equal(v.Stop) && vote.Lead >= 30 && vote.Lead <= 1800 {
		v.Lead = vote.Lead
		v.Start = v.Forecast.Add(-time.Duration(v.Lead) * time.Second)
	}
	v.Review = notify.Hash([]any{"predict/v1", gen, c, profile.Sequence, ledger.Policy.Revision, v.Scope.Review, v.Forecast, v.Lead})
	if vote.Action != "approve" || vote.Generation != gen || vote.Binding != v.Review || !now.Before(vote.Until) || now.Before(vote.At) {
		return stop("Independent approval required for this window")
	}
	if now.Before(v.Start) {
		return stop("Approved for future window")
	}
	if !now.Before(v.Forecast) && v.Active == "" {
		return stop("Peak already reached")
	}
	if v.Active == "" {
		if reason := ledger.ForecastConstraint(v.Scope, ledger.Charges); reason != "" {
			return stop(reason)
		}
		for _, a := range f.View.Attempts {
			for _, j := range a.Jobs {
				if j.Status == "queued" {
					return stop("Queued work takes precedence")
				}
			}
		}
	}
	for _, end := range []time.Time{v.Stop, vote.Until} {
		if end.Before(v.Until) {
			v.Until = end
		}
	}
	wf, _ := strconv.ParseInt(c.Workflow, 10, 64)
	v.lease = &admission.PredictionLease{Approval: vote.Operation, Binding: v.Review, From: v.Start, Until: v.Until, Peak: v.Forecast, Workflow: wf, Generation: gen, Pool: c.Pool, Profile: profile.Sequence, Revision: ledger.Policy.Revision}
	return stop("Within approved window. Allocator must independently check demand and capacity")
}
func (h *Handler) PredictionWorker(c *PredictionConfig, gen uint64, current func(context.Context) bool) (WorkerSpec, bool) {
	s := WorkerSpec{Name: "prediction", Owner: "Preparation supervisor", Interval: 10, Timeout: 8, Enabled: c != nil}
	if c == nil {
		return s, true
	}
	if !c.valid() {
		return s, false
	}
	s.Run = func(ctx context.Context) WorkerOutcome {
		v, e := h.Prediction(ctx, gen, *c)
		if e != nil || !current(ctx) || ctx.Err() != nil || !h.store.ForecastCurrent(ctx, v.head) {
			h.store.SetPrediction(nil)
			return WorkerOutcome{Failure: "prediction_unavailable"}
		}
		h.store.SetPrediction(v.lease)
		return WorkerOutcome{Source: v.At, Expiry: v.Until}
	}
	return s, true
}
func (h *Handler) PredictionAction(ctx context.Context, leaf string, gen uint64, c PredictionConfig, a admission.PredictionVote) error {
	if gen != a.Generation {
		return admission.ErrDenied
	}
	v, e := h.Prediction(ctx, gen, c)
	if e != nil {
		return e
	}
	if a.Action == "approve" {
		if v.Review == "" || a.Binding != v.Review || !time.Now().Before(v.Forecast) || !time.Now().Before(v.Until) {
			return admission.ErrDenied
		}
		a.Lead = v.Lead
		a.Until = v.Stop
	} else if a.Action == "stop" {
		a.Binding = ""
		a.Until = time.Time{}
	} else {
		return admission.ErrDenied
	}
	return h.store.VotePrediction(ctx, leaf, v.head, a)
}
