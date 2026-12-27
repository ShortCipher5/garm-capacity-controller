package adminview

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

type WorkflowQuery struct {
	Source     string    `json:"source"`
	Repository string    `json:"repository"`
	Workflow   string    `json:"workflow"`
	Host       string    `json:"host"`
	Revision   string    `json:"revision"`
	From       time.Time `json:"from"`
	Until      time.Time `json:"until"`
}

type workflowExecution struct {
	ID       attemptID          `json:"identity"`
	Anchor   string             `json:"anchor"`
	At       time.Time          `json:"started_or_observed"`
	Host     string             `json:"host,omitempty"`
	Profile  string             `json:"profile,omitempty"`
	Revision string             `json:"revision,omitempty"`
	Leg      string             `json:"workload,omitempty"`
	Outcome  string             `json:"outcome"`
	Metrics  map[string]float64 `json:"metrics"`
	Reason   string             `json:"excluded,omitempty"`
	Review   bool               `json:"profile_review"`
}
type stageDistribution struct {
	N      int     `json:"count"`
	Median float64 `json:"median"`
	Tail   float64 `json:"p95"`
}
type workflowSummary struct {
	Runs        int                          `json:"distinct_runs"`
	Attempts    int                          `json:"attempts"`
	Retries     int                          `json:"retries"`
	Jobs        int                          `json:"jobs"`
	Success     int                          `json:"success"`
	Failure     int                          `json:"failure"`
	Cancelled   int                          `json:"cancelled"`
	Missing     int                          `json:"missing"`
	Incomplete  int                          `json:"incomplete"`
	LostSeconds float64                      `json:"failed_or_retry_charged_seconds"`
	Unknown     int                          `json:"unknown_failed_or_retry_charges"`
	Stages      map[string]stageDistribution `json:"stages"`
}
type workflowComparison struct {
	Workload  string          `json:"workload"`
	Route     string          `json:"route"`
	Baseline  string          `json:"baseline_id"`
	Reference string          `json:"reference_route"`
	Prior     workflowSummary `json:"baseline"`
	Current   workflowSummary `json:"recent"`
	Keys      []string        `json:"contributors"`
	Flags     []string        `json:"sustained_regressions"`
	Finding   string          `json:"finding"`
}
type WorkflowReport struct {
	Change      map[string][2]int    `json:"first_and_second_half"`
	Omitted     int                  `json:"omitted_comparisons"`
	Version     int                  `json:"version"`
	At          time.Time            `json:"observed_at"`
	Until       time.Time            `json:"valid_until"`
	Filter      WorkflowQuery        `json:"filter"`
	Coverage    string               `json:"coverage"`
	Currency    string               `json:"currency,omitempty"`
	Summary     workflowSummary      `json:"summary"`
	Rows        []workflowExecution  `json:"rows"`
	Mix         map[string]int       `json:"mix"`
	Comparisons []workflowComparison `json:"comparisons"`
}

func workflowStats(rows []workflowExecution) workflowSummary {
	s := workflowSummary{Jobs: len(rows), Stages: map[string]stageDistribution{}}
	values := map[string][]float64{}
	seen := map[attemptID]bool{}
	runs := map[attemptID]bool{}
	for _, r := range rows {
		id := r.ID
		id.Job = ""
		if !seen[id] && id.Attempt != "1" {
			s.Retries++
		}
		seen[id] = true
		id.Attempt = ""
		runs[id] = true
		switch r.Outcome {
		case "success":
			s.Success++
		case "cancelled":
			s.Cancelled++
		case "incomplete":
			s.Incomplete++
		case "missing":
			s.Missing++
		default:
			s.Failure++
		}
		if r.Outcome == "failure" || r.ID.Attempt != "1" {
			if n, ok := r.Metrics["charged_s"]; ok {
				s.LostSeconds += n
			} else {
				s.Unknown++
			}
		}
		for k, n := range r.Metrics {
			values[k] = append(values[k], n)
		}
	}
	s.Attempts = len(seen)
	s.Runs = len(runs)
	for k, v := range values {
		slices.Sort(v)
		s.Stages[k] = stageDistribution{len(v), workloadMedian(v), v[(95*len(v)-1)/100]}
	}
	return s
}
func spanSeconds(d *ciSpanView, values map[string]float64, name string) {
	if d == nil {
		return
	}
	n, e := strconv.ParseInt(d.Nanoseconds, 10, 64)
	if e == nil && n >= 0 {
		values[name] = float64(n) / 1e9
	}
}
func workflowMeasures(j ciRecordedJob, m map[string]float64) {
	for _, item := range []struct {
		k, v  string
		scale float64
	}{{"reserved_mcpu", j.CPU, 1}, {"reserved_ram_mib", j.RAM, 1}, {"reserved_disk_mib", j.Disk, 1}} {
		if n, e := strconv.ParseUint(item.v, 10, 64); e == nil {
			m[item.k] = float64(n) * item.scale
		}
	}
	spanSeconds(j.Execution, m, "execution_s")
	spanSeconds(j.Cleanup, m, "cleanup_s")
	spanSeconds(j.Charged, m, "charged_s")
	start, _ := time.Parse(time.RFC3339Nano, j.StartedAt)
	for name, pair := range map[string][2]time.Time{
		"queue_s":          {j.Timeline["queued_at"], j.Timeline["lane_reserved"]},
		"setup_s":          {j.Timeline["lane_reserved"], start},
		"provisioning_s":   {j.Timeline["create_authorized"], j.Timeline["started_observed"]},
		"registration_s":   {j.Timeline["started_observed"], j.Timeline["registration_observed"]},
		"queue_to_start_s": {j.Timeline["queued_at"], start},
	} {
		if !pair[0].IsZero() && !pair[1].Before(pair[0]) && !pair[1].After(start) {
			m[name] = pair[1].Sub(pair[0]).Seconds()
		}
	}
	if u := j.AllocationUsage; u != nil {
		parse := func(k, x string, unit float64) {
			if n, e := strconv.ParseUint(x, 10, 64); e == nil {
				m[k] = float64(n) / unit
			}
		}
		if u.CPU != nil && u.CPU.Complete {
			parse("cpu_peak_mcpu", u.CPU.PeakMilliCPU, 1)
		}
		if u.RAM != nil {
			parse("sampled_ram_mib", u.RAM.SamplePeakBytes, 1048576)
		}
		if u.Disk.Used != nil {
			parse("sampled_disk_mib", u.Disk.Used.SamplePeakBytes, 1048576)
		}
	}
}

func (h *Handler) workflowLegs(ctx context.Context, q WorkflowQuery) map[attemptID]workloadRun {
	if h.observations == nil {
		return nil
	}
	f := observations.Filter{WorkloadWindow: true, Synthetic: new(bool), From: q.From, Until: q.Until, Limit: observations.MaxBatch, Repository: q.Repository, Workflow: q.Workflow}
	jobs := map[attemptID][]observations.Event{}
	for range 32 {
		p, e := h.observations.Query(ctx, f)
		if e != nil {
			return nil
		}
		for _, x := range p.Events {
			if x.AttemptSource == "" || x.Attempt < 1 || x.RunID == "" || x.ObservedAt.After(q.Until) {
				continue
			}
			k := attemptID{x.AttemptSource, x.Repository, x.Workflow, x.RunID, ciInt(x.Attempt), x.JobID}
			jobs[k] = append(jobs[k], x)
		}
		if p.NextBefore == 0 {
			out := map[attemptID]workloadRun{}
			for k, x := range jobs {
				if j, ok := workloadEvidence(x); ok {
					out[k] = j
				}
			}
			return out
		}
		f.Before = p.NextBefore
	}
	return nil
}

func workflowComparisons(rows []workflowExecution, limited bool) (map[string]int, []workflowComparison) {
	mix := map[string]int{}
	groups := map[string]map[string][]workflowExecution{}
	for _, r := range rows {
		if r.Leg == "" {
			mix["unmatched"]++
			continue
		}
		mix[r.Leg]++
		if r.Reason != "" {
			continue
		}
		if groups[r.Leg] == nil {
			groups[r.Leg] = map[string][]workflowExecution{}
		}
		route := r.Host + " / " + r.Profile + " @ " + r.Revision
		groups[r.Leg][route] = append(groups[r.Leg][route], r)
	}
	var result []workflowComparison
	for leg, byRoute := range groups {
		for key, xs := range byRoute {
			for ref, ys := range byRoute {
				if key != ref && (key < ref || len(ys) < 3 || len(xs) < 3) {
					continue
				}
				x := workflowComparison{Workload: leg, Route: key, Reference: ref, Finding: "Insufficient independent runs"}
				n := min(6, len(xs))
				if ref == key {
					n = min(n, len(xs)/2)
				}
				recent := xs[len(xs)-n:]
				prior := ys
				if key == ref {
					prior = prior[:len(ys)-n]
				}
				prior = prior[max(0, len(prior)-6):]
				x.Prior = workflowStats(prior)
				x.Current = workflowStats(recent)
				x.Baseline = notify.Hash([]any{"workflow/v1", leg, ref, prior})
				for _, r := range append(slices.Clone(prior), recent...) {
					x.Keys = append(x.Keys, r.Anchor)
				}
				if limited {
					x.Finding = "Partial evidence · comparison withheld"
				} else if n >= 3 && len(prior) >= 3 {
					a, b := x.Prior.Stages, x.Current.Stages
					x.Finding = "Directional only · independent successful initial runs"
					if ref == key {
						for _, metric := range []string{"queue_s", "setup_s", "provisioning_s", "registration_s", "execution_s", "cleanup_s"} {
							if a[metric].N != len(prior) || b[metric].N != n {
								continue
							}
							threshold := max(a[metric].Median*1.2, a[metric].Median+1)
							if !slices.ContainsFunc(recent[n-3:], func(r workflowExecution) bool { return r.Metrics[metric] <= threshold }) {
								x.Flags = append(x.Flags, metric)
							}
						}
					} else {
						delta := b["execution_s"].Median - a["execution_s"].Median
						x.Finding += fmt.Sprintf(" · execution median change %+.2f s", delta)
						if a["estimated_cost"].N == len(prior) && b["estimated_cost"].N == n {
							x.Finding += fmt.Sprintf(" · estimated slot cost change %+.6f", b["estimated_cost"].Median-a["estimated_cost"].Median)
						} else {
							x.Finding += " · cost unavailable"
						}
						if b["setup_s"].N == n && b["setup_s"].Median > b["execution_s"].Median {
							x.Finding += " · setup dominates"
						}
					}
				}
				result = append(result, x)
			}
		}
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		return a.Workload+"|"+a.Route+"|"+a.Reference < b.Workload+"|"+b.Route+"|"+b.Reference
	})
	return mix, result
}

func (h *Handler) WorkflowDetail(ctx context.Context, q WorkflowQuery, team *admission.TeamView) (WorkflowReport, error) {
	var out WorkflowReport
	now := time.Now().UTC()
	f, ok := h.reportTiming(now)
	if !ok || !now.Before(f.Recorded.Expires) || h.jobRepository == nil {
		return out, admission.ErrDenied
	}
	if team != nil && (team.Role != "repository_admin" && team.Role != "developer" || !strings.HasPrefix(team.Scope, "repository/")) {
		return out, admission.ErrDenied
	}
	if h.reports != nil {
		f, _ = matchArrivals(f, h.reports.state.Load().Arrivals)
	}
	if q.Until.IsZero() {
		q.Until = f.At
	}
	if q.From.IsZero() {
		q.From = q.Until.Add(-30 * 24 * time.Hour)
	}
	if !q.From.Before(q.Until) || q.Until.After(f.At) || q.Until.Sub(q.From) > 31*24*time.Hour {
		return out, admission.ErrDenied
	}
	v, err := h.store.ReadForecastLedger(ctx)
	if err != nil {
		return out, err
	}
	out = WorkflowReport{Version: 1, At: f.At, Until: f.Recorded.Expires, Filter: q, Coverage: "observed subset", Rows: []workflowExecution{}}
	if team != nil && time.Unix(team.Expires, 0).Before(out.Until) {
		out.Until = time.Unix(team.Expires, 0).UTC()
	}
	if at := f.At.Add(ciDisplayLifetime); at.Before(out.Until) {
		out.Until = at
	}
	var prices *PlanningConfig
	if h.reports != nil && h.reports.config.Planning != nil {
		p := h.reports.config.Planning
		if p.Currency != "" && now.Before(p.Expires) {
			prices = p
			out.Currency = p.Currency
			if p.Expires.Before(out.Until) {
				out.Until = p.Expires
			}
		}
	}
	limited := f.Recorded.Limited || f.Coverage != "observed_subset"
	if limited {
		out.Coverage = "incomplete selection"
	}
	repos := map[[2]string]string{}
	allowed := func(k attemptID) bool {
		if q.Source != "" && q.Source != k.Source || q.Repository != "" && q.Repository != k.Repo || q.Workflow != "" && q.Workflow != k.Workflow {
			return false
		}
		repo := h.jobRepository(k.Source, k.Repo)
		if repo == "" || team != nil && team.Scope != "repository/"+repo {
			return false
		}
		repos[[2]string{k.Source, k.Repo}] = repo
		return true
	}
	host := func(id string) string {
		if team == nil {
			return id
		}
		return "host-" + notify.Hash([]string{h.overviewScope, team.Scope, id})[:10]
	}
	for _, j := range f.Recorded.Jobs {
		allowed(recordedID(j))
	}
	var legs map[attemptID]workloadRun
	if len(repos) > 0 {
		filter := q
		if team != nil {
			for k := range repos {
				filter.Repository = k[1]
				break
			}
		}
		legs = h.workflowLegs(ctx, filter)
	}
	if legs == nil {
		out.Coverage += " · no complete matrix archive"
	}
	seen := map[attemptID]bool{}
	frequencies := map[[2]string]int{}
	for _, j := range f.Recorded.Jobs {
		k := recordedID(j)
		if !allowed(k) {
			continue
		}
		if seen[k] {
			return WorkflowReport{}, admission.ErrDenied
		}
		seen[k] = true
		start, _ := time.Parse(time.RFC3339Nano, j.StartedAt)
		if start.Before(q.From) || !start.Before(q.Until) {
			continue
		}
		x := workflowExecution{ID: k, Anchor: investmentDigest(k)[:20], At: start, Host: host(j.Server), Profile: j.Profile, Revision: j.Revision, Metrics: map[string]float64{}, Outcome: "failure"}
		switch j.Conclusion {
		case "success":
			x.Outcome = "success"
		case "cancelled":
			x.Outcome = "cancelled"
		case "":
			x.Outcome = "incomplete"
		}
		workflowMeasures(j, x.Metrics)
		if d, ok := x.Metrics["charged_s"]; ok && prices != nil {
			slots := v.Config.Hosts[j.Server].Budget.Runners
			if n := prices.Monthly[j.Server]; slots > 0 && n > 0 {
				x.Metrics["estimated_cost"] = float64(n) * d / (720 * 3600 * 100 * float64(slots))
			}
		}
		for _, route := range v.Scopes.Scopes {
			if h.forecastRoute != nil && route.RepositoryID == repos[[2]string{k.Source, k.Repo}] && route.SizeProfile != j.Profile && route.Status == "placements_enabled" && h.forecastRoute(k.Source, k.Repo, k.Workflow, route) {
				x.Review = true
				break
			}
		}
		l, exact := legs[k]
		end, _ := time.Parse(time.RFC3339Nano, j.CompletedAt)
		if exact && l.key.server == j.Server && l.key.version == j.Revision && l.key.profile == j.Profile && l.start.Equal(start) && l.end.Equal(end) && l.success == (x.Outcome == "success") && l.key.group == j.GroupID {
			x.Leg = notify.Hash([]string{k.Source, k.Repo, k.Workflow, l.key.revision, l.key.leg, l.key.matrix, l.key.group})[:20]
			if k.Attempt == "1" {
				frequencies[[2]string{x.Leg, k.Run}]++
			}
		}
		switch {
		case x.Outcome != "success":
			x.Reason = x.Outcome
		case k.Attempt != "1":
			x.Reason = "retry"
		case x.Leg == "":
			x.Reason = "missing or conflicting revision, group or matrix identity"
		case j.Execution == nil:
			x.Reason = "missing duration"
		}
		if q.Host != "" && x.Host != q.Host || q.Revision != "" && q.Revision != j.Revision {
			continue
		}
		out.Rows = append(out.Rows, x)
	}
	if q.Host == "" && q.Revision == "" {
		for _, a := range f.View.Attempts {
			at, _ := time.Parse(time.RFC3339Nano, a.AsOf)
			if at.Before(q.From) || at.After(q.Until) {
				continue
			}
			for _, j := range a.Jobs {
				k := attemptID{a.Source, a.RepoID, a.Workflow, a.Run, a.Attempt, j.ID}
				if seen[k] || !allowed(k) {
					continue
				}
				seen[k] = true
				x := workflowExecution{ID: k, Anchor: investmentDigest(k)[:20], At: at, Outcome: "missing", Reason: "no matched runner history"}
				if j.Conclusion == "cancelled" {
					x.Outcome = "cancelled"
				} else if j.Status == "queued" || j.Status == "in_progress" {
					x.Outcome = "incomplete"
				}
				out.Rows = append(out.Rows, x)
			}
		}
	}
	if len(out.Rows) > 512 {
		return WorkflowReport{}, admission.ErrDenied
	}
	for i, x := range out.Rows {
		if frequencies[[2]string{x.Leg, x.ID.Run}] > 1 {
			out.Rows[i].Reason = "duplicate leg in run"
		}
	}
	sort.Slice(out.Rows, func(i, j int) bool {
		a, b := out.Rows[i], out.Rows[j]
		return a.At.Before(b.At) || a.At.Equal(b.At) && a.Anchor < b.Anchor
	})
	out.Summary = workflowStats(out.Rows)
	out.Mix, out.Comparisons = workflowComparisons(out.Rows, limited)
	out.Change = map[string][2]int{}
	for _, x := range out.Rows {
		id := x.Leg
		if id == "" {
			id = "unmatched"
		}
		pair := out.Change[id]
		if x.At.Before(q.From.Add(q.Until.Sub(q.From) / 2)) {
			pair[0]++
		} else {
			pair[1]++
		}
		out.Change[id] = pair
	}
	if len(out.Comparisons) > 128 {
		out.Omitted = len(out.Comparisons) - 128
		out.Comparisons = out.Comparisons[:128]
	}
	for k, id := range repos {
		if h.jobRepository(k[0], k[1]) != id {
			return WorkflowReport{}, admission.ErrDenied
		}
	}
	fresh, ok := h.reportTiming(time.Now().UTC())
	if !ok || !f.At.Equal(fresh.At) || !time.Now().Before(out.Until) || !h.store.ForecastCurrent(ctx, v.Head) {
		return WorkflowReport{}, admission.ErrDenied
	}
	return out, nil
}
