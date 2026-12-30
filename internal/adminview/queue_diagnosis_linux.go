package adminview

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

type JobSelection = attemptID
type WaitingJobs struct {
	At      time.Time   `json:"observed_at"`
	Until   time.Time   `json:"valid_until"`
	Keys    []attemptID `json:"jobs"`
	Limited bool        `json:"limited"`
}
type jobOption struct {
	Supply   *jobSupply             `json:"supply,omitempty"`
	Pool     string                 `json:"pool"`
	Profile  string                 `json:"profile"`
	State    string                 `json:"state"`
	Limits   []admission.RouteLimit `json:"limits,omitempty"`
	Holds    []string               `json:"holds,omitempty"`
	Original string                 `json:"original,omitempty"`
	Goal     int64                  `json:"p95_target_seconds,omitempty"`
	AtRisk   int                    `json:"competing_assignments"`
}
type Diagnosis struct {
	Key        attemptID   `json:"key"`
	State      string      `json:"state"`
	Next       string      `json:"next"`
	Confidence string      `json:"confidence"`
	At         time.Time   `json:"observed_at"`
	Until      time.Time   `json:"valid_until"`
	Decision   time.Time   `json:"decision_at,omitzero"`
	Options    []jobOption `json:"options,omitempty"`
	Wait       *forecast   `json:"wait,omitempty"`
}

func (h *Handler) Waiting(scope string) (WaitingJobs, error) {
	var out WaitingJobs
	feed, ok := h.reportTiming(time.Now().UTC())
	if !ok || h.jobRepository == nil || !strings.HasPrefix(scope, "repository/") {
		return out, admission.ErrDenied
	}
	out.At, out.Until, out.Limited = feed.At, feed.At.Add(ciDisplayLifetime), feed.Coverage == "bounded_partial"
	ages := map[attemptID]int64{}
	for _, a := range feed.View.Attempts {
		if "repository/"+h.jobRepository(a.Source, a.RepoID) != scope {
			continue
		}
		for _, j := range a.Jobs {
			if j.Status == "queued" {
				key := attemptID{a.Source, a.RepoID, a.Workflow, a.Run, a.Attempt, j.ID}
				ages[key] = -1
				if j.ActiveQueue != nil {
					if age, err := strconv.ParseInt(j.ActiveQueue.Nanoseconds, 10, 64); err == nil && age >= 0 {
						ages[key] = age
					}
				}
				out.Keys = append(out.Keys, key)
			}
		}
	}
	slices.SortStableFunc(out.Keys, func(a, b attemptID) int {
		switch {
		case ages[a] > ages[b]:
			return -1
		case ages[a] < ages[b]:
			return 1
		}
		return 0
	})
	if len(out.Keys) > 128 {
		out.Limited = true
		out.Keys = out.Keys[:128]
	}
	return out, nil
}

func (h *Handler) Diagnose(ctx context.Context, k JobSelection, scope string) *Diagnosis {
	now := time.Now().UTC()
	if h.jobRepository == nil {
		return nil
	}
	repo := h.jobRepository(k.Source, k.Repo)
	if repo == "" || scope != "" && scope != "repository/"+repo {
		return nil
	}
	out := &Diagnosis{Key: k, At: now, Until: now.Add(15 * time.Second), State: "Evidence unavailable", Confidence: "withheld", Next: "Refresh the exact job, stock decision and complete inventory."}
	feed, ok := h.reportTiming(now)
	if !ok {
		return out
	}
	unique, queued := 0, false
	for _, a := range feed.View.Attempts {
		if a.Source != k.Source || a.RepoID != k.Repo || a.Workflow != k.Workflow {
			continue
		}
		for _, j := range a.Jobs {
			if j.ID == k.Job {
				unique++
				if a.Run == k.Run && a.Attempt == k.Attempt && j.Status == "queued" {
					queued = true
				}
			}
		}
	}
	if !queued {
		return nil
	}
	if unique != 1 || feed.Coverage == "bounded_partial" || h.observations == nil || h.forecastRoute == nil {
		return out
	}
	for _, j := range feed.Recorded.Jobs {
		other := recordedID(j)
		if other.Source == k.Source && other.Repo == k.Repo && other.Workflow == k.Workflow && other.Job == k.Job && other != k {
			return out
		}
	}
	v, e := h.store.ReadForecastLedger(ctx)
	if e != nil || !v.Ready || len(v.Charges) > 10000 {
		return out
	}
	synthetic := false
	page, e := h.observations.Query(ctx, observations.Filter{JobID: k.Job, Workflow: k.Workflow, Repository: k.Repo, Kind: "decision", Synthetic: &synthetic, From: now.Add(-time.Minute), Limit: observations.MaxBatch})
	if e != nil || page.NextBefore != 0 {
		return out
	}
	var latest observations.Event
	for _, r := range page.Events {
		if r.Source != "stock-lane-planner" || r.Confidence != "controller" || r.ObservedAt.After(now) {
			continue
		}
		if r.AttemptSource != "" && r.AttemptSource != k.Source || r.RunID != "" && r.RunID != k.Run || r.Attempt != 0 && traceID(r.Attempt) != k.Attempt {
			return out
		}
		if r.ObservedAt.After(latest.ObservedAt) {
			latest = r
		}
	}
	d := latest.Decision
	if d == nil || d.SnapshotAt == nil || d.SnapshotValidUntil == nil || d.SnapshotAt.After(now) || !d.SnapshotValidUntil.After(now) || d.PolicyRevision != ciInt(v.Policy.Revision) {
		return out
	}
	out.Decision = latest.ObservedAt
	out.Confidence = "unique queued attempt with stock context"
	if latest.AttemptSource == k.Source && latest.RunID == k.Run && traceID(latest.Attempt) == k.Attempt {
		out.Confidence = "exact attempt"
	}
	shorten := func(t time.Time) {
		if t.Before(out.Until) {
			out.Until = t
		}
	}
	shorten(feed.At.Add(ciDisplayLifetime))
	shorten(*d.SnapshotValidUntil)
	for _, host := range v.Config.Hosts {
		if host.Mode == "enabled" {
			shorten(host.ObservedAt.Add(v.Config.MaxObservationAge))
		}
	}
	if len(d.Candidates) == 0 {
		switch d.Refusal {
		case "No stock pool matches all requested labels":
			out.State = "No fit • label mismatch"
			out.Next = "Compare requested labels with stock pool tags before reviewing capacity."
		case "Only disabled pools with idle registrations match":
			out.State = "Pending assignment"
			out.Next = "Check idle registration eligibility and late assignment."
		case "No stock pool for repository", "Only disabled stock pools match", "No commissioned destination for the matching stock pools":
			out.State = "No fit • stock routing"
			out.Next = "Review stock ownership and enabled commissioned routes."
		}
	}
	for _, candidate := range d.Candidates {
		if ctx.Err() != nil {
			return nil
		}
		idx := slices.IndexFunc(v.Scopes.Scopes, func(s admission.FleetScopeRow) bool {
			return s.RepositoryID == repo && s.Host == candidate.Server && s.PoolID == candidate.Pool && s.GroupID == candidate.Group && s.SizeProfile == candidate.Profile
		})
		if idx < 0 {
			return &Diagnosis{Key: k, At: now, Until: out.Until, State: "Evidence unavailable", Next: "Refresh changed routing or size evidence.", Confidence: "withheld"}
		}
		row := v.Scopes.Scopes[idx]
		x := jobOption{Pool: row.PoolID, Profile: row.SizeProfile, AtRisk: len(d.Competitors)}
		if t, ok := v.Policy.Targets.Resolve(row.GroupID, repo, k.Workflow); ok {
			x.Goal = t.P95
		}
		add := func(reason string) {
			if !slices.Contains(x.Holds, reason) {
				x.Holds = append(x.Holds, reason)
			}
		}
		x.Limits, ok = v.RouteLimits(row)
		pending := candidate.Selected
		denied := !h.forecastRoute(k.Source, k.Repo, k.Workflow, row)
		x.Supply = explainJobSupply(candidate, row.Status, denied, page.Events, d.PolicyRevision, now)
		if denied {
			add("Workflow or rollout permission unavailable")
		}
		if row.Status != "placements_enabled" {
			add("Scope • " + row.Status)
		}
		if candidate.HigherPriority {
			add("Higher priority work selected")
		}
		for _, reason := range candidate.Reasons {
			switch reason {
			case "Existing lane retained", "Stock placement already attempted", "Matched existing idle supply", "Outstanding grant", "Waiting for in-flight provisioning", "Prepared transfer proposed":
				pending = true
				add(reason)
			case "Workflow outside commissioned route":
				denied = true
				add("Workflow outside commissioned route")
			case "Group profile ceiling", "Pool resource budget", "Pool stopped or at its effective maximum", "Repository maximum", "Fleet budget", "Host heavy runner limit reached", "Group membership or shared ceiling", "Host CPU", "Host memory", "Host storage", "Host runner slots":
				if len(x.Limits) == 0 {
					add("Planner and ledger disagree. Refresh evidence.")
				}
			default:
				if !strings.HasPrefix(reason, "Shared server preference") && !strings.HasPrefix(reason, "Other pools losing") {
					add("Planner safety or resource hold")
				}
			}
		}
		for _, c := range v.Charges {
			if c.Host == row.Host && (c.Condition == "retiring" || c.Condition == "missing" || c.Condition == "ownership" || c.Condition == "conflict") {
				add("Original charge awaiting reconciliation")
			}
			if l := c.Lane; l != nil && l.Pool == row.PoolID && l.RepositoryID == k.Repo && l.WorkflowID == k.Workflow && l.JobID == k.Job && l.RunID == k.Run && l.Attempt == k.Attempt {
				pending = true
				if scope == "" {
					x.Original = l.RequestKey
				}
			}
		}
		if reason := v.ForecastConstraint(row, v.Charges); reason != "" && len(x.Limits) == 0 && len(x.Holds) == 0 {
			add(reason)
		}
		slices.SortStableFunc(x.Limits, func(a, b admission.RouteLimit) int {
			if a.Fixed == b.Fixed {
				return 0
			}
			if a.Fixed {
				return -1
			}
			return 1
		})
		switch {
		case pending:
			x.State = "Pending assignment"
		case denied || slices.ContainsFunc(x.Limits, func(l admission.RouteLimit) bool { return l.Fixed }):
			x.State = "No fit"
		case !ok || row.Status != "placements_enabled" || candidate.Eligible == nil || !(*candidate.Eligible) && len(x.Limits) == 0 && !candidate.HigherPriority:
			x.State = "Evidence unavailable"
		case len(x.Holds) > 0 || len(x.Limits) > 0:
			x.State = "Temporary contention"
		default:
			x.State = "Eligible at last observation"
		}
		out.Options = append(out.Options, x)
	}
	order := []string{"Pending assignment", "Eligible at last observation", "Temporary contention", "Evidence unavailable", "No fit"}
	slices.SortStableFunc(out.Options, func(a, b jobOption) int {
		if a.State != b.State {
			return slices.Index(order, a.State) - slices.Index(order, b.State)
		}
		return len(a.Holds) + len(a.Limits) - len(b.Holds) - len(b.Limits)
	})
	if len(out.Options) > 0 {
		best := out.Options[0]
		out.State = best.State
		switch best.State {
		case "Pending assignment":
			out.Next = "Check the original grant, registration and assignment before considering another placement."
		case "Eligible at last observation":
			out.Next = "Wait for the next stock decision. A fit does not reserve a runner."
		case "Temporary contention":
			out.Next = "Check the next allocation round or verified retirement of a charged original."
		case "No fit":
			out.Next = "Review workflow permissions and runner size against each approved destination."
		}
	}
	if f, e := h.readForecasts(ctx); e == nil {
		if report, ok := f.(forecastView); ok && report.Status == "observed" && report.Head == v.Head {
			for _, r := range report.Rows {
				if r.Key == k && r.High > 0 && r.Until.After(now) {
					if scope != "" {
						r.Host = ""
					}
					out.Wait = &r
					shorten(r.Until)
					break
				}
			}
		}
	}
	if !h.store.ForecastCurrent(ctx, v.Head) || !time.Now().Before(out.Until) || h.jobRepository(k.Source, k.Repo) != repo {
		return nil
	}
	return out
}
