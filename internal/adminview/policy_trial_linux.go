package adminview

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
)

type TrialAction struct {
	Generation uint64 `json:"generation"`
	Operation  string `json:"operation"`
	Action     string `json:"action"`
	Review     string `json:"review"`
	Approval   string `json:"approval"`
}
type trialOption struct {
	Change   admission.TrialChange `json:"owned"`
	Results  []alternative         `json:"periods"`
	Reason   string                `json:"withheld,omitempty"`
	Review   string                `json:"review,omitempty"`
	proposal admission.PolicyTrial
}
type trialReport struct {
	Generation   uint64                `json:"generation"`
	Rules        *admission.TrialRules `json:"rules,omitempty"`
	Latest       admission.PolicyTrial `json:"latest"`
	Base         admission.TrialSample `json:"baseline"`
	Hold         admission.TrialSample `json:"holdout"`
	Live         admission.TrialSample `json:"actual"`
	Candidates   []trialOption         `json:"candidates"`
	Reason       string                `json:"guard"`
	Current      string                `json:"binding"`
	CurrentValue admission.TrialChange `json:"comparison"`
	Until        time.Time             `json:"valid_until"`
	head         int64
}

func trialBudget(v admission.ForecastLedger, s *admission.TrialSample) bool {
	left := v.Config.Global
	hosts := map[string]admission.Resources{}
	for id, h := range v.Config.Hosts {
		status := v.Fair[id]
		s.Peak = max(s.Peak, status.Current)
		if status.Held || status.Warning || status.Current >= 9000 {
			return false
		}
		hosts[id] = h.Budget
	}
	subtract := func(a, b admission.Resources) admission.Resources {
		return admission.Resources{CPU: a.CPU - b.CPU, RAM: a.RAM - b.RAM, Disk: a.Disk - b.Disk, Runners: a.Runners - b.Runners}
	}
	for _, c := range v.Charges {
		left = subtract(left, c.Size)
		hosts[c.Host] = subtract(hosts[c.Host], c.Size)
	}
	s.Remaining = left
	enough := func(a, b admission.Resources) bool {
		return a.CPU >= b.CPU/10 && a.RAM >= b.RAM/10 && (b.Disk == 0 || a.Disk >= b.Disk/10) && a.Runners >= 0
	}
	for k, b := range hosts {
		if !enough(b, v.Config.Hosts[k].Budget) {
			return false
		}
	}
	return v.Ready && enough(left, v.Config.Global)
}

func (h *Handler) trialPeriod(ctx context.Context, v admission.ForecastLedger, f reportTiming, start, end time.Time, live bool) (admission.TrialSample, admission.ImpactTrace, bool) {
	s := admission.TrialSample{At: end, Seconds: max(0, int64(end.Sub(start)/time.Second)), Window: admission.TrialWindow{}}
	filtered := f
	filtered.Recorded.Jobs = nil
	filtered.View.Attempts = nil
	ok := true
	for _, j := range f.Recorded.Jobs {
		at := j.Timeline["queued_at"]
		begin, _ := time.Parse(time.RFC3339Nano, j.StartedAt)
		if at.IsZero() && !begin.Before(start) && begin.Before(end) {
			ok = false
		}
		if at.Before(start) || !at.Before(end) {
			continue
		}
		if live && (j.CompletedAt == "" || j.Timeline["released"].IsZero()) {
			if begin.IsZero() || begin.Before(at) || begin.Sub(at) >= 30*time.Minute {
				ok = false
			}
			continue
		}
		if j.Timeline["released"].After(end) {
			ok = false
		}
		filtered.Recorded.Jobs = append(filtered.Recorded.Jobs, j)
	}
	t := h.impactTrace(ctx, v, filtered)
	demand := h.observedDemand(v, filtered, t)
	jobs := map[string]ciRecordedJob{}
	for _, j := range filtered.Recorded.Jobs {
		jobs[investmentDigest(recordedID(j))[:20]] = j
	}
	count := 0
	for id, rows := range demand {
		m := admission.TrialMetrics{Completed: len(rows), P95: observedTail(rows)}
		count += len(rows)
		for _, x := range rows {
			j := jobs[x.Key]
			m.Longest = max(m.Longest, x.Wait)
			if j.Conclusion != "success" {
				m.Failed++
			}
			m.Jobs = append(m.Jobs, x.Key)
			mix := j.Workflow + "/" + j.Profile + "/" + j.Revision
			if !slices.Contains(m.Mix, mix) {
				m.Mix = append(m.Mix, mix)
			}
		}
		slices.Sort(m.Mix)
		s.Window[id] = m
	}
	if live {
		for _, a := range f.View.Attempts {
			for _, j := range a.Jobs {
				if j.Status != "queued" {
					continue
				}
				if j.ActiveQueue == nil || h.jobRepository == nil {
					ok = false
					continue
				}
				n, err := strconv.ParseInt(j.ActiveQueue.Nanoseconds, 10, 64)
				id := h.jobRepository(a.Source, a.RepoID)
				if err != nil || n < 0 || id == "" {
					ok = false
					continue
				}
				m := s.Window[id]
				m.Active = max(m.Active, n/int64(time.Second))
				s.Window[id] = m
			}
		}
	}
	return s, t, ok && count == len(filtered.Recorded.Jobs) && t.Omitted == 0
}
func trialStop(t admission.PolicyTrial, live admission.TrialSample) string {
	for id, x := range live.Window {
		b, ok := t.Holdout.Window[id]
		if !ok {
			return "unreviewed repository"
		}
		for _, m := range x.Mix {
			if !slices.Contains(b.Mix, m) {
				return "workload drift"
			}
		}
		if max(x.Longest, x.Active) >= 1800 || max(x.Longest, x.Active) > b.Longest+120 {
			return "long wait"
		}
		if x.Failed*b.Completed > b.Failed*x.Completed {
			return "failure rate increased"
		}
		if x.Completed >= t.Rules.Minimum && x.P95 > b.P95+max(10, b.P95/10) {
			return "repository p95 regression"
		}
	}
	if live.Seconds >= 1800 {
		for id, b := range t.Holdout.Window {
			x := live.Window[id]
			if int64(x.Completed)*3600*5 < int64(b.Completed)*live.Seconds*4 {
				return "throughput or fairness loss"
			}
		}
	}
	return ""
}

func (h *Handler) trialReview(ctx context.Context, gen uint64, r *admission.TrialRules, t admission.PolicyTrial) (trialReport, error) {
	out := trialReport{Generation: gen, Rules: r, Latest: t}
	v, pin, conflict, workflows, e := h.store.TrialInputs(ctx)
	if e != nil {
		return out, e
	}
	out.Current, out.head = pin, v.Head
	now := v.At
	block := func(reason string) (trialReport, error) { out.Reason = reason; return out, nil }
	if t.Open() {
		_, out.CurrentValue, _ = t.Rules.Candidate(v.Policy, t.Change.Field)
		if t.Status == "review_required" {
			return block("verify current policy and acknowledge withdrawal")
		}
		if gen != t.Generation || pin != t.Binding {
			return block("manual or authority drift")
		}
		if now.Before(t.Ends) && !h.store.TrialLive(t.Approval) {
			return block("lease lost")
		}
		if r == nil || notify.Hash(*r) != notify.Hash(t.Rules) {
			return block("authorization changed")
		}
	}
	if r == nil || !now.Before(r.Expires) {
		return block("authorization expired")
	}
	if conflict || v.Policy.Sharing != nil {
		return block("conflicting temporary change or lending policy")
	}
	f, ok := h.reportTiming(now)
	if !ok || f.Coverage != "observed_subset" || !now.Before(f.Recorded.Expires) {
		return block("stale or partial timing evidence")
	}
	if h.reports != nil {
		f, _ = matchArrivals(f, h.reports.state.Load().Arrivals)
	}
	if f.Recorded.Limited {
		return block("incomplete history")
	}
	out.Until = f.Recorded.Expires
	if end := f.At.Add(ciDisplayLifetime); end.Before(out.Until) {
		out.Until = end
	}
	if r.Expires.Before(out.Until) {
		out.Until = r.Expires
	}
	if t.Open() {
		out.Live, _, ok = h.trialPeriod(ctx, v, f, t.Started, f.At, true)
		if !ok {
			return block("unmatched live evidence")
		}
		if !trialBudget(v, &out.Live) {
			return block("pressure or resource headroom")
		}
		if why := trialStop(t, out.Live); why != "" {
			return block(why)
		}
		if !now.Before(t.Ends) {
			return block("trial ended")
		}
		if t.Ends.Before(out.Until) {
			out.Until = t.Ends
		}
		return out, nil
	}
	mid := f.At.Add(-time.Hour)
	var a, b admission.ImpactTrace
	out.Base, a, ok = h.trialPeriod(ctx, v, f, mid.Add(-time.Hour), mid, false)
	if !ok {
		return block("incomplete baseline")
	}
	out.Hold, b, ok = h.trialPeriod(ctx, v, f, mid, f.At, false)
	if !ok {
		return block("incomplete holdout")
	}
	if !trialBudget(v, &out.Hold) {
		return block("pressure or resource headroom")
	}
	if r.Mode == "observe" {
		return block("observation only")
	}
	if out.Base.Window[r.Target].Completed == 0 || len(out.Base.Window) != len(out.Hold.Window) {
		return block("missing comparable target or neighbour")
	}
	for _, repo := range v.Policy.Repositories {
		if repo.MaxRunners > 0 && out.Base.Window[repo.ID].Completed == 0 {
			return block("missing participating repository")
		}
	}
	for id, x := range out.Base.Window {
		y := out.Hold.Window[id]
		if x.Completed < r.Minimum || y.Completed < r.Minimum || max(x.Completed, y.Completed)*4 > min(x.Completed, y.Completed)*5 || x.Failed+y.Failed > 0 || max(x.Longest, y.Longest) >= 1800 || !slices.Equal(x.Mix, y.Mix) {
			return block("insufficient, failing or confounded cohorts")
		}
	}
	for _, a := range f.View.Attempts {
		for _, j := range a.Jobs {
			if j.Status == "queued" || j.Status == "in_progress" {
				return block("wait for an uncontaminated interval")
			}
		}
	}
	if now.Before(t.Stopped.Add(time.Duration(max(r.Cooldown, t.Rules.Cooldown)) * time.Hour)) {
		return block("cooldown")
	}
	if now.Add(time.Hour).After(r.Expires) {
		return block("insufficient authorization lifetime")
	}
	before := admission.FleetDocument{Policy: v.Policy, Workflows: workflows}
	for _, field := range r.Fields {
		next, d, ok := r.Candidate(v.Policy, field)
		x := trialOption{Change: d}
		if !ok {
			x.Reason = "outside single-field limits"
			out.Candidates = append(out.Candidates, x)
			continue
		}
		p := admission.PolicyTrial{Rules: *r, Generation: gen, Policy: v.Policy.Revision, Binding: pin, Change: d, Baseline: out.Base, Holdout: out.Hold, Risk: "Competition can delay neighbouring queues or reduce throughput"}
		for i, trace := range []admission.ImpactTrace{a, b} {
			impact, err := v.CompareImpact(ctx, pin, trace, before, admission.FleetDocument{Policy: next, Workflows: workflows}, nil, out.Until)
			if err != nil {
				return out, err
			}
			option := adviceAlternative(field, d.After, p.Risk, r.Target, impact, nil)
			x.Results = append(x.Results, option)
			p.Gain[i] = option.Gain
			if option.Blocked != "" {
				x.Reason = option.Blocked
			}
			if len(option.Displaced) > 0 {
				x.Reason = "would delay recorded jobs"
			}
			for _, row := range impact.Rows {
				if row.Current.Wait == nil || row.Proposed.Wait == nil || *row.Proposed.Wait >= 1800 {
					x.Reason = "unserved or excessive wait"
				}
			}
		}
		if x.Reason == "" && r.Mode == "automate" {
			x.reviewBind(p, v, out.Until)
		}
		out.Candidates = append(out.Candidates, x)
	}
	return out, nil
}
func (x *trialOption) reviewBind(p admission.PolicyTrial, v admission.ForecastLedger, until time.Time) {
	x.proposal = p
	x.Review = notify.Hash([]any{"trial/v1", p, x.Results, v.ImpactState(), until})
}

func (h *Handler) Trial(ctx context.Context, gen uint64, leaf string, r *admission.TrialRules, c *TrialAction) (trialReport, error) {
	t, e := h.store.PolicyTrial(ctx)
	if e != nil {
		return trialReport{}, e
	}
	if c == nil {
		return h.trialReview(ctx, gen, r, t)
	}
	if c.Generation != gen {
		return trialReport{}, admission.ErrDenied
	}
	if c.Action == "stop" || c.Action == "acknowledge" {
		if !t.Open() || t.Approval != c.Approval {
			return trialReport{}, admission.ErrDenied
		}
		live := t.Actual
		if c.Action == "stop" && t.Status == "monitoring" {
			h.store.DisableTrial(t.Approval)
			if ledger, _, _, _, err := h.store.TrialInputs(ctx); err == nil {
				if f, ok := h.reportTiming(ledger.At); ok && ledger.At.Before(f.Recorded.Expires) {
					live, _, _ = h.trialPeriod(ctx, ledger, f, t.Started, f.At, true)
					trialBudget(ledger, &live)
				}
			}
		} else if c.Action != "acknowledge" || t.Status != "review_required" {
			return trialReport{}, admission.ErrDenied
		}
		e = h.store.WithdrawTrial(ctx, gen, leaf, c.Operation, c.Approval, "operator stop", live, c.Action == "acknowledge", c.Review)
	} else if c.Action == "approve" && c.Review != "" && !t.Open() {
		v, err := h.trialReview(ctx, gen, r, t)
		if err != nil {
			return trialReport{}, err
		}
		e = admission.ErrDenied
		for _, x := range v.Candidates {
			if x.Review == c.Review {
				e = h.store.StartPolicyTrial(ctx, leaf, c.Operation, x.proposal, v.head, v.Until)
				break
			}
		}
	} else {
		return trialReport{}, admission.ErrDenied
	}
	if e != nil {
		return trialReport{}, e
	}
	return h.Trial(ctx, gen, leaf, r, nil)
}

func (h *Handler) TrialWorker(enabled bool, gen uint64, leaf string, r *admission.TrialRules, current func(context.Context) bool) WorkerSpec {
	return WorkerSpec{Name: "policy-trial", Owner: "Policy experiment supervisor", Interval: 10, Timeout: 8, Enabled: enabled, Run: func(ctx context.Context) WorkerOutcome {
		fail := WorkerOutcome{Failure: "trial_unavailable"}
		t, e := h.store.PolicyTrial(ctx)
		if e != nil {
			return fail
		}
		if t.Status == "review_required" {
			return WorkerOutcome{Failure: "withdrawal_review"}
		}
		if !t.Open() {
			return WorkerOutcome{}
		}
		v, err := h.trialReview(ctx, gen, r, t)
		if err != nil || !current(ctx) {
			return fail
		}
		if v.Reason == "" {
			if !h.store.ForecastCurrent(ctx, v.head) {
				return fail
			}
			if h.store.RenewTrial(t.Approval, v.Until) {
				return WorkerOutcome{Source: v.Live.At, Expiry: v.Until}
			}
			v.Reason = "lease lost"
		}
		op := notify.Hash([]any{"withdraw/v1", t.Approval, v.Reason, gen})
		if h.store.WithdrawTrial(ctx, gen, leaf, op, t.Approval, v.Reason, v.Live, false, "") != nil {
			return fail
		}
		return WorkerOutcome{}
	}}
}
