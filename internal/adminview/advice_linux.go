package adminview

import (
	"context"
	"encoding/json"

	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
)

type AdviceCommand struct {
	Generation uint64    `json:"generation"`
	Key        string    `json:"key"`
	Evidence   string    `json:"evidence"`
	Action     string    `json:"action"`
	Reason     string    `json:"reason"`
	Owner      string    `json:"owner"`
	Operation  string    `json:"operation"`
	Prior      string    `json:"prior"`
	Until      time.Time `json:"valid_until"`
}
type alternative struct {
	Field     string           `json:"field"`
	Change    string           `json:"change"`
	Low       int64            `json:"low_seconds"`
	Gain      int64            `json:"gain_seconds"`
	Cost      *int64           `json:"cost_micros,omitempty"`
	Currency  string           `json:"currency,omitempty"`
	Risk      string           `json:"risk"`
	Blocked   string           `json:"withheld,omitempty"`
	Displaced []string         `json:"displaced,omitempty"`
	Fairness  map[string]int64 `json:"p95_gain_by_repository,omitempty"`
	draft     *admission.FleetDocument
}
type Recommendation struct {
	Key        string                  `json:"key"`
	Evidence   string                  `json:"evidence"`
	Repository string                  `json:"repository"`
	Workflow   string                  `json:"workflow"`
	Observed   int64                   `json:"observed_p95_seconds"`
	Samples    int                     `json:"eligible"`
	Days       int                     `json:"late_days"`
	Waste      int                     `json:"smaller_fits"`
	Baseline   *int64                  `json:"model_p95_seconds,omitempty"`
	Confidence string                  `json:"confidence"`
	Blocked    string                  `json:"withheld,omitempty"`
	Options    []alternative           `json:"alternatives"`
	Decision   *admission.AdviceRecord `json:"decision,omitempty"`
}
type AdviceView struct {
	Generation uint64                   `json:"generation"`
	Revision   string                   `json:"revision"`
	At         time.Time                `json:"observed_at"`
	Until      time.Time                `json:"valid_until"`
	Coverage   string                   `json:"coverage"`
	Omitted    int                      `json:"omitted"`
	Rows       []Recommendation         `json:"rows"`
	History    []admission.AdviceRecord `json:"history"`
	Investment *investmentReport        `json:"investment,omitempty"`
	Draft      *admission.FleetDocument `json:"draft,omitempty"`
	Impact     *admission.Impact        `json:"impact,omitempty"`
}

func cloneDocument(d admission.FleetDocument) admission.FleetDocument {
	raw, _ := json.Marshal(d)
	var out admission.FleetDocument
	_ = json.Unmarshal(raw, &out)
	return out
}

type demandSample struct {
	Key, Workflow, Pool string
	At                  time.Time
	Wait                int64
	Smaller             string
}

func (h *Handler) observedDemand(v admission.ForecastLedger, f reportTiming, t admission.ImpactTrace) map[string][]demandSample {
	eligible := map[string]admission.ImpactJob{}
	for _, j := range t.Jobs {
		if j.Status == "ready" && !j.Lower && len(j.Routes) > 0 {
			eligible[j.Key] = j
		}
	}
	out := map[string][]demandSample{}
	for _, j := range f.Recorded.Jobs {
		key := investmentDigest(recordedID(j))[:20]
		x, ok := eligible[key]
		if !ok {
			continue
		}
		delete(eligible, key)
		start, _ := time.Parse(time.RFC3339Nano, j.StartedAt)
		at := j.Timeline["queued_at"]
		row := demandSample{Key: key, Workflow: j.Workflow, At: at, Wait: waitSeconds(start.Sub(at))}
		for _, route := range v.Scopes.Scopes {
			p := v.Profiles[route.PoolID]
			if route.RepositoryID == x.Repository && route.Host == j.Server && p.SizeProfile == j.Profile && ciInt(p.Sequence) == j.Revision {
				row.Pool = route.PoolID
			}
		}
		if row.Pool == "" {
			continue
		}
		for _, route := range v.Scopes.Scopes {
			p := v.Profiles[route.PoolID]
			if route.Status == "placements_enabled" && route.RepositoryID == x.Repository && p.SizeProfile != j.Profile && slices.Contains(x.Routes, route.Host+"\x00"+route.PoolID) && canModelSmaller(j, v.Profiles[row.Pool].Resources, p.Resources) {
				row.Smaller = route.PoolID
				break
			}
		}
		out[x.Repository] = append(out[x.Repository], row)
	}
	return out
}

func observedTail(rows []demandSample) int64 {
	var waits []int64
	for _, x := range rows {
		waits = append(waits, x.Wait)
	}
	if len(waits) == 0 {
		return 0
	}
	slices.Sort(waits)
	return waits[(95*len(waits)-1)/100]
}
func adviceAlternative(field, change, risk, repo string, v admission.Impact, d *admission.FleetDocument) alternative {
	x := alternative{Field: field, Change: change, Risk: risk, draft: d, Fairness: map[string]int64{}}
	a, b := v.Current[repo], v.Proposed[repo]
	x.Cost, x.Currency = b.Cost, b.Currency
	for id, s := range v.Current {
		n := v.Proposed[id]
		if s.Tail != nil && n.Tail != nil {
			x.Fairness[id] = *s.Tail - *n.Tail
		}
		if n.Counts["served"] < s.Counts["served"] || n.Miss > s.Miss {
			x.Blocked = "Lost service or additional maximum breaches"
		}
	}
	for _, r := range v.Rows {
		if r.Current.Wait != nil && (r.Proposed.Wait == nil || *r.Proposed.Wait > *r.Current.Wait) {
			x.Displaced = append(x.Displaced, r.Key)
			if r.Repo != repo || r.Current.Protected {
				x.Blocked = "Displaced protected work or a neighbouring repository"
			}
		}
	}
	if a.Tail == nil || b.Tail == nil {
		x.Blocked = "Missing comparable exact waits"
	} else {
		x.Gain = *a.Tail - *b.Tail
		if x.Gain <= 0 && x.Blocked == "" {
			x.Blocked = "No tail improvement"
			for _, r := range v.Rows {
				if r.Repo == repo && r.Proposed.Constraint != "" && r.Proposed.Constraint != "rank or preference" {
					x.Blocked += " · " + r.Proposed.Constraint
					break
				}
			}
		}
	}
	return x
}

func compareVariation(base, variant admission.Impact, field, change, risk, id string) alternative {
	variant.Current = base.Current
	for i, row := range base.Rows {
		variant.Rows[i].Current = row.Current
	}
	return adviceAlternative(field, change, risk, id, variant, nil)
}
func recommend(ctx context.Context, v admission.ForecastLedger, doc admission.FleetExport, t admission.ImpactTrace, baseline admission.Impact, repo admission.BrokerRepositoryPolicy, samples []demandSample, until time.Time) (Recommendation, error) {
	id := repo.ID
	r := Recommendation{Repository: id, Observed: observedTail(samples), Samples: len(samples), Baseline: baseline.Current[id].Tail, Confidence: "low"}
	days := map[string]bool{}
	var slow demandSample
	for _, x := range samples {
		if x.Smaller != "" {
			r.Waste++
		}
		if slow.Key == "" || x.Wait > slow.Wait {
			slow = x
		}
		target := int64(300)
		for _, sc := range v.Scopes.Scopes {
			if sc.PoolID == x.Pool {
				if rule, ok := v.Policy.Targets.Resolve(sc.GroupID, id, x.Workflow); ok {
					target = rule.P95
				}
				break
			}
		}
		if x.Wait > target {
			days[x.At.UTC().Format(time.DateOnly)] = true
		}
	}
	r.Days = len(days)
	r.Workflow = slow.Workflow
	switch {
	case !v.Ready:
		r.Blocked = "Writer or inventory unavailable"
	case len(samples) < 3 || r.Baseline == nil:
		r.Blocked = "Fewer than three exact supported samples"
	case t.Omitted > 0 || strings.Contains(t.Coverage, "limited"):
		r.Blocked = "Incomplete comparison window"
	case len(days) < 2 && r.Waste < 3:
		r.Blocked = "No sustained pressure or repeated smaller fit"
	case len(doc.Drift) > 0 || len(doc.Unavailable) > 0:
		r.Blocked = "Policy drift or unavailable dependencies"
	default:
		r.Confidence = "directional"
	}
	d := doc.Current
	compare := func(field, change, risk string, candidate admission.FleetDocument) error {
		if admission.ValidateBrokerPolicy(candidate.Policy) != nil {
			r.Options = append(r.Options, alternative{Field: field, Change: change, Risk: risk, Blocked: "Outside policy limits"})
			return nil
		}
		x, e := v.CompareImpact(ctx, doc.Revision, t, d, candidate, nil, until)
		if e != nil {
			return e
		}
		r.Options = append(r.Options, adviceAlternative(field, change, risk, id, x, &candidate))
		return nil
	}
	for _, field := range []string{"max_runners", "weight", "placement"} {
		next := cloneDocument(d)
		for i, p := range next.Policy.Repositories {
			if p.ID != id {
				continue
			}
			switch field {
			case "max_runners":
				next.Policy.Repositories[i].MaxRunners++
			case "weight":
				next.Policy.Repositories[i].Weight++
			case "placement":
				next.Policy.Placement = "balanced"
				if d.Policy.Placement == "balanced" {
					next.Policy.Placement = "best_fit"
				}
			}
		}
		change := id + " · " + field + " +1"
		if field == "placement" {
			change = "fleet · placement → " + next.Policy.Placement
		}
		if e := compare(field, change, "May move competing work or invalidate temporary policy limits", next); e != nil {
			return r, e
		}
	}
	route := ""
	for _, j := range t.Jobs {
		if j.Key != slow.Key {
			continue
		}
		for _, k := range j.Routes {
			_, p, _ := strings.Cut(k, "\x00")
			if p != slow.Pool && v.Profiles[p].SizeProfile == j.Profile && d.Workflows[id][j.Workflow] != p {
				route = p
				break
			}
		}
	}
	if route != "" {
		next := cloneDocument(d)
		if next.Workflows[id] == nil {
			next.Workflows[id] = map[string]string{}
		}
		next.Workflows[id][slow.Workflow] = route
		if e := compare("routing", slow.Workflow+" → "+route, "May displace an existing team preference", next); e != nil {
			return r, e
		}
	} else {
		r.Options = append(r.Options, alternative{Field: "routing", Blocked: "No equivalent approved alternative"})
	}
	prep := v.Preparations[slow.Pool]
	if len(prep) >= 3 {
		upper := waitSeconds(percentileDuration(slices.Clone(prep), true))
		x := t
		x.Jobs = slices.Clone(t.Jobs)
		for i, j := range x.Jobs {
			if j.Repository == id && j.Workflow == slow.Workflow && slices.ContainsFunc(j.Routes, func(k string) bool { return strings.HasSuffix(k, "\x00"+slow.Pool) }) {
				x.Jobs[i].Setup = max(0, j.Setup-upper)
			}
		}
		faster, e := v.CompareImpact(ctx, doc.Revision, x, d, d, nil, until)
		if e != nil {
			return r, e
		}
		option := compareVariation(baseline, faster, "preparation", "One unregistered preparation · "+slow.Pool, "Full idle charge and potential displacement", id)
		option.Blocked = "Upper bound only. Separate preparation review required"
		r.Options = append(r.Options, option)
	} else {
		r.Options = append(r.Options, alternative{Field: "preparation", Blocked: "Fewer than three preparation timings"})
	}
	smaller := alternative{Field: "profile", Blocked: "No measured smaller fit"}
	for _, s := range samples {
		if s.Smaller != "" {
			x := t
			x.Jobs = slices.Clone(t.Jobs)
			for i, j := range x.Jobs {
				if j.Repository != id || j.Workflow != s.Workflow {
					continue
				}
				if slices.ContainsFunc(samples, func(m demandSample) bool { return m.Key == j.Key && m.Smaller == s.Smaller }) {
					x.Jobs[i].Profile = v.Profiles[s.Smaller].SizeProfile
					x.Jobs[i].Routes = slices.DeleteFunc(slices.Clone(j.Routes), func(k string) bool { return !strings.HasSuffix(k, "\x00"+s.Smaller) })
				}
			}
			reduced, e := v.CompareImpact(ctx, doc.Revision, x, d, d, nil, until)
			if e != nil {
				return r, e
			}
			smaller = compareVariation(baseline, reduced, "profile", s.Workflow+" → "+s.Smaller, "Execution time and peak resource regressions", id)
			smaller.Blocked = "Use separate measured profile trial. Runtime gain unknown"
			break
		}
	}
	r.Options = append(r.Options, smaller)
	sort.SliceStable(r.Options, func(i, j int) bool {
		a, b := r.Options[i], r.Options[j]
		if (a.Blocked == "") != (b.Blocked == "") {
			return a.Blocked == ""
		}
		return a.Gain > b.Gain
	})
	if r.Options[0].Blocked != "" && r.Blocked == "" {
		r.Blocked = "No safe policy gain. Review alternatives independently"
	}
	// Exclude collection time and journal sequence from dismissal identity.
	r.Key = notify.Hash([]any{doc.Site, doc.Revision, id, slow.Workflow, r.Options[0].Change})
	r.Evidence = notify.Hash([]any{r.Key, samples, r.Options, r.Blocked, baseline.Current, t.Coverage})
	return r, nil
}

func (h *Handler) Advice(ctx context.Context, gen uint64, leaf string, routes admission.TeamRoutes, c *AdviceCommand) (AdviceView, error) {
	var out AdviceView
	doc, e := h.store.ExportFleet(ctx, gen, leaf, routes, h.incidents != nil)
	if e != nil {
		return out, e
	}
	v, e := h.store.ReadForecastLedger(ctx)
	if e != nil {
		return out, e
	}
	now := v.At
	out = AdviceView{Generation: gen, Revision: doc.Revision, At: now, Until: now.Add(time.Minute), Rows: []Recommendation{}}
	f, ok := h.reportTiming(now)
	if !ok || !now.Before(f.Recorded.Expires) {
		f = reportTiming{}
	} else {
		for _, end := range []time.Time{f.At.Add(ciDisplayLifetime), f.Recorded.Expires} {
			if end.Before(out.Until) {
				out.Until = end
			}
		}
		if w := h.reports; w != nil {
			state := w.state.Load()
			f, _ = matchArrivals(f, state.Arrivals)
			if history := state.Planning; len(history) > 0 && state.PlanningError == "" {
				x := history[len(history)-1]
				if x.Ledger == v.ImpactState() && notify.Hash(x.Inputs) == notify.Hash(w.config.Planning) && x.Feed.Equal(f.At) && x.Policy == v.Policy.Revision && now.Before(x.Inputs.Expires) && x.Inputs.valid() {
					out.Investment = &x
					if x.Inputs.Expires.Before(out.Until) {
						out.Until = x.Inputs.Expires
					}
				}
			}
		}
	}
	if m := v.Policy.Model; m != nil {
		for _, p := range m.Routes {
			if until := time.Unix(p.ValidUntil, 0).UTC(); until.After(now) && until.Before(out.Until) {
				out.Until = until
			}
		}
	}
	t := h.impactTrace(ctx, v, f)
	out.Coverage = t.Coverage
	out.Omitted = t.Omitted
	base, e := v.CompareImpact(ctx, doc.Revision, t, doc.Current, doc.Current, nil, out.Until)
	if e != nil {
		return out, e
	}
	observed := h.observedDemand(v, f, t)
	var keys []string
	for _, p := range doc.Current.Policy.Repositories {
		if len(observed[p.ID]) == 0 {
			continue
		}
		if len(out.Rows) >= 16 {
			out.Omitted += len(observed[p.ID])
			continue
		}
		r, err := recommend(ctx, v, doc, t, base, p, observed[p.ID], out.Until)
		if err != nil {
			return out, err
		}
		keys = append(keys, r.Key)
		out.Rows = append(out.Rows, r)
	}
	history, e := h.store.AdviceHistory(ctx, keys)
	if e != nil || !h.store.ForecastCurrent(ctx, v.Head) || !time.Now().Before(out.Until) {
		return out, admission.ErrBrokerConflict
	}
	out.History = history
	prior := map[string]*admission.AdviceRecord{}
	for i := range history {
		prior[history[i].Key] = &history[i]
	}
	for i := range out.Rows {
		r := &out.Rows[i]
		if record := prior[r.Key]; record != nil && record.Evidence == r.Evidence {
			r.Decision = record
		}
	}
	sort.SliceStable(out.Rows, func(i, j int) bool {
		a, b := out.Rows[i], out.Rows[j]
		if (a.Blocked == "") != (b.Blocked == "") {
			return a.Blocked == ""
		}
		return a.Options[0].Gain > b.Options[0].Gain
	})
	if c == nil {
		return out, nil
	}
	if c.Generation != gen || !now.Before(c.Until) || c.Until.After(now.Add(2*time.Minute)) {
		return out, admission.ErrBrokerConflict
	}
	old := prior[c.Key]
	if old == nil && c.Prior != "" || old != nil && old.Operation != c.Prior {
		return out, admission.ErrBrokerConflict
	}
	var record admission.AdviceRecord
	if c.Action == "outcome" {
		if old == nil || old.Action != "track" || old.Evidence != c.Evidence {
			return out, admission.ErrDenied
		}
		record = *old
		since := old.At
		if notify.Hash(doc.Current) != old.Expected || len(doc.History) == 0 || len(doc.Drift) > 0 {
			record.Confounders = append(record.Confounders, "Current document differs from tracked proposal")
		} else {
			changed, err := time.Parse(time.RFC3339Nano, doc.History[0].At)
			if err != nil || !changed.After(since) {
				record.Confounders = append(record.Confounders, "No verified later change")
			} else {
				since = changed
			}
			for _, op := range doc.History[1:] {
				if at, _ := time.Parse(time.RFC3339Nano, op.At); at.After(old.At) {
					record.Confounders = append(record.Confounders, "Multiple changes in period")
					break
				}
			}
		}
		var later []demandSample
		for _, x := range observed[old.Repository] {
			if x.At.After(since) {
				later = append(later, x)
			}
		}
		if len(later) == 0 {
			return out, admission.ErrDenied
		}
		record.Eligible = len(later)
		p := observedTail(later)
		record.Actual = &p
		if len(later) < old.Samples || t.Omitted > 0 || f.Recorded.Limited {
			record.Confounders = append(record.Confounders, "Different sample size or limited window")
		}
		if len(v.Charges) > 0 {
			record.Confounders = append(record.Confounders, "Concurrent charged work")
		}
	} else {
		ix := slices.IndexFunc(out.Rows, func(r Recommendation) bool { return r.Key == c.Key && r.Evidence == c.Evidence })
		if ix < 0 {
			return out, admission.ErrBrokerConflict
		}
		r := out.Rows[ix]
		x := r.Options[0]
		record = admission.AdviceRecord{Key: r.Key, Evidence: r.Evidence, Revision: doc.Revision, Repository: r.Repository, Field: x.Field, Baseline: r.Observed, Samples: r.Samples, Gain: x.Gain}
		if r.Decision != nil {
			record.Owner = r.Decision.Owner
		}
		if x.draft != nil {
			record.Expected = notify.Hash(*x.draft)
		}
		switch c.Action {
		case "review", "track":
			if x.draft == nil || r.Blocked != "" || x.Blocked != "" {
				return out, admission.ErrDenied
			}
			raw, _ := json.Marshal(x.draft)
			edit := admission.FleetEdit{Generation: gen, Site: doc.Site, Revision: doc.Revision, Operation: c.Operation, Document: string(raw)}
			diff, err := h.store.ReviewFleet(ctx, leaf, edit, *x.draft, routes, h.incidents != nil)
			if err != nil {
				return out, err
			}
			impact, err := h.CompareFleet(ctx, edit, diff)
			if err != nil || impact.Pin.Ledger != v.ImpactState() || !impact.Feed.Equal(t.Feed) {
				return out, admission.ErrBrokerConflict
			}
			out.Draft = &diff.After
			out.Impact = &impact
			if c.Action == "review" {
				return out, nil
			}
		case "dismiss":
			if !managementText(c.Reason, 160) {
				return out, admission.ErrDenied
			}
			record.Reason = c.Reason
		case "snooze":
			record.Snooze = now.Add(24 * time.Hour)
		case "assign":
			if !notify.Identifier(c.Owner) {
				return out, admission.ErrDenied
			}
			record.Owner = c.Owner
		case "revisit":
		default:
			return out, admission.ErrDenied
		}
	}
	record.Action = c.Action
	record.Operation = c.Operation
	record.At = now
	if e = h.store.RecordAdvice(ctx, gen, leaf, v.Head, out.Until, record); e != nil {
		return out, e
	}
	return h.Advice(ctx, gen, leaf, routes, nil)
}
