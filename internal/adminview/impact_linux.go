package adminview

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func (h *Handler) impactTrace(ctx context.Context, v admission.ForecastLedger, f reportTiming) admission.ImpactTrace {
	t := admission.ImpactTrace{Source: "recorded", Coverage: "no fresh job evidence", Feed: f.At}
	if f.At.IsZero() {
		return t
	}
	t.Coverage = f.Coverage
	if f.Recorded.Limited {
		t.Coverage += " · limited history"
	}
	seen := map[attemptID]bool{}
	start := f.At.Add(-7 * 24 * time.Hour)
	add := func(key attemptID, j admission.ImpactJob) {
		if len(t.Jobs) >= 64 {
			t.Omitted++
			return
		}
		j.Key = investmentDigest(key)[:20]
		j.Workflow = key.Workflow
		if h.jobRepository != nil {
			j.Repository = h.jobRepository(key.Source, key.Repo)
		}
		if j.Repository == "" {
			j.Repository = "unmapped"
			if j.Status == "ready" {
				j.Status = "unknown"
			}
		}
		if j.Status == "ready" && h.forecastRoute != nil {
			for _, row := range v.Scopes.Scopes {
				if row.RepositoryID == j.Repository && h.forecastRoute(key.Source, key.Repo, key.Workflow, row) {
					j.Routes = append(j.Routes, row.Host+"\x00"+row.PoolID)
				}
			}
		}
		t.Jobs = append(t.Jobs, j)
	}
	for _, j := range f.Recorded.Jobs {
		if ctx.Err() != nil {
			return t
		}
		key := recordedID(j)
		if seen[key] {
			t.Omitted++
			continue
		}
		seen[key] = true
		q, r, end := j.Timeline["queued_at"], j.Timeline["lane_reserved"], j.Timeline["released"]
		lower := q.IsZero()
		if lower {
			q = j.Timeline["first_queued_observed_at"]
		}
		begin, _ := time.Parse(time.RFC3339Nano, j.StartedAt)
		done, _ := time.Parse(time.RFC3339Nano, j.CompletedAt)
		x := admission.ImpactJob{Profile: j.Profile, Lower: lower, Status: "unknown"}
		if !q.IsZero() && !q.Before(start) && !q.After(f.At) {
			x.Arrival = int64(q.Sub(start) / time.Second)
		}
		switch {
		case j.Conclusion == "cancelled":
			x.Status = "cancelled"
		case done.IsZero() || end.IsZero():
			x.Status = "censored"
		case q.IsZero() || q.Before(start) || r.Before(q) || begin.Before(r) || !done.After(begin) || end.Before(done) || end.After(f.At) || j.Profile == "" || j.Conclusion == "":
		default:
			for _, p := range v.Profiles {
				if h.jobRepository != nil && p.Repository == h.jobRepository(j.Source, j.Repository) && p.SizeProfile == j.Profile && ciInt(p.Sequence) == j.Revision && ciInt(p.Resources.CPU) == j.CPU && ciInt(p.Resources.RAM) == j.RAM && ciInt(p.Resources.Disk) == j.Disk {
					x.Status = "ready"
					x.Setup = waitSeconds(begin.Sub(r))
					x.Duration = max(1, waitSeconds(end.Sub(begin)))
					break
				}
			}
		}
		add(key, x)
	}
	for _, a := range f.View.Attempts {
		for _, j := range a.Jobs {
			k := attemptID{a.Source, a.RepoID, a.Workflow, a.Run, a.Attempt, j.ID}
			if seen[k] {
				continue
			}
			seen[k] = true
			state := "unknown"
			if j.Conclusion == "cancelled" {
				state = "cancelled"
			} else if j.Status == "queued" || j.Status == "in_progress" {
				state = "censored"
			} else if j.Conclusion != "" && j.Execution == nil {
				state = "unserved"
			}
			add(k, admission.ImpactJob{Status: state, Lower: j.ActiveQueue != nil})
		}
	}
	sort.SliceStable(t.Jobs, func(i, j int) bool {
		return t.Jobs[i].Arrival < t.Jobs[j].Arrival || t.Jobs[i].Arrival == t.Jobs[j].Arrival && t.Jobs[i].Key < t.Jobs[j].Key
	})
	return t
}

func (h *Handler) CompareFleet(ctx context.Context, edit admission.FleetEdit, diff admission.FleetDiff) (admission.Impact, error) {
	var empty admission.Impact
	v, e := h.store.ReadForecastLedger(ctx)
	if e != nil {
		return empty, e
	}
	now := v.At
	if p := edit.Impact; p != nil {
		if now.Before(p.At) || !now.Before(p.Until) || p.Ledger != v.ImpactState() {
			return empty, admission.ErrBrokerConflict
		}
		v.At = p.At
	}
	until := v.At.Add(2 * time.Minute)
	for _, d := range []admission.FleetDocument{diff.Before, diff.After} {
		if model := d.Policy.Model; model != nil {
			for _, m := range model.Routes {
				if x := time.Unix(m.ValidUntil, 0).UTC(); x.After(v.At) && x.Before(until) {
					until = x
				}
			}
		}
	}
	var trace admission.ImpactTrace
	var mapping map[string]string
	if sc := edit.Scenario; sc != nil {
		if !sc.Valid(v, diff.After) || edit.Review != "" {
			return empty, admission.ErrDenied
		}
		mapping = sc.Mapping
		if sc.Jobs != nil {
			trace = admission.ImpactTrace{Source: "synthetic", Coverage: "operator supplied", Jobs: slices.Clone(sc.Jobs)}
		}
	}
	if trace.Source == "" {
		feed, ok := h.reportTiming(now)
		if !ok {
			feed = reportTiming{}
		} else {
			if end := feed.At.Add(ciDisplayLifetime); end.Before(until) {
				until = end
			}
			if !feed.Recorded.Expires.IsZero() && feed.Recorded.Expires.Before(until) {
				if feed.Recorded.Expires.After(now) {
					until = feed.Recorded.Expires
				} else {
					feed.Recorded = ciRecordedHistory{Limited: true}
				}
			}
			if w := h.reports; w != nil {
				feed, _ = matchArrivals(feed, w.state.Load().Arrivals)
			}
		}
		trace = h.impactTrace(ctx, v, feed)
	}
	impact, e := v.CompareImpact(ctx, edit.Revision, trace, diff.Before, diff.After, mapping, until)
	if e != nil || ctx.Err() != nil || !time.Now().Before(until) || edit.Impact != nil && *edit.Impact != impact.Pin {
		return empty, admission.ErrBrokerConflict
	}
	return impact, nil
}

// SharingReview stays on the independent operator surface. It compares
// new openings and never subtracts charges for expired loans.
func (h *Handler) SharingReview(ctx context.Context) (any, error) {
	report, e := h.store.Sharing(ctx)
	if e != nil {
		return nil, e
	}
	out := map[string]any{"report": report}
	c := report.Policy
	if c == nil {
		return out, nil
	}
	f, ok := h.reportTiming(time.Now().UTC())
	if !ok || h.jobRepository == nil {
		return out, nil
	}
	ages := map[string]int64{}
	for _, a := range f.View.Attempts {
		id := h.jobRepository(a.Source, a.RepoID)
		if _, ok := c.Shares[id]; !ok {
			continue
		}
		for _, j := range a.Jobs {
			if j.Status != "queued" || j.ActiveQueue == nil {
				continue
			}
			if n, err := strconv.ParseInt(j.ActiveQueue.Nanoseconds, 10, 64); err == nil && n >= 0 {
				ages[id] = max(ages[id], n/int64(time.Second))
			}
		}
	}
	out["oldest_wait_seconds"] = ages
	return out, nil
}
