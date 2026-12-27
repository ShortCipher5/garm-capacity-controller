package adminview

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

const timelinePath = "/admin/api/v1/timeline"

type traceEvent struct {
	At        time.Time `json:"at"`
	Kind      string    `json:"kind"`
	Source    string    `json:"source"`
	Host      string    `json:"host,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Context   bool      `json:"context"`
	Duplicate bool      `json:"duplicate,omitempty"`
	Conflict  bool      `json:"conflict,omitempty"`
}
type timelineView struct {
	Diagnosis *Diagnosis          `json:"diagnosis,omitempty"`
	Identity  map[string]string   `json:"identity"`
	Ledger    time.Time           `json:"ledger_at"`
	Archive   time.Time           `json:"archive_at,omitzero"`
	Latest    time.Time           `json:"last_observed,omitzero"`
	Incidents time.Time           `json:"incidents_at,omitzero"`
	Resources admission.Resources `json:"resources"`
	Conflict  bool                `json:"conflict"`
	Gaps      []string            `json:"gaps"`
	Events    []traceEvent        `json:"events"`
}

func traceID(n int64) string {
	if n <= 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

func (h *Handler) serveTimeline(w http.ResponseWriter, r *http.Request) {
	h.serveReport(w, r, func(ctx context.Context) (any, error) {
		p, err := reportParams(r, "source", "repository", "workflow", "run", "attempt", "job", "request")
		if err != nil {
			return nil, err
		}
		var job cihealth.JobKey
		if p.Get("request") == "" {
			a := &job.Attempt
			a.Source = p.Get("source")
			if !ciHealthSourceLabel(a.Source) {
				return nil, admission.ErrOutstandingQuery
			}
			for key, target := range map[string]*int64{"repository": &a.RepositoryID, "workflow": &a.WorkflowID, "run": &a.RunID, "attempt": &a.Attempt, "job": &job.JobID} {
				*target, err = strconv.ParseInt(p.Get(key), 10, 64)
				if err != nil || *target <= 0 || traceID(*target) != p.Get(key) {
					return nil, admission.ErrOutstandingQuery
				}
			}
		} else if len(p) != 1 {
			return nil, admission.ErrOutstandingQuery
		}
		t, err := h.store.ReadOperationTrace(ctx, job, p.Get("request"))
		if err != nil {
			return nil, err
		}
		a := t.Job.Attempt
		ids := map[string]string{"source": a.Source, "repository": traceID(a.RepositoryID), "workflow": traceID(a.WorkflowID), "run": traceID(a.RunID), "attempt": traceID(a.Attempt), "job": traceID(t.Job.JobID), "request": t.Request, "lane": t.Lane, "original": t.Original, "runner": traceID(t.Runner), "host": t.Host, "pool": t.Pool}
		v := timelineView{Identity: ids, Ledger: t.ReadAt, Resources: t.Size, Conflict: t.Conflict, Events: []traceEvent{}, Gaps: []string{}}
		if t.Limited {
			v.Gaps = append(v.Gaps, "policy or reconciliation context truncated")
		}
		if t.Conflict {
			v.Gaps = append(v.Gaps, "conflicting original or journal records")
		}
		for _, point := range t.Points {
			host := t.Host
			if point.Context {
				host = ""
			}
			v.Events = append(v.Events, traceEvent{At: point.At, Kind: point.Kind, Host: host, Source: "ledger", Context: point.Context || t.Conflict})
		}
		if t.Job.JobID == 0 {
			v.Gaps = append(v.Gaps, "job identity unconfirmed")
		}
		if h.observations != nil && (t.Job.JobID != 0 || t.Request != "") {
			synthetic := false
			f := observations.Filter{Timeline: true, Limit: observations.MaxBatch, JobID: ids["job"], Repository: ids["repository"], Workflow: ids["workflow"], Synthetic: &synthetic}
			if f.JobID == "" {
				f.RequestID = t.Request
			}
			page, err := h.observations.Query(ctx, f)
			if err == nil {
				v.Archive = page.AsOf
				if page.NextBefore != 0 || page.Removed > 0 {
					v.Gaps = append(v.Gaps, "archive bounded by retention or page limit")
				}
				for _, e := range page.Events {
					if f.JobID != "" && (e.Attempt != a.Attempt || e.RunID != ids["run"] || e.AttemptSource != "" && e.AttemptSource != a.Source) {
						continue
					}
					if e.AttemptSource != "" && e.ObservedAt.After(v.Latest) {
						v.Latest = e.ObservedAt
					}
					mismatch := e.RequestID != "" && t.Request != "" && e.RequestID != t.Request || e.RunnerID != "" && t.Runner > 0 && e.RunnerID != ids["runner"] || e.Server != "" && t.Host != "" && e.Server != t.Host
					detail := ""
					if e.Decision != nil {
						detail = "Policy " + e.Decision.PolicyRevision
					}
					v.Events = append(v.Events, traceEvent{At: e.OccurredAt, Source: "archive", Kind: e.Kind, Detail: detail, Host: e.Server,
						Context: mismatch || e.Confidence == "inferred" || t.Conflict || e.AttemptSource == "" || f.JobID == "", Conflict: mismatch})
					if mismatch {
						v.Conflict = true
					}
				}
			}
		}
		if v.Archive.IsZero() {
			v.Gaps = append(v.Gaps, "archive unavailable or unmatched")
		}
		var start, end time.Time
		for _, e := range v.Events {
			if e.Context && !(t.Conflict && e.Source == "ledger" && e.Host != "") {
				continue
			}
			if start.IsZero() || e.At.Before(start) {
				start = e.At
			}
			if e.At.After(end) {
				end = e.At
			}
		}
		if !end.IsZero() {
			start = start.Add(-time.Hour)
			end = end.Add(time.Hour)
		}
		if h.incidents != nil {
			report := h.incidents.Report()
			if !report.Unavailable {
				v.Incidents = report.Checked
				if report.Omitted != 0 || report.AuditGap != nil || report.LastGap != nil {
					v.Gaps = append(v.Gaps, "incident journal incomplete")
				}
				relevant := map[uint64]string{}
				for _, i := range report.Rows {
					ref := i.Workload
					if ref != nil && (ref.Synthetic || ref.Repository != ids["repository"] || ref.JobID != ids["job"] || ref.RunID != ids["run"] || ref.Attempt != a.Attempt) {
						continue
					}
					relevant[i.ID] = i.Rule
				}
				for _, transition := range report.Transitions {
					if rule, ok := relevant[transition.ID]; ok {
						v.Events = append(v.Events, traceEvent{At: transition.At, Source: "incident", Kind: transition.State, Detail: rule, Context: true})
					}
				}
			}
		}
		if v.Incidents.IsZero() {
			v.Gaps = append(v.Gaps, "incident history unavailable")
		}
		if t.Job.JobID > 0 && !v.Conflict {
			v.Diagnosis = h.Diagnose(ctx, attemptID{ids["source"], ids["repository"], ids["workflow"], ids["run"], ids["attempt"], ids["job"]}, "")
		}
		v.finish(start, end)
		return v, nil
	})
}

func (v *timelineView) finish(start, end time.Time) {
	sort.SliceStable(v.Events, func(i, j int) bool {
		a, b := v.Events[i], v.Events[j]
		if !a.At.Equal(b.At) {
			return a.At.Before(b.At)
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Source < b.Source
	})
	out := []traceEvent{}
	seen := map[string]int{}
	for _, e := range v.Events {
		if e.Context && e.Source != "archive" && e.Host == "" && (e.At.Before(start) || e.At.After(end)) {
			continue
		}
		if !e.Context {
			if index, ok := seen[e.Kind]; ok {
				if out[index].At.Equal(e.At) {
					e.Duplicate = true
				} else if e.Kind != "queue_observed" && e.Kind != "decision" {
					e.Conflict = true
					out[index].Conflict = true
					v.Conflict = true
				}
			} else {
				seen[e.Kind] = len(out)
			}
		}
		out = append(out, e)
	}
	for _, name := range []string{"queued", "reserved", "placement", "registration_observed", "assignment_observed", "execution_started", "completed", "process_retired", "released"} {
		if i, ok := seen[name]; !ok || out[i].Conflict {
			v.Gaps = append(v.Gaps, name)
		}
	}
	if len(out) > 640 {
		v.Gaps = append(v.Gaps, "timeline truncated")
		out = out[:640]
	}
	v.Events = out
}
