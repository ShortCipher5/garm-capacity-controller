package adminview

import (
	"context"
	"encoding/json"
	"errors"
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

func waitSeconds(d time.Duration) int64 {
	n := int64(d / time.Second)
	if d%time.Second > 0 {
		n++
	}
	return n
}

type decisionKey struct{ repo, wf, job string }
type targetScope struct {
	Revision int64  `json:"revision"`
	Group    string `json:"group"`
	Repo     string `json:"repository,omitempty"`
	Workflow string `json:"workflow,omitempty"`
	P95      int64  `json:"p95_seconds"`
	Max      int64  `json:"max_seconds"`
}
type targetSample struct {
	Queued   *targetScope `json:"queued_scope,omitempty"`
	Assigned *targetScope `json:"assigned_scope,omitempty"`

	Key   attemptID   `json:"key"`
	Scope targetScope `json:"scope"`
	Month string      `json:"month"`
	Wait  int64       `json:"wait_seconds"`
	Basis string      `json:"basis"`
}
type targetLive struct {
	targetSample
	Over        int64     `json:"breach_seconds"`
	Signal      string    `json:"signal"`
	Until       time.Time `json:"valid_until,omitzero"`
	Evidence    string    `json:"evidence"`
	Competitors []string  `json:"competitors,omitempty"`
	Advice      string    `json:"advice"`
}
type targetSummary struct {
	Scope   targetScope `json:"scope"`
	Month   string      `json:"month"`
	Total   int         `json:"total"`
	Exact   int         `json:"exact"`
	Over    int         `json:"over_max"`
	Excess  int64       `json:"excess_seconds"`
	P95     *int64      `json:"p95_seconds,omitempty"`
	Maximum *int64      `json:"maximum_seconds,omitempty"`
	waits   []int64
}
type targetView struct {
	Status    string          `json:"status"`
	Feed      time.Time       `json:"observed_at,omitzero"`
	Head      int64           `json:"-"`
	Partial   bool            `json:"partial"`
	Truncated bool            `json:"truncated"`
	Unmatched int             `json:"unmatched"`
	Current   []targetLive    `json:"current"`
	Months    []targetSummary `json:"months"`
}
type queuedTarget struct {
	Scope targetScope
	At    time.Time
}

type targetBook struct {
	Waiting   map[string]queuedTarget `json:",omitempty"`
	Site      string
	Truncated bool
	Samples   []targetSample
}

const targetFile = "service-targets.v1.json"

func (w *reportWorker) targetHistory() (targetBook, error) {
	site := w.state.Load().History.Site
	path := filepath.Join(w.config.Directory, targetFile)
	if _, e := os.Lstat(path); errors.Is(e, os.ErrNotExist) {
		return targetBook{Site: site}, nil
	}
	var b targetBook
	raw, err := securefiles.Read(path, 4<<20)
	if err != nil || json.Unmarshal(raw, &b) != nil || b.Site != site || len(b.Samples) > 2048 || len(b.Waiting) > 2048 {
		return b, ErrConfiguration
	}
	return b, nil
}

func (h *Handler) targetFor(v admission.ForecastLedger, k attemptID, group string) (targetScope, bool) {
	var result targetScope
	if h.forecastRoute == nil {
		return result, false
	}
	for _, s := range v.Scopes.Scopes {
		if group != "" && s.GroupID != group || !h.forecastRoute(k.Source, k.Repo, k.Workflow, s) {
			continue
		}
		t, ok := v.Policy.Targets.Resolve(s.GroupID, s.RepositoryID, k.Workflow)
		if !ok {
			return targetScope{}, false
		}
		next := targetScope{v.Policy.Revision, t.Group, t.Repository, t.Workflow, t.P95, t.Max}
		if result.Group != "" && next != result {
			return targetScope{}, false
		}
		result = next
	}
	return result, result.Group != ""
}

func targetEvidence(s targetSample, f forecast, e observations.Event, now time.Time) targetLive {
	l := targetLive{targetSample: s, Signal: "within maximum so far", Evidence: f.Constraint, Advice: "Inspect queue timestamps and approved routes before changing limits."}
	if l.Evidence == "" {
		l.Evidence = "route evidence unavailable"
	}
	if d := e.Decision; d != nil && d.PolicyRevision == ciInt(s.Scope.Revision) && d.SnapshotValidUntil != nil && d.SnapshotValidUntil.After(now) {
		l.Competitors = d.Competitors[:min(4, len(d.Competitors))]
		for _, c := range d.Candidates {
			if c.Eligible != nil && !*c.Eligible && len(c.Reasons) > 0 {
				l.Evidence += " · " + c.Reasons[0]
				break
			}
		}
	}
	switch {
	case s.Basis == "unknown":
		l.Signal = "unknown wait"
	case s.Wait > s.Scope.Max:
		l.Signal = "maximum exceeded"
		l.Over = s.Wait - s.Scope.Max
	case f.Confidence == "higher" && f.High > 0 && f.Until.After(now) && s.Wait+f.High > s.Scope.Max:
		l.Signal = "maximum at risk · " + ciInt(f.Low) + "–" + ciInt(f.High) + " s additional wait"
		l.Until = f.Until
	case s.Wait > s.Scope.P95:
		l.Signal = "above P95 goal"
	case s.Basis != "observed_endpoints":
		l.Signal = "lower bound only"
	}
	if strings.Contains(l.Evidence, "limit") || strings.Contains(l.Evidence, "budget") || strings.Contains(l.Evidence, "ceiling") {
		l.Advice = "Compare occupied slots and competing work in the policy preview before adjusting a ceiling."
	} else if strings.Contains(l.Evidence, "retirement") || strings.Contains(l.Evidence, "occupied") {
		l.Advice = "Inspect retained charges and verify drain and retirement evidence."
	} else if len(l.Competitors) > 0 {
		l.Advice = "Review competing proposals, priorities and aging before enabling a boost."
	}
	return l
}

func (v *targetView) summarize(samples []targetSample) {
	type bucket struct {
		scope targetScope
		month string
	}
	index := map[bucket]int{}
	for _, s := range samples {
		key := bucket{s.Scope, s.Month}
		i, ok := index[key]
		if !ok {
			i = len(v.Months)
			index[key] = i
			v.Months = append(v.Months, targetSummary{Scope: s.Scope, Month: s.Month})
		}
		b := &v.Months[i]
		b.Total++
		if s.Basis == "observed_endpoints" {
			b.Exact++
			b.waits = append(b.waits, s.Wait)
		}
		if s.Wait > s.Scope.Max {
			b.Over++
			b.Excess += s.Wait - s.Scope.Max
		}
	}
	for i := range v.Months {
		b := &v.Months[i]
		if b.Exact == 0 {
			continue
		}
		sort.Slice(b.waits, func(i, j int) bool { return b.waits[i] < b.waits[j] })
		b.P95 = &b.waits[(95*b.Exact-1)/100]
		b.Maximum = &b.waits[b.Exact-1]
	}
	sort.SliceStable(v.Months, func(i, j int) bool { return v.Months[i].Month > v.Months[j].Month })
}

func (h *Handler) buildTargets(ctx context.Context, ledger admission.ForecastLedger, feed reportTiming, forecasts []forecast, decisions map[decisionKey]observations.Event, current func(context.Context) bool) targetView {
	v := targetView{Head: ledger.Head, Feed: feed.At, Status: "no active targets", Partial: feed.Coverage == "bounded_partial" || feed.Recorded.Limited}
	book, err := h.reports.targetHistory()
	if err != nil {
		return targetView{Status: "target history unavailable"}
	}
	if book.Waiting == nil {
		book.Waiting = map[string]queuedTarget{}
	}
	for id, row := range book.Waiting {
		if ledger.At.Sub(row.At) > 31*24*time.Hour {
			delete(book.Waiting, id)
			book.Truncated = true
		}
	}
	seen := map[attemptID]int{}
	for i, s := range book.Samples {
		seen[s.Key] = i
	}
	byJob := map[attemptID]forecast{}
	for _, f := range forecasts {
		byJob[f.Key] = f
	}
	active := ledger.Policy.Targets != nil && len(ledger.Policy.Targets.Rules) > 0
	if active || len(book.Waiting) > 0 {
		v.Status = "observed"
		counts := map[decisionKey]int{}
		for _, a := range feed.View.Attempts {
			for _, j := range a.Jobs {
				if j.Status == "queued" {
					counts[decisionKey{a.RepoID, a.Workflow, j.ID}]++
				}
			}
		}
		for _, a := range feed.View.Attempts {
			for _, j := range a.Jobs {
				if j.Status != "queued" {
					continue
				}
				k := attemptID{a.Source, a.RepoID, a.Workflow, a.Run, a.Attempt, j.ID}
				e := decisions[decisionKey{k.Repo, k.Workflow, k.Job}]
				if counts[decisionKey{k.Repo, k.Workflow, k.Job}] != 1 || e.Decision == nil || e.Decision.PolicyRevision != ciInt(ledger.Policy.Revision) || e.Decision.SnapshotValidUntil == nil || !e.Decision.SnapshotValidUntil.After(ledger.At) || e.AttemptSource != "" && e.AttemptSource != k.Source || e.RunID != "" && (e.RunID != k.Run || traceID(e.Attempt) != k.Attempt) {
					e = observations.Event{}
				}
				scope, ok := h.targetFor(ledger, k, e.Group)
				id := investmentDigest(k)
				if original, found := book.Waiting[id]; found {
					scope, ok = original.Scope, true
				} else if ok && counts[decisionKey{k.Repo, k.Workflow, k.Job}] == 1 {
					if len(book.Waiting) < 2048 {
						book.Waiting[id] = queuedTarget{scope, ledger.At}
					} else {
						book.Truncated = true
					}
				}
				if !ok {
					v.Unmatched++
					continue
				}
				s := targetSample{Key: k, Scope: scope, Month: "waiting", Basis: "unknown"}
				if span := j.ActiveQueue; span != nil {
					if ns, err := strconv.ParseInt(span.Nanoseconds, 10, 64); err == nil && ns >= 0 {
						s.Basis = span.Basis
						s.Wait = waitSeconds(time.Duration(ns))
					}
				}
				v.Current = append(v.Current, targetEvidence(s, byJob[k], e, ledger.At))
			}
		}
		if !feed.Recorded.Expires.After(ledger.At) {
			v.Partial = true
			feed.Recorded.Jobs = nil
		}
		for _, j := range feed.Recorded.Jobs {
			k := recordedID(j)
			idx, exists := seen[k]
			if exists && book.Samples[idx].Basis == "observed_endpoints" {
				continue
			}
			start, err := time.Parse(time.RFC3339Nano, j.StartedAt)
			if err != nil || start.After(ledger.At) {
				v.Unmatched++
				continue
			}
			scope, ok := h.targetFor(ledger, k, j.GroupID)
			var assigned, queued *targetScope
			if ok {
				atAssignment := scope
				assigned = &atAssignment
			}
			id := investmentDigest(k)
			if original, found := book.Waiting[id]; found && !original.At.After(start) {
				scope, ok = original.Scope, true
				queued = &original.Scope
				delete(book.Waiting, id)
			}
			if !ok {
				v.Unmatched++
				continue
			}
			s := targetSample{Key: k, Scope: scope, Queued: queued, Assigned: assigned, Month: start.UTC().Format("2006-01"), Basis: "unknown"}
			for _, origin := range []string{"queued_at", "first_queued_observed_at"} {
				if t := j.Timeline[origin]; !t.IsZero() && !t.After(start) {
					s.Wait = waitSeconds(start.Sub(t))
					s.Basis = "observed_endpoints"
					if origin != "queued_at" {
						s.Basis = "observed_lower_bound"
					}
					break
				}
			}
			if exists {
				if s.Basis == "observed_endpoints" || book.Samples[idx].Basis == "unknown" {
					s.Scope = book.Samples[idx].Scope
					s.Queued, s.Assigned = book.Samples[idx].Queued, book.Samples[idx].Assigned
					book.Samples[idx] = s
				}
			} else {
				seen[k] = len(book.Samples)
				book.Samples = append(book.Samples, s)
			}
		}
		if len(book.Samples) > 2048 {
			book.Samples = book.Samples[len(book.Samples)-2048:]
			book.Truncated = true
		}
		if !h.store.ForecastCurrent(ctx, ledger.Head) || h.reports.publish(ctx, targetFile, book, 4<<20, current) != nil {
			return targetView{Status: "publication unavailable"}
		}
	}
	v.Truncated = book.Truncated
	for _, l := range v.Current {
		book.Samples = append(book.Samples, l.targetSample)
	}
	v.summarize(book.Samples)
	return v
}

func (h *Handler) readTargets(ctx context.Context) (any, error) {
	if h.reports == nil {
		return targetView{Status: "reporting disabled"}, nil
	}
	v := h.reports.state.Load().Targets
	if v.Status == "" {
		v.Status = "awaiting observations"
	}
	if v.Feed.IsZero() {
		return v, nil
	}
	now := time.Now().UTC()
	feed, ok := h.reportTiming(now)
	if !ok || !feed.At.Equal(v.Feed) || !h.reportingView(now).Fresh || !h.store.ForecastCurrent(ctx, v.Head) {
		return targetView{Status: "stale inputs"}, nil
	}
	v.Current = append([]targetLive{}, v.Current...)
	for i, l := range v.Current {
		if !l.Until.IsZero() && !now.Before(l.Until) {
			v.Current[i].Signal = "forecast expired"
		}
	}
	return v, nil
}
