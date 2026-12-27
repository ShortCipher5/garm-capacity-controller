package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const playbackFile = "playback.v1.json"
const playbackPath = "/admin/api/v1/playback"

type replayEvent struct {
	Source, Kind, Job, Original, Host, Identity string
	At, Seen                                    time.Time
	Sequence                                    int64
	Late, Conflict                              bool
}
type replayJob struct {
	Key, State, Original, Host, Source string
	At                                 time.Time
}
type replayCharge struct {
	Original, Host, State, Condition, Job string
	Size                                  admission.Resources
}
type replayDelta struct {
	Job, Before, After, Change string
	CurrentWait, ProposedWait  *int64
}
type recordedFrame struct {
	ID, Previous, Writer, Policy string
	At                           time.Time
	Generation                   uint64
	Head, Revision, Watermark    int64
	Free                         admission.Resources
	Jobs                         []replayJob
	Charges                      []replayCharge
	Incidents                    []string
	Gaps                         []string
	Events                       []replayEvent
	Scenarios                    map[string][]replayDelta
	Omitted                      int
}
type playbackBook struct {
	Site   string
	Cut    bool
	Frames []recordedFrame
}

func (f recordedFrame) digest() string { f.ID = ""; return notify.Hash(f) }
func (w *reportWorker) loadPlayback(site string) (playbackBook, error) {
	book := playbackBook{Site: site}
	p := filepath.Join(w.config.Directory, playbackFile)
	if _, e := os.Lstat(p); errors.Is(e, os.ErrNotExist) {
		return book, nil
	}
	raw, e := securefiles.Read(p, 32<<20)
	if e != nil || json.Unmarshal(raw, &book) != nil || book.Site != site || len(book.Frames) > 512 {
		return book, ErrConfiguration
	}
	for i, f := range book.Frames {
		if f.ID != f.digest() || f.Generation == 0 || f.At.After(time.Now()) || i > 0 && (book.Frames[i-1].ID != f.Previous || !f.At.After(book.Frames[i-1].At)) {
			return book, ErrConfiguration
		}
	}
	return book, nil
}

func (h *Handler) archiveChanges(ctx context.Context, frame *recordedFrame, prev recordedFrame, alias func(string, string) string) {
	if h.observations == nil {
		frame.Gaps = append(frame.Gaps, "No lifecycle archive")
		return
	}
	filter := observations.Filter{Timeline: true, Synthetic: new(bool), From: frame.At.Add(-30 * 24 * time.Hour), Until: frame.At, Limit: observations.MaxBatch}
	frame.Watermark = prev.Watermark
	for page := 0; page < 4; page++ {
		p, e := h.observations.Query(ctx, filter)
		if e != nil {
			frame.Gaps = append(frame.Gaps, "Archive unavailable")
			return
		}
		if p.Removed > 0 && page == 0 {
			frame.Gaps = append(frame.Gaps, "Archive retention cut")
		}
		for _, x := range p.Events {
			if x.Sequence <= prev.Watermark {
				return
			}
			if x.ObservedAt.After(frame.At) {
				frame.Gaps = append(frame.Gaps, "Future observation withheld")
				continue
			}
			frame.Watermark = max(frame.Watermark, x.Sequence)
			if prev.ID == "" && x.ObservedAt.Before(frame.At.Add(-time.Duration(h.reports.config.Interval)*time.Second)) {
				continue
			}
			if len(frame.Events) >= 512 {
				frame.Gaps = append(frame.Gaps, "Event batch truncated")
				return
			}
			ev := replayEvent{Source: alias("source", x.Source), Identity: alias(x.Source, x.EventID), Kind: x.Kind, At: x.OccurredAt, Seen: x.ObservedAt, Sequence: x.Sequence, Late: x.OccurredAt.Before(prev.At), Original: alias("request", x.RequestID), Host: alias("host", x.Server)}
			if x.JobID != "" {
				if x.AttemptSource == "" || x.Workflow == "" || x.RunID == "" || x.Attempt < 1 {
					ev.Conflict = true
				} else {
					ev.Job = investmentDigest(attemptID{x.AttemptSource, x.Repository, x.Workflow, x.RunID, traceID(x.Attempt), x.JobID})[:20]
				}
			}
			if x.Confidence == "inferred" {
				ev.Conflict = true
			}
			frame.Events = append(frame.Events, ev)
		}
		if p.NextBefore == 0 || p.NextBefore <= prev.Watermark {
			return
		}
		filter.Before = p.NextBefore
	}
	frame.Gaps = append(frame.Gaps, "Archive retrieval bound reached")
}

func (h *Handler) recordPlayback(ctx context.Context, f reportTiming, current func(context.Context) bool, next *reportStatus) {
	w := h.reports
	next.Playback = nil
	v, e := h.store.ReadForecastLedger(ctx)
	if e != nil || v.Scopes.Generation == 0 || len(v.Charges) > 1024 {
		return
	}
	b, e := w.loadPlayback(next.History.Site)
	if e != nil {
		return
	}
	alias := func(kind, value string) string {
		if value == "" {
			return ""
		}
		return notify.Hash([]string{b.Site, kind, value})[:20]
	}
	r := recordedFrame{Writer: alias("writer", h.overviewScope), Generation: v.Scopes.Generation, At: v.At, Head: v.Head, Revision: v.Policy.Revision, Policy: notify.Hash(v.Policy), Free: v.Config.Global, Scenarios: map[string][]replayDelta{}}
	var prev recordedFrame
	if n := len(b.Frames); n > 0 {
		prev = b.Frames[n-1]
		r.Previous = prev.ID
		if !r.At.After(prev.At) {
			return
		}
		if r.At.Sub(prev.At) > time.Duration(w.config.Interval*2+w.config.Timeout)*time.Second {
			r.Gaps = append(r.Gaps, "Missing report batch")
		}
		if r.Head < prev.Head {
			r.Gaps = append(r.Gaps, "Journal head regressed")
		}
		if prev.Writer != r.Writer || prev.Generation != r.Generation {
			r.Gaps = append(r.Gaps, "Writer restart or generation change")
		}
	} else {
		r.Gaps = append(r.Gaps, "First trusted checkpoint · earlier state unknown")
	}
	add := func(source, kind, job, original, host string, at time.Time) {
		r.Events = append(r.Events, replayEvent{Source: source, Kind: kind, At: at, Seen: r.At, Job: job, Original: original, Host: host, Late: at.Before(prev.At), Identity: notify.Hash([]any{source, kind, job, original, host, at})[:20]})
	}
	if r.Policy != prev.Policy {
		add("writer", "policy revision", "", "", "", r.At)
	}
	if !v.Ready {
		r.Gaps = append(r.Gaps, "Writer or inventory not ready")
	}
	jobs := map[string]replayJob{}
	byNumeric := map[[2]string]string{}
	demand := admission.ImpactTrace{Source: "checkpoint queue", Feed: f.At, Coverage: f.Coverage}
	if f.At.IsZero() || f.At.After(r.At) || !r.At.Before(f.Recorded.Expires) {
		r.Gaps = append(r.Gaps, "Timing feed unavailable")
		f = reportTiming{}
	} else if f.Coverage != "observed_subset" || f.Recorded.Limited {
		r.Gaps = append(r.Gaps, "Partial job feed")
	}
	for _, a := range f.View.Attempts {
		for _, j := range a.Jobs {
			k := attemptID{a.Source, a.RepoID, a.Workflow, a.Run, a.Attempt, j.ID}
			key := investmentDigest(k)[:20]
			at, _ := time.Parse(time.RFC3339Nano, j.StatusAt)
			if at.IsZero() {
				at = f.At
			}
			state := j.Status
			if j.Conclusion != "" {
				state = string(j.Conclusion)
			}
			if _, ok := jobs[key]; ok || at.After(r.At) {
				state = "identity conflict"
				r.Gaps = append(r.Gaps, "Job conflict")
			}
			jobs[key] = replayJob{Key: key, Source: alias("source", a.Source), At: at, State: state}
			numeric := [2]string{k.Repo, k.Job}
			if _, dup := byNumeric[numeric]; dup {
				byNumeric[numeric] = ""
			} else {
				byNumeric[numeric] = key
			}
			if state != "queued" {
				continue
			}
			row := admission.ImpactJob{Key: key, Workflow: k.Workflow, Status: "ready"}
			if h.jobRepository != nil {
				row.Repository = h.jobRepository(k.Source, k.Repo)
			}
			for _, sc := range v.Scopes.Scopes {
				if row.Repository == "" || row.Repository != sc.RepositoryID || h.forecastRoute == nil || !h.forecastRoute(k.Source, k.Repo, k.Workflow, sc) {
					continue
				}
				times := comparable(k, sc, f.Recorded)
				if !times.enough() {
					continue
				}
				if row.Profile != "" && row.Profile != sc.SizeProfile {
					row.Routes = nil
					break
				}
				row.Profile = sc.SizeProfile
				row.Setup = waitSeconds(percentileDuration(times.setup, false))
				row.Duration = max(1, waitSeconds(percentileDuration(times.execution, false)+percentileDuration(times.retirement, false)))
				row.Routes = append(row.Routes, sc.Host+"\x00"+sc.PoolID)
			}
			if len(row.Routes) == 0 || len(demand.Jobs) >= 64 {
				r.Omitted++
				continue
			}
			demand.Jobs = append(demand.Jobs, row)
		}
	}
	oldCharges := map[string]replayCharge{}
	for _, c := range prev.Charges {
		oldCharges[c.Original] = c
	}
	for _, c := range v.Charges {
		r.Free.CPU -= c.Size.CPU
		r.Free.RAM -= c.Size.RAM
		r.Free.Disk -= c.Size.Disk
		r.Free.Runners -= c.Size.Runners
		x := replayCharge{Original: alias("request", c.ID), Host: alias("host", c.Host), State: c.State, Condition: c.Condition, Size: c.Size}
		if c.Lane != nil {
			x.Original = alias("request", c.Lane.RequestKey)
			x.Job = byNumeric[[2]string{c.Lane.RepositoryID, c.Lane.JobID}]
			if j, ok := jobs[x.Job]; ok {
				j.Host = x.Host
				j.Original = x.Original
				jobs[x.Job] = j
			}
		}
		if oldCharges[x.Original] != x {
			add("ledger", x.State, x.Job, x.Original, x.Host, r.At)
		}
		delete(oldCharges, x.Original)
		r.Charges = append(r.Charges, x)
	}
	for _, c := range oldCharges {
		add("ledger", "no longer in charge snapshot", c.Job, c.Original, c.Host, r.At)
	}
	sort.Slice(r.Charges, func(i, j int) bool { return r.Charges[i].Original < r.Charges[j].Original })
	for _, x := range prev.Jobs {
		if _, ok := jobs[x.Key]; !ok && (x.State == "queued" || x.State == "in_progress" || x.State == "unknown") {
			x.State = "unknown"
			jobs[x.Key] = x
		}
	}
	sort.Slice(demand.Jobs, func(i, j int) bool { return demand.Jobs[i].Key < demand.Jobs[j].Key })
	previous := map[string]replayJob{}
	for _, x := range prev.Jobs {
		previous[x.Key] = x
	}
	for _, x := range jobs {
		r.Jobs = append(r.Jobs, x)
	}
	sort.Slice(r.Jobs, func(i, j int) bool {
		return r.Jobs[i].At.After(r.Jobs[j].At) || r.Jobs[i].At.Equal(r.Jobs[j].At) && r.Jobs[i].Key < r.Jobs[j].Key
	})
	if len(r.Jobs) > 512 {
		r.Jobs = r.Jobs[:512]
		r.Gaps = append(r.Gaps, "Job retention cut")
	}
	for _, x := range r.Jobs {
		if old := previous[x.Key]; old.State != x.State || old.Original != x.Original {
			add(x.Source, x.State, x.Key, x.Original, x.Host, x.At)
		}
	}
	if h.incidents == nil {
		r.Gaps = append(r.Gaps, "No incident publisher")
	} else {
		ir := h.incidents.Report()
		if ir.Unavailable || ir.Checked.After(r.At) || ir.Checked.IsZero() || r.At.Sub(ir.Checked) > time.Duration(2*ir.IntervalSeconds)*time.Second {
			r.Gaps = append(r.Gaps, "Incident evidence unavailable")
		} else {
			for _, x := range ir.Rows {
				if x.Recovered == nil {
					status := x.Severity
					if x.Unknown {
						status = "unknown"
					}
					r.Incidents = append(r.Incidents, alias("incident", ciInt(int64(x.ID)))+" "+status)
				}
			}
			for _, x := range ir.Transitions {
				if x.At.After(prev.At) && !x.At.After(r.At) {
					add("incident", x.State, "", alias("incident", ciInt(int64(x.ID))), "", x.At)
				}
			}
			if ir.Omitted > 0 {
				r.Gaps = append(r.Gaps, "Incident history truncated")
			}
		}
	}
	h.archiveChanges(ctx, &r, prev, alias)
	for i, x := range r.Events {
		if x.Conflict || x.Job == "" || x.Source == "ledger" {
			continue
		}
		if x.Kind == "unserved" || x.Kind == "superseded" || x.Kind == "cancelled" {
			for j, item := range r.Jobs {
				if item.Key == x.Job {
					if item.State == "unknown" || item.State == "queued" && !x.At.Before(item.At) {
						r.Jobs[j].State = x.Kind
					} else if item.State != x.Kind {
						r.Events[i].Conflict = true
						r.Jobs[j].State = "identity conflict"
					}
				}
			}
		}
	}
	sort.Slice(r.Events, func(i, j int) bool {
		a, b := r.Events[i], r.Events[j]
		if !a.Seen.Equal(b.Seen) {
			return a.Seen.Before(b.Seen)
		}
		if !a.At.Equal(b.At) {
			return a.At.Before(b.At)
		}
		if a.Sequence != b.Sequence {
			return a.Sequence < b.Sequence
		}
		return a.Identity < b.Identity
	})
	if len(r.Events) > 1024 {
		r.Events = r.Events[:1024]
		r.Gaps = append(r.Gaps, "Event display cut")
	}
	var clean []admission.ImpactJob
	for _, x := range demand.Jobs {
		if slices.ContainsFunc(r.Jobs, func(j replayJob) bool { return j.Key == x.Key && j.State == "queued" && j.Original == "" }) {
			clean = append(clean, x)
		} else {
			r.Omitted++
		}
	}
	demand.Jobs = clean
	if !v.Ready || v.Policy.Sharing != nil {
		r.Omitted += len(clean)
		demand.Jobs = nil
	}
	if len(demand.Jobs) > 0 {
		before := admission.FleetDocument{Policy: v.Policy}
		for _, strategy := range []string{"balanced", "best_fit", "preserve_sole_fits"} {
			if strategy == v.Policy.Placement {
				continue
			}
			after := before
			after.Policy.Placement = strategy
			impact, e := v.CompareImpact(ctx, r.Policy, demand, before, after, nil, r.At)
			if e != nil {
				return
			}
			for _, x := range impact.Rows {
				r.Scenarios[strategy] = append(r.Scenarios[strategy], replayDelta{x.Key, x.Current.State, x.Proposed.State, x.Change, x.Current.Wait, x.Proposed.Wait})
			}
		}
	}
	if !h.store.ForecastCurrent(ctx, v.Head) {
		return
	}
	r.ID = r.digest()
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > 1<<20 {
		return
	}
	b.Frames = append(b.Frames, r)
	if len(b.Frames) > w.config.Retain {
		b.Cut = true
		b.Frames = b.Frames[len(b.Frames)-w.config.Retain:]
	}
	for len(b.Frames) > 1 {
		raw, _ := json.Marshal(b)
		if len(raw) <= 32<<20 {
			break
		}
		b.Cut = true
		b.Frames = b.Frames[1:]
	}
	if w.publish(ctx, playbackFile, b, 32<<20, current) == nil {
		next.Playback = &b
	}
}

func (h *Handler) servePlayback(w http.ResponseWriter, r *http.Request) {
	h.serveReport(w, r, func(ctx context.Context) (any, error) {
		p, e := reportParams(r, "frame", "scope")
		if e != nil || h.reports == nil {
			return nil, admission.ErrOutstandingQuery
		}
		b := h.reports.state.Load().Playback
		if b == nil || len(b.Frames) == 0 {
			return nil, ErrConfiguration
		}
		scope := notify.Hash([]any{b.Site, h.fleetPolicyGeneration, "playback/v1"})
		if p.Get("frame") != "" && p.Get("scope") != scope {
			return nil, admission.ErrOutstandingChanged
		}
		type marker struct {
			ID     string
			At     time.Time
			Events int
			Gap    bool
		}
		var items []marker
		var selected recordedFrame
		for _, f := range b.Frames {
			items = append(items, marker{f.ID, f.At, len(f.Events), len(f.Gaps) > 0})
			if p.Get("frame") == "" || p.Get("frame") == f.ID {
				selected = f
			}
		}
		if selected.ID == "" {
			return nil, admission.ErrOutstandingChanged
		}
		now := time.Now().UTC()
		return map[string]any{"version": 1, "scope": scope, "observed_at": now, "valid_until": now.Add(time.Minute), "cut": b.Cut, "index": items, "frame": selected}, nil
	})
}
