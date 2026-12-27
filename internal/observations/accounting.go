package observations

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// The retained archive is the sole ledger for this projection. Rebuild from
// a single bounded snapshot so that late arrivals and retention are reflected
// without an independently growing set of materialized totals.
type Accounting struct {
	From     time.Time      `json:"from"`
	Until    time.Time      `json:"until"`
	Jobs     int            `json:"jobs"`
	Measured int            `json:"measured"`
	Excluded map[string]int `json:"excluded"`
	Usage    []BreakdownRow `json:"usage"`
	Hosts    []HostAccount  `json:"hosts"`
}
type BreakdownRow struct {
	Repository string  `json:"repository"`
	Workflow   string  `json:"workflow"`
	Group      string  `json:"group"`
	Server     string  `json:"server"`
	Jobs       int     `json:"jobs"`
	Measured   int     `json:"measured"`
	Seconds    float64 `json:"cpu_seconds"`
	Observed   float64 `json:"observed_seconds"`
}
type HostAccount struct {
	Server          string  `json:"server"`
	Covered         float64 `json:"covered_seconds"`
	Physical        float64 `json:"executing_seconds"`
	Matched         float64 `json:"matched_job_seconds"`
	MatchedJobs     int     `json:"matched_jobs"`
	Managed         float64 `json:"managed_seconds"`
	ManagedCoverage float64 `json:"managed_coverage_seconds"`
}
type execution struct {
	id                      [13]string
	attempt                 int64
	start, end, first, last time.Time
	base, current           float64
	reason, source          string
}

func (j *execution) add(e Event) {
	if e.Kind == "decision" {
		return
	}
	ids := [13]string{e.Repository, e.Workflow, e.Group, e.Server, e.RunnerID, e.RequestID, e.RunID, e.Matrix, e.LogicalJob, e.Revision, e.ProfileRevision, e.Profile, e.Pool}
	for i, v := range ids {
		if v != "" {
			if j.id[i] != "" && j.id[i] != v {
				j.reason = "Conflicting identity"
			}
			j.id[i] = v
		}
	}
	if e.Attempt > 0 {
		if j.attempt > 0 && e.Attempt != j.attempt {
			j.reason = "Conflicting attempt"
		}
		j.attempt = e.Attempt
	}
	t := e.OccurredAt
	switch e.Kind {
	case "execution_started":
		if !j.start.IsZero() {
			j.reason = "Repeated execution start"
		}
		j.start = t
	case "completed":
		if !j.end.IsZero() {
			j.reason = "Repeated completion"
		}
		j.end = t
	case "sample":
		if e.Sample.CPUSeconds == nil {
			return
		}
		if e.Confidence != "provider" || e.RunnerID == "" || e.RequestID == "" || e.Server == "" || e.RunID == "" || e.Attempt == 0 {
			j.reason = "Unbound job counters"
			return
		}
		value := *e.Sample.CPUSeconds
		if j.first.IsZero() {
			j.first = t
			j.base = value
			j.source = e.Source
		} else if e.Source != j.source || !t.After(j.last) || value < j.current || t.Sub(j.last) > 2*time.Minute {
			j.reason = "Counter reset, gap or mixed source"
		}
		j.current = value
		j.last = t
	}
}
func (j *execution) exclusion() string {
	switch {
	case j.reason != "":
		return j.reason
	case j.start.IsZero() || !j.end.After(j.start):
		return "Incomplete execution interval"
	case j.first.IsZero() || !j.last.After(j.first):
		return "Missing counter pair"
	case j.first.Before(j.start) || j.last.After(j.end):
		return "Outside execution"
	}
	return ""
}

type span struct{ a, b time.Time }
type machine struct {
	HostAccount
	previous   *Event
	coverage   []span
	managedEnd time.Time
}

func (h *machine) add(e Event) {
	s := e.Sample
	if s == nil || e.Confidence != "provider" || s.HostBootSHA256 == "" {
		return
	}
	if strings.HasPrefix(e.Source, "signed-os-managed-") && s.ManagedCPUMillis != nil && s.ManagedSinceMS != nil {
		at := time.UnixMilli(*s.ManagedSinceMS)
		d := e.OccurredAt.Sub(at)
		if !at.Before(h.managedEnd) && d > 0 && d <= 150*time.Second {
			h.Managed += float64(*s.ManagedCPUMillis) * d.Seconds() / 1000
			h.ManagedCoverage += d.Seconds()
		}
		h.managedEnd = e.OccurredAt
	}
	if !strings.HasPrefix(e.Source, "signed-os-cpu-") || s.HostTicksTotal == nil || s.HostTicksExecuting == nil || s.OnlineCPUs == nil {
		return
	}
	prev := h.previous
	h.previous = &e
	if prev == nil || prev.Source != e.Source {
		return
	}
	p := prev.Sample
	d := e.OccurredAt.Sub(prev.OccurredAt)
	if d <= 0 || d > 150*time.Second || s.HostBootSHA256 != p.HostBootSHA256 || *s.OnlineCPUs != *p.OnlineCPUs {
		return
	}
	if p.HostUptimeMS != nil || s.HostUptimeMS != nil {
		if p.HostUptimeMS == nil || s.HostUptimeMS == nil {
			return
		}
		diff := *s.HostUptimeMS - *p.HostUptimeMS
		if diff <= 0 || diff < d.Milliseconds()-2000 || diff > d.Milliseconds()+2000 {
			return
		}
	}
	total, busy := *s.HostTicksTotal-*p.HostTicksTotal, *s.HostTicksExecuting-*p.HostTicksExecuting
	if total <= 0 || busy < 0 || busy > total {
		return
	}
	h.Covered += d.Seconds()
	h.Physical += d.Seconds() * float64(*s.OnlineCPUs) * float64(busy) / float64(total)
	if n := len(h.coverage); n > 0 && h.coverage[n-1].b.Equal(prev.OccurredAt) {
		h.coverage[n-1].b = e.OccurredAt
	} else {
		h.coverage = append(h.coverage, span{prev.OccurredAt, e.OccurredAt})
	}
}
func accountUsage(ctx context.Context, tx *sql.Tx, now time.Time, f Filter) (*Accounting, error) {
	a := &Accounting{From: f.From, Until: minTime(f.Until, now), Excluded: map[string]int{}, Usage: []BreakdownRow{}, Hosts: []HostAccount{}}
	jobs := map[[2]string]*execution{}
	hosts := map[string]*machine{}
	rows, err := tx.QueryContext(ctx, `SELECT payload FROM events INDEXED BY by_time WHERE occurred>=? AND occurred<? AND synthetic=? AND confidence!='inferred' AND (job_id!='' OR (kind='sample' AND server!='' AND (source GLOB 'signed-os-cpu-*' OR source GLOB 'signed-os-managed-*'))) ORDER BY occurred,seq LIMIT 500001`, f.From.UnixNano(), a.Until.UnixNano(), *f.Synthetic)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var count int
	for rows.Next() {
		count++
		var raw []byte
		var e Event
		if count > 500000 || rows.Scan(&raw) != nil || len(raw) > MaxEventBytes || json.Unmarshal(raw, &e) != nil || e.validate(now) != nil {
			return nil, ErrArchive
		}
		if e.JobID == "" {
			if hosts[e.Server] == nil {
				if len(hosts) >= 2048 {
					return nil, ErrArchive
				}
				hosts[e.Server] = &machine{HostAccount: HostAccount{Server: e.Server}, managedEnd: a.From}
			}
			hosts[e.Server].add(e)
			continue
		}
		key := [2]string{e.Repository, e.JobID}
		if jobs[key] == nil {
			if len(jobs) >= 50000 {
				return nil, ErrArchive
			}
			jobs[key] = &execution{}
			jobs[key].id[0] = e.Repository
		}
		jobs[key].add(e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Check original runner and reservation independently across repositories.
	for _, dim := range []int{4, 5} {
		by := map[string][]*execution{}
		for _, j := range jobs {
			if k := j.id[dim]; k != "" && !j.start.IsZero() {
				by[k] = append(by[k], j)
			}
		}
		for _, list := range by {
			sort.Slice(list, func(i, j int) bool { return list[i].start.Before(list[j].start) })
			var last *execution
			for _, j := range list {
				if last != nil && (last.end.IsZero() || last.end.After(j.start)) {
					last.reason = "Overlapping ownership"
					j.reason = last.reason
				}
				if last == nil || !last.end.IsZero() && (j.end.IsZero() || j.end.After(last.end)) {
					last = j
				}
			}
		}
	}
	groups := map[[4]string]*BreakdownRow{}
	a.Jobs = len(jobs)
	for _, j := range jobs {
		key := [4]string{j.id[0], j.id[1], j.id[2], j.id[3]}
		if j.reason != "" {
			key = [4]string{j.id[0]}
		}
		r := groups[key]
		if r == nil {
			r = &BreakdownRow{Repository: key[0], Workflow: key[1], Group: key[2], Server: key[3]}
			groups[key] = r
		}
		r.Jobs++
		if reason := j.exclusion(); reason != "" {
			a.Excluded[reason]++
			continue
		}
		cpu := j.current - j.base
		r.Measured++
		a.Measured++
		r.Seconds += cpu
		r.Observed += j.last.Sub(j.first).Seconds()
		if h := hosts[j.id[3]]; h != nil {
			i := sort.Search(len(h.coverage), func(i int) bool { return !h.coverage[i].b.Before(j.last) })
			if i < len(h.coverage) && !h.coverage[i].a.After(j.first) {
				h.Matched += cpu
				h.MatchedJobs++
			}
		}
	}
	for _, r := range groups {
		a.Usage = append(a.Usage, *r)
	}
	for _, h := range hosts {
		a.Hosts = append(a.Hosts, h.HostAccount)
	}
	sort.Slice(a.Usage, func(i, j int) bool { return a.Usage[i].Seconds > a.Usage[j].Seconds })
	sort.Slice(a.Hosts, func(i, j int) bool { return a.Hosts[i].Server < a.Hosts[j].Server })
	return a, nil
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
