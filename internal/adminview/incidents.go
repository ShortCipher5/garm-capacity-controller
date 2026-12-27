package adminview

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// Incident history is an optional local notification sink. It never mutates
// admission state. Keep this file in a dedicated private site directory.
type IncidentConfig struct {
	Routing         notify.Policy       `json:"routing,omitempty"`
	AnomalyPercent  int                 `json:"anomaly_percent,omitempty"`
	IntervalSeconds int64               `json:"interval_seconds,omitempty"`
	StageSeconds    int64               `json:"stage_seconds,omitempty"`
	TempGrowthMiB   int64               `json:"temp_growth_mib,omitempty"`
	Maintenance     []MaintenanceWindow `json:"maintenance,omitempty"`
	Directory       string              `json:"directory"`
	QueueSeconds    int64               `json:"queue_seconds"`
	FreePercent     int64               `json:"free_percent"`
}

// WorkloadReference is captured with the same anomaly measurement that
// opened or updated the incident. It never resolves via current pool membership.
type WorkloadReference struct {
	Repository string `json:"repository"`
	JobID      string `json:"job_id"`
	RunID      string `json:"run_id"`
	Attempt    int64  `json:"attempt"`
	Synthetic  bool   `json:"synthetic"`
}
type Incident struct {
	Route            notify.Decision    `json:"route"`
	Assigned         string             `json:"assigned,omitempty"`
	Acknowledged     time.Time          `json:"acknowledged_at,omitzero"`
	Note             string             `json:"note,omitempty"`
	Workload         *WorkloadReference `json:"workload,omitempty"`
	Measured         *time.Time         `json:"measured,omitempty"`
	Severity         string             `json:"severity,omitempty"`
	Action           string             `json:"action,omitempty"`
	Evidence         string             `json:"evidence,omitempty"`
	MaintenanceUntil *time.Time         `json:"maintenance_until,omitempty"`
	ID               uint64             `json:"id"`
	Scope            string             `json:"scope"`
	Rule             string             `json:"rule"`
	Version          string             `json:"version"`
	Opened           time.Time          `json:"opened"`
	Last             time.Time          `json:"last"`
	Unknown          bool               `json:"unknown"`
	Recovered        *time.Time         `json:"recovered,omitempty"`
	Prior            uint64             `json:"prior,omitempty"`
	Ack              string             `json:"ack,omitempty"`
	Muted            *time.Time         `json:"muted,omitempty"`
	Operator         string             `json:"operator,omitempty"`
}
type DiskSample struct {
	Host     string    `json:"host"`
	Pool     string    `json:"pool"`
	Observed time.Time `json:"at"`
	Bytes    string    `json:"bytes"`
	Inodes   string    `json:"inodes"`
}

// Local transitions share the journal commit with their incident. A failed
// save publishes neither change, so replay needs no external delivery cursor.
type IncidentTransition struct {
	ID    uint64    `json:"id"`
	At    time.Time `json:"at"`
	State string    `json:"state"`
}
type IncidentReport struct {
	Routed               time.Time            `json:"routed,omitzero"`
	RoutingRevision      string               `json:"routing_revision,omitempty"`
	RouteChanges         []RouteChange        `json:"routing_history,omitempty"`
	RuleChanges          []PolicyChange       `json:"policy_history,omitempty"`
	Transitions          []IncidentTransition `json:"transitions,omitempty"`
	FreePercent          int64                `json:"free_percent,omitempty"`
	PendingProvision     map[string]time.Time `json:"pending_provision,omitempty"`
	ProvisionOverflow    bool                 `json:"provision_overflow,omitempty"`
	LocalPreview         []uint64             `json:"local_preview,omitempty"`
	IntervalSeconds      int64                `json:"interval_seconds"`
	LastSuccess          *time.Time           `json:"last_success,omitempty"`
	LastGap              *time.Time           `json:"last_gap,omitempty"`
	LastFailure          *time.Time           `json:"last_failure,omitempty"`
	LastSequence         int64                `json:"last_sequence,omitempty"`
	LastProvisionFailure *time.Time           `json:"last_provision_failure,omitempty"`
	LastProvisionSuccess *time.Time           `json:"last_provision_success,omitempty"`
	AuditGap             *time.Time           `json:"audit_gap,omitempty"`
	Outcomes             map[string]time.Time `json:"native_failures,omitempty"`
	Failures             map[string]time.Time `json:"failure_observations,omitempty"`

	Omitted int          `json:"omitted,omitempty"`
	Samples []DiskSample `json:"samples,omitempty"`

	Site        string     `json:"site"`
	Revision    uint64     `json:"revision"`
	Checked     time.Time  `json:"checked"`
	Rows        []Incident `json:"rows"`
	Unavailable bool       `json:"unavailable"`
}
type IncidentAction struct {
	Action      string `json:"action,omitempty"`
	Assigned    string `json:"assigned,omitempty"`
	ID          uint64 `json:"id"`
	Revision    uint64 `json:"revision"`
	Generation  uint64 `json:"generation"`
	Handoff     string `json:"handoff"`
	MuteMinutes int    `json:"mute_minutes"`
}
type IncidentMonitor struct {
	mu     sync.Mutex
	config IncidentConfig
	report IncidentReport
}

func OpenIncidents(c IncidentConfig, site string) (*IncidentMonitor, error) {
	if !c.defaults() || !c.Routing.Valid() {
		return nil, ErrConfiguration
	}
	st, e := os.Lstat(c.Directory)
	if e != nil || !filepath.IsAbs(c.Directory) || !st.IsDir() || st.Mode().Perm()&0077 != 0 || c.QueueSeconds <= 0 || c.QueueSeconds > 86400 || c.FreePercent < 1 || c.FreePercent > 99 || site == "" {
		return nil, ErrConfiguration
	}
	site = fmt.Sprintf("%x", sha256.Sum256([]byte(site)))
	m := &IncidentMonitor{config: c, report: IncidentReport{Site: site, Unavailable: true}}
	path := filepath.Join(c.Directory, "incidents.json")
	st, e = os.Lstat(path)
	if !errors.Is(e, os.ErrNotExist) {
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 32<<20 {
			return nil, ErrConfiguration
		}
		b, readErr := os.ReadFile(path)
		var saved IncidentReport
		if readErr != nil || json.Unmarshal(b, &saved) != nil || saved.Site != site || saved.Revision == 0 || saved.Checked.IsZero() {
			return nil, ErrConfiguration
		}
		m.report = saved
	}
	m.report.Unavailable = true
	m.report.IntervalSeconds = c.IntervalSeconds
	return m, nil
}
func (m *IncidentMonitor) Report() IncidentReport {
	return m.reportAt(time.Time{})
}
func (m *IncidentMonitor) reportAt(now time.Time) IncidentReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	out := m.report
	out.FreePercent = m.config.FreePercent
	out.Transitions = append([]IncidentTransition{}, out.Transitions...)
	out.Failures = nil
	out.Outcomes = nil
	out.PendingProvision = nil
	if len(out.Rows) > 256 {
		out.Omitted = len(out.Rows) - 256
		out.Rows = out.Rows[out.Omitted:]
	}
	out.Rows = append([]Incident{}, out.Rows...)
	var preview incidentPreview
	rehearseIncidents(out, now, &preview)
	out.LocalPreview = preview
	return out
}
func (m *IncidentMonitor) save(r IncidentReport) error {
	r.Revision++
	d := m.config.Directory
	f, e := os.CreateTemp(d, ".incidents-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(r)
	if e == nil {
		info, err := f.Stat()
		if err != nil || info.Size() > 32<<20 {
			e = ErrConfiguration
		}
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return ErrConfiguration
	}
	if e = os.Rename(f.Name(), filepath.Join(d, "incidents.json")); e != nil {
		return e
	}
	m.report = r
	dir, e := os.Open(d)
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}
func (m *IncidentMonitor) Acknowledge(a IncidentAction, operator string) error {
	return m.acknowledgeAt(a, operator, time.Time{})
}
func (m *IncidentMonitor) acknowledgeAt(a IncidentAction, operator string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	r := m.report
	if r.Unavailable || now.Before(r.Routed) || r.Checked.After(now) || now.Sub(r.Checked) > 2*m.config.interval() || a.Revision != r.Revision || len(strings.TrimSpace(a.Handoff)) == 0 || len(a.Handoff) > 160 || a.MuteMinutes < 0 || a.MuteMinutes > 1440 {
		return ErrConfiguration
	}
	r.Rows = append([]Incident{}, r.Rows...)
	for i := range r.Rows {
		row := &r.Rows[i]
		if row.ID == a.ID && row.Recovered == nil {
			if a.Action == "" {
				a.Action = "acknowledge"
			}
			if a.Assigned != "" && !notify.Identifier(a.Assigned) {
				return ErrConfiguration
			}
			switch a.Action {
			case "acknowledge":
				row.Ack = a.Handoff
				if row.Acknowledged.IsZero() {
					row.Acknowledged = now
				}
			case "assign", "handoff":
				if a.Assigned == "" || a.MuteMinutes != 0 {
					return ErrConfiguration
				}
				row.Assigned = a.Assigned
				if a.Action == "handoff" {
					row.Ack = ""
					row.Acknowledged = time.Time{}
					row.Muted = nil
				}
			case "mute":
				if a.MuteMinutes == 0 {
					return ErrConfiguration
				}
			case "unmute":
				if a.MuteMinutes != 0 {
					return ErrConfiguration
				}
				row.Muted = nil
			default:
				return ErrConfiguration
			}
			row.Operator = operator
			row.Note = a.Handoff
			if a.MuteMinutes > 0 {
				until := now.Add(time.Duration(a.MuteMinutes) * time.Minute)
				row.Muted = &until
			}
			m.route(&r, now, row.ID, a.Action, operator)
			return m.save(r)
		}
	}
	return ErrConfiguration
}

type signal struct{ Scope, Rule string }

// Open and recovery are the two durable notification records for each
// occurrence. Missing input cannot close an incident.
func (m *IncidentMonitor) evaluate(at time.Time, signals map[signal]bool, failures []string, samples ...DiskSample) error {
	return m.evaluateInput(at, signals, failures, samples, evaluation{})
}

type evaluation struct {
	workload map[signal]*WorkloadReference
	measured map[signal]time.Time
	events   []Event
	evidence map[signal]string
	failed   bool
}

func (m *IncidentMonitor) evaluateInput(at time.Time, signals map[signal]bool, failures []string, samples []DiskSample, input evaluation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.report
	if at.Before(r.Checked) || at.Before(r.Routed) {
		return ErrConfiguration
	}
	if (input.events != nil || input.failed) && !r.Checked.IsZero() && at.Sub(r.Checked) > 2*m.config.interval() {
		r.LastGap = &at
		signals[signal{"Fleet", "Collection gap"}] = true
	} else if r.LastGap != nil && !input.failed {
		signals[signal{"Fleet", "Collection gap"}] = false
	}
	r.Transitions = append([]IncidentTransition{}, r.Transitions...)
	record := func(id uint64, state string) {
		r.Transitions = append(r.Transitions, IncidentTransition{id, at, state})
	}
	r.Checked = at
	signals[signal{"Fleet", "Evaluation failed"}] = input.failed
	if input.failed {
		r.LastFailure = &at
	} else {
		r.LastSuccess = &at
		if input.events != nil {
			r.nativeFailures(at, input.events, signals)
		}
	}
	// An unchanged failed reservation counts once even if both inventory and
	// reservation state report it. A stale poll cannot prove recovery.
	recentFailures := map[string]time.Time{}
	for key, seen := range r.Failures {
		if at.Sub(seen) <= 15*time.Minute {
			recentFailures[key] = seen
		}
	}
	for _, key := range failures {
		recentFailures[key] = at
	}
	r.Failures = recentFailures
	if failures != nil {
		signals[signal{"Fleet", "Repeated failed allocations in 15 min"}] = len(recentFailures) >= 2
	}
	recent := make([]DiskSample, 0)
	for _, point := range append(append([]DiskSample{}, r.Samples...), samples...) {
		if point.Observed.Before(at.Add(-15*time.Minute)) || point.Observed.After(at) {
			continue
		}
		if len(recent) == 4096 {
			recent = recent[1:]
		}
		recent = append(recent, point)
	}
	r.Samples = recent
	r.Unavailable = input.failed
	r.Rows = append([]Incident{}, r.Rows...)
	previous := map[signal]uint64{}
	version := fmt.Sprintf("v3-q%d-f%d-s%d-t%d-a%d", m.config.QueueSeconds, m.config.FreePercent, m.config.StageSeconds, m.config.TempGrowthMiB, m.config.AnomalyPercent)
	var id uint64
	for i := range r.Rows {
		row := &r.Rows[i]
		k := signal{row.Scope, row.Rule}
		previous[k] = row.ID
		if row.ID > id {
			id = row.ID
		}
		if row.Recovered != nil {
			// Late edits or disappearing pages must not reopen the same
			// measurement after an incident has recovered.
			if when, ok := input.measured[k]; ok && row.Measured != nil && !when.After(*row.Measured) {
				delete(signals, k)
			}
			continue
		}
		active, ok := signals[k]
		if row.Measured != nil && ok {
			when := input.measured[k]
			if when.Before(*row.Measured) || !active && !when.After(*row.Measured) {
				ok = false
				delete(input.evidence, k)
			}
		}
		row.Unknown = !ok
		if ok {
			row.Last = at
			if !active {
				row.Recovered = &at
				record(row.ID, "recovered")
				if when, ok := input.measured[k]; ok {
					row.Measured = &when
				}
			}
		}
		delete(signals, k)
	}
	keys := []signal{}
	for k, v := range signals {
		if v {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].Scope < keys[j].Scope || keys[i].Scope == keys[j].Scope && keys[i].Rule < keys[j].Rule
	})
	for _, k := range keys {
		id++
		record(id, "opened")
		r.Rows = append(r.Rows, Incident{ID: id, Scope: k.Scope, Rule: k.Rule, Version: version, Opened: at, Last: at, Prior: previous[k]})
	}
	for i := range r.Rows {
		row := &r.Rows[i]
		if row.Recovered != nil {
			continue
		}
		row.Severity, row.Action = incidentAdvice(row.Rule)
		if evidence := input.evidence[signal{row.Scope, row.Rule}]; evidence != "" {
			row.Evidence = evidence
			row.Workload = input.workload[signal{row.Scope, row.Rule}]
			if when, ok := input.measured[signal{row.Scope, row.Rule}]; ok {
				row.Measured = &when
			}
		}
		row.MaintenanceUntil = nil
		for _, window := range m.config.Maintenance {
			if window.Host == row.Scope && !at.Before(window.Start) && at.Before(window.End) && (row.MaintenanceUntil == nil || window.End.After(*row.MaintenanceUntil)) {
				row.MaintenanceUntil = &window.End
			}
		}
	}
	m.route(&r, at, 0, "evaluation", "")
	if len(r.Transitions) > 512 {
		r.Transitions = r.Transitions[len(r.Transitions)-512:]
	}
	if len(r.Rows) > 128 {
		keep := []Incident{}
		for i, row := range r.Rows {
			if row.Recovered == nil || i >= len(r.Rows)-128 {
				keep = append(keep, row)
			}
		}
		r.Rows = keep
	}
	if e := m.save(r); e != nil {
		m.report.Unavailable = true
		return e
	}
	return nil
}
func (m *IncidentMonitor) conditions(view Overview, timing []byte) map[signal]bool {
	out := map[signal]bool{}
	for _, h := range view.Hosts {
		out[signal{h.ID, "Stale observation"}] = !h.Fresh
		if h.Fresh {
			out[signal{h.ID, "Host unavailable"}] = !h.Healthy
			if h.RunnerStates != nil {
				out[signal{h.ID, "Held capacity"}] = h.RunnerStates.Held > 0
			}
			b, a := h.Budget, h.Allocated
			out[signal{h.ID, "Capacity saturated"}] = saturated(a, b)
			for _, disk := range h.RunnerDiskHealth {
				if disk.State != "current" {
					continue
				}
				for _, v := range [][3]string{{"Bytes", disk.AvailableBytes, disk.TotalBytes}, {"Inodes", disk.AvailableInodes, disk.TotalInodes}} {
					free, e := strconv.ParseInt(v[1], 10, 64)
					total, e2 := strconv.ParseInt(v[2], 10, 64)
					if e == nil && e2 == nil && total > 0 {
						out[signal{h.ID, v[0] + " low · " + disk.StoragePool}] = float64(free)/float64(total) <= float64(m.config.FreePercent)/100
					}
				}
			}
		}
	}

	var ci struct {
		State  string
		Timing struct {
			Attempts []struct {
				Source  string
				Repo    string `json:"repository_id"`
				Run     string `json:"run_id"`
				Attempt string
				Jobs    []struct {
					ID      string
					Status  string
					Waiting *struct{ Nanoseconds string }
				}
			}
		}
	}
	if json.Unmarshal(timing, &ci) == nil && ci.State == "observed" {

		for _, a := range ci.Timing.Attempts {
			for _, j := range a.Jobs {
				if a.Source == "" || a.Repo == "" || a.Run == "" || a.Attempt == "" || j.ID == "" {
					continue
				}
				k := signal{"Workflow sample", fmt.Sprintf("Queue delay · job %s · %s/%s run %s attempt %s", j.ID, a.Source, a.Repo, a.Run, a.Attempt)}
				if j.Status == "completed" || j.Status == "running" || j.Status == "skipped" {
					out[k] = false
				}
				if j.Status == "queued" && j.Waiting != nil {
					if n, e := strconv.ParseInt(j.Waiting.Nanoseconds, 10, 64); e == nil && n/1e9 >= m.config.QueueSeconds {
						out[k] = true
					}
				}

			}
		}
		// A bounded subset cannot prove an earlier delayed job disappeared.

	}
	return out
}
func (h *Handler) SetIncidents(m *IncidentMonitor) { h.incidents = m }
func (h *Handler) WatchIncidents(ctx context.Context, current func(context.Context) bool) {
	base := h.incidents.config
	for ctx.Err() == nil {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		h.checkIncidents(c, current, base)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-time.After(base.interval()):
		}
	}
}
func (h *Handler) checkIncidents(ctx context.Context, current func(context.Context) bool, base IncidentConfig) (out WorkerOutcome) {
	c := ctx
	m := h.incidents
	failed := true
	out.Failure = "monitor_unavailable"
	defer func() {
		if failed && ctx.Err() != nil {
			m.mu.Lock()
			m.report.Unavailable = true
			m.mu.Unlock()
			return
		}
		if failed {
			check, stop := context.WithTimeout(ctx, 2*time.Second)
			defer stop()
			if current(check) && m.evaluateInput(time.Now().UTC(), map[signal]bool{}, nil, nil, evaluation{failed: true}) == nil {
				return
			}
			m.mu.Lock()
			m.report.Unavailable = true
			m.mu.Unlock()
		}
	}()
	if !current(c) {
		return
	}
	// The worker owns all signal evaluation. Readers of the monitor
	// report use the same mutex while thresholds are refreshed.
	alerts, e := h.store.FleetAlerts(c)
	if e != nil {
		return
	}
	m.mu.Lock()
	m.config = base
	if alerts != nil {
		m.config.QueueSeconds = alerts.Queue
		m.config.FreePercent = alerts.Free
		m.config.StageSeconds = alerts.Stage
		m.config.TempGrowthMiB = alerts.Growth
		m.config.AnomalyPercent = alerts.Anomaly
	}
	m.mu.Unlock()
	s, e := h.store.ReadSnapshot(c)
	if e != nil {
		return
	}
	now := time.Now().UTC()
	view, e := overview(s, h.provision, now)
	if e != nil {
		return
	}
	h.attachRunnerDiskHealth(&view)
	var raw []byte
	if source := h.ciHealth.Load(); source != nil {
		raw = source.read()
	}
	signals := m.conditions(view, raw)
	if h.ciHealth.Load() != nil {
		var feed struct{ State string }
		signals[signal{"Fleet", "Queue feed unavailable"}] = json.Unmarshal(raw, &feed) != nil || feed.State != "observed"
	}
	evidence := map[signal]string{}
	h.monitorSignals(c, now, view, s, signals, evidence)
	input := evaluation{events: view.Events, evidence: evidence, measured: map[signal]time.Time{}, workload: map[signal]*WorkloadReference{}}
	h.workloadSignals(c, now, signals, input)
	if current(c) && c.Err() == nil {
		var samples []DiskSample
		for _, host := range view.Hosts {
			if !host.Fresh {
				continue
			}
			for _, d := range host.RunnerDiskHealth {
				if d.State == "current" {
					samples = append(samples, DiskSample{host.ID, d.StoragePool, d.ObservedAt, d.AvailableBytes, d.AvailableInodes})
				}
			}
		}
		failed = m.evaluateInput(now, signals, failedAllocations(s, view), samples, input) != nil
		if failed {
			out.Failure = "publication_failed"
		} else {
			out.Failure = ""
			for _, host := range s.Config.Hosts {
				if out.Source.IsZero() || host.ObservedAt.Before(out.Source) {
					out.Source = host.ObservedAt
				}
				if host.ObservedAt.IsZero() {
					out.Source = time.Time{}
					break
				}
			}
			if !out.Source.IsZero() {
				out.Expiry = out.Source.Add(s.Config.MaxObservationAge)
			}
		}
	}
	return
}

// Track only exact reservation identities. Unlinked inventory and generic
// state changes do not establish a provisioning failure.
func failedAllocations(snapshot admission.SQLiteSnapshot, view Overview) []string {
	if len(view.Hosts) == 0 || snapshot.GuardedInventoryHold != "" {
		return nil
	}
	for _, h := range view.Hosts {
		if !h.Fresh {
			return nil
		}
	}
	physical := map[string]string{}
	for _, r := range snapshot.Inventory {
		if r.ReservationKey != "" {
			physical[r.ReservationKey] = r.State
		}
	}
	keys := []string{}
	for key, r := range snapshot.Reservations {
		state := r.State
		if actual, ok := physical[key]; ok {
			state = actual
		}
		if state == "failed" {
			keys = append(keys, fmt.Sprintf("%x", sha256.Sum256([]byte(key))))
		}
	}
	return keys
}
