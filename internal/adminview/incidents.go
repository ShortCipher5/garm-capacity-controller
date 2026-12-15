package adminview

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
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
	Directory    string `json:"directory"`
	QueueSeconds int64  `json:"queue_seconds"`
	FreePercent  int64  `json:"free_percent"`
}
type Incident struct {
	ID        uint64     `json:"id"`
	Scope     string     `json:"scope"`
	Rule      string     `json:"rule"`
	Version   string     `json:"version"`
	Opened    time.Time  `json:"opened"`
	Last      time.Time  `json:"last"`
	Unknown   bool       `json:"unknown"`
	Recovered *time.Time `json:"recovered,omitempty"`
	Prior     uint64     `json:"prior,omitempty"`
	Ack       string     `json:"ack,omitempty"`
	Muted     *time.Time `json:"muted,omitempty"`
	Operator  string     `json:"operator,omitempty"`
}
type DiskSample struct {
	Host     string    `json:"host"`
	Pool     string    `json:"pool"`
	Observed time.Time `json:"at"`
	Bytes    string    `json:"bytes"`
	Inodes   string    `json:"inodes"`
}
type IncidentReport struct {
	Failures map[string]time.Time `json:"failure_observations,omitempty"`

	Omitted int          `json:"omitted,omitempty"`
	Samples []DiskSample `json:"samples,omitempty"`

	Site        string     `json:"site"`
	Revision    uint64     `json:"revision"`
	Checked     time.Time  `json:"checked"`
	Rows        []Incident `json:"rows"`
	Unavailable bool       `json:"unavailable"`
}
type IncidentAction struct {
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
	st, e := os.Lstat(c.Directory)
	if e != nil || !filepath.IsAbs(c.Directory) || !st.IsDir() || st.Mode().Perm()&0077 != 0 || c.QueueSeconds <= 0 || c.QueueSeconds > 86400 || c.FreePercent < 1 || c.FreePercent > 99 || site == "" {
		return nil, ErrConfiguration
	}
	site = fmt.Sprintf("%x", sha256.Sum256([]byte(site)))
	m := &IncidentMonitor{config: c, report: IncidentReport{Site: site, Unavailable: true}}
	b, e := os.ReadFile(filepath.Join(c.Directory, "incidents.json"))
	if !errors.Is(e, os.ErrNotExist) && (e != nil || json.Unmarshal(b, &m.report) != nil || m.report.Site != site) {
		return nil, ErrConfiguration
	}
	m.report.Unavailable = true
	return m, nil
}
func (m *IncidentMonitor) Report() IncidentReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.report
	out.Failures = nil
	if len(out.Rows) > 256 {
		out.Omitted = len(out.Rows) - 256
		out.Rows = out.Rows[out.Omitted:]
	}
	out.Rows = append([]Incident{}, out.Rows...)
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
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.report
	if r.Unavailable || a.Revision != r.Revision || len(strings.TrimSpace(a.Handoff)) == 0 || len(a.Handoff) > 160 || a.MuteMinutes < 0 || a.MuteMinutes > 1440 {
		return ErrConfiguration
	}
	r.Rows = append([]Incident{}, r.Rows...)
	for i := range r.Rows {
		row := &r.Rows[i]
		if row.ID == a.ID && row.Recovered == nil {
			row.Ack = a.Handoff
			row.Operator = operator
			row.Muted = nil
			if a.MuteMinutes > 0 {
				until := time.Now().UTC().Add(time.Duration(a.MuteMinutes) * time.Minute)
				row.Muted = &until
			}
			return m.save(r)
		}
	}
	return ErrConfiguration
}

type signal struct{ Scope, Rule string }

// Open and recovery are the two durable notification records for each
// occurrence. Missing input cannot close an incident.
func (m *IncidentMonitor) evaluate(at time.Time, signals map[signal]bool, failures []string, samples ...DiskSample) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.report
	if at.Before(r.Checked) {
		return ErrConfiguration
	}
	r.Checked = at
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
	r.Unavailable = false
	r.Rows = append([]Incident{}, r.Rows...)
	previous := map[signal]uint64{}
	version := fmt.Sprintf("v1-q%d-f%d", m.config.QueueSeconds, m.config.FreePercent)
	var id uint64
	for i := range r.Rows {
		row := &r.Rows[i]
		k := signal{row.Scope, row.Rule}
		previous[k] = row.ID
		if row.ID > id {
			id = row.ID
		}
		if row.Recovered != nil {
			continue
		}
		active, ok := signals[k]
		row.Unknown = !ok
		if ok {
			row.Last = at
			if !active {
				row.Recovered = &at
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
		r.Rows = append(r.Rows, Incident{ID: id, Scope: k.Scope, Rule: k.Rule, Version: version, Opened: at, Last: at, Prior: previous[k]})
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
			out[signal{h.ID, "Capacity saturated"}] = a.Runners >= b.Runners || a.CPU >= b.CPU || a.RAM >= b.RAM || b.Disk > 0 && a.Disk >= b.Disk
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
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		func() {
			c, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			m := h.incidents
			failed := true
			defer func() {
				if failed {
					m.mu.Lock()
					m.report.Unavailable = true
					m.mu.Unlock()
				}
			}()
			if !current(c) {
				return
			}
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
			if current(c) {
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
				failed = m.evaluate(now, m.conditions(view, raw), failedAllocations(s, view), samples...) != nil
			}
		}()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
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
