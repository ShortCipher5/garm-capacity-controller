// Package observations stores retrospective evidence only. It has no admission,
// provisioning, fencing or reconciliation interface.
package observations

import (
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var ErrInvalid = errors.New("invalid fleet observation")
var ErrConflict = errors.New("observation identity already has different evidence")

// EventID is stable at the producer within Source. The archive assigns Sequence
// in ingestion order. OccurredAt, not Sequence or ObservedAt, orders a timeline.
type Event struct {
	LegacyCaptureID string     `json:"-"`
	AttemptSource   string     `json:"attempt_source,omitempty"`
	Sequence        int64      `json:"sequence,omitempty"`
	EventID         string     `json:"event_id"`
	Source          string     `json:"source"`
	Confidence      string     `json:"confidence"`
	Kind            string     `json:"kind"`
	OccurredAt      time.Time  `json:"occurred_at"`
	ObservedAt      time.Time  `json:"observed_at"`
	Until           *time.Time `json:"until,omitempty"`
	Synthetic       bool       `json:"synthetic"`
	Repository      string     `json:"repository,omitempty"`
	Workflow        string     `json:"workflow,omitempty"`
	Revision        string     `json:"revision,omitempty"`
	RunID           string     `json:"run_id,omitempty"`
	Attempt         int64      `json:"attempt,omitempty"`
	JobID           string     `json:"job_id,omitempty"`
	RunnerID        string     `json:"runner_id,omitempty"`
	LogicalJob      string     `json:"logical_job,omitempty"`
	Matrix          string     `json:"matrix,omitempty"`
	Labels          []string   `json:"labels,omitempty"`
	Profile         string     `json:"profile,omitempty"`
	ProfileRevision string     `json:"profile_revision,omitempty"`
	Group           string     `json:"group,omitempty"`
	Server          string     `json:"server,omitempty"`
	Pool            string     `json:"pool,omitempty"`
	RequestID       string     `json:"request_id,omitempty"`
	Result          string     `json:"result,omitempty"`
	Resources       *Resources `json:"resources,omitempty"`
	Sample          *Sample    `json:"sample,omitempty"`
	Decision        *Decision  `json:"decision,omitempty"`
}

// Omitted dimensions are unknown. Resource reservations are never samples.
type Resources struct {
	CPU     *int64 `json:"cpu_millis,omitempty"`
	RAM     *int64 `json:"memory_bytes,omitempty"`
	Disk    *int64 `json:"disk_bytes,omitempty"`
	Runners *int64 `json:"runners,omitempty"`
}

type Sample struct {
	// Host and managed counters have independent clocks and scopes. Keep both
	// separate from the original allocation's cumulative workload counters.
	HostTicksExecuting      *int64 `json:"host_ticks_executing,omitempty"`
	HostTicksTotal          *int64 `json:"host_ticks_total,omitempty"`
	OnlineCPUs              *int64 `json:"online_cpus,omitempty"`
	HostUptimeMS            *int64 `json:"host_uptime_ms,omitempty"`
	HostBootSHA256          string `json:"host_boot_sha256,omitempty"`
	ManagedCPUMillis        *int64 `json:"managed_cpu_millis,omitempty"`
	ManagedSinceMS          *int64 `json:"managed_since_ms,omitempty"`
	RootFreeInodes          *int64 `json:"root_free_inodes,omitempty"`
	RootReadBytesPerSecond  *int64 `json:"root_read_bytes_per_second,omitempty"`
	RootWriteBytesPerSecond *int64 `json:"root_write_bytes_per_second,omitempty"`

	DiskReadBytes        *int64 `json:"disk_read_bytes,omitempty"`
	DiskWriteBytes       *int64 `json:"disk_write_bytes,omitempty"`
	StorageScope         string `json:"storage_scope,omitempty"`
	CPUBusyBP            *int64 `json:"cpu_busy_bp,omitempty"`
	MemoryAvailableBytes *int64 `json:"memory_available_bytes,omitempty"`
	MemoryTotalBytes     *int64 `json:"memory_total_bytes,omitempty"`
	MemoryStallBP        *int64 `json:"memory_stall_bp,omitempty"`
	IOStallBP            *int64 `json:"io_stall_bp,omitempty"`
	OOMKills             *int64 `json:"oom_kills,omitempty"`
	ThrottledNanos       *int64 `json:"throttled_nanos,omitempty"`

	StorageTotalBytes      *int64   `json:"storage_total_bytes,omitempty"`
	StorageAvailableBytes  *int64   `json:"storage_available_bytes,omitempty"`
	StorageTotalInodes     *int64   `json:"storage_total_inodes,omitempty"`
	StorageAvailableInodes *int64   `json:"storage_available_inodes,omitempty"`
	CPUMillis              *int64   `json:"cpu_millis,omitempty"`
	CPUSeconds             *float64 `json:"cpu_seconds,omitempty"`
	MemoryBytes            *int64   `json:"memory_bytes,omitempty"`
	DiskBytes              *int64   `json:"disk_bytes,omitempty"`
	TempBytes              *int64   `json:"temp_bytes,omitempty"`
	Inodes                 *int64   `json:"inodes,omitempty"`
	RXBytes                *int64   `json:"rx_bytes,omitempty"`
	TXBytes                *int64   `json:"tx_bytes,omitempty"`
}

type Alternative struct {
	Strategy          string `json:"strategy"`
	Fallback          string `json:"fallback,omitempty"`
	Excluded          bool   `json:"excluded,omitempty"`
	Host              string `json:"host,omitempty"`
	Pool              string `json:"pool,omitempty"`
	CompletionSeconds int64  `json:"completion_seconds,omitempty"`
	CostMicros        *int64 `json:"cost_micros,omitempty"`
	Currency          string `json:"currency,omitempty"`
}

type Decision struct {
	Strategy           string        `json:"strategy,omitempty"`
	Alternatives       []Alternative `json:"alternatives,omitempty"`
	SnapshotValidUntil *time.Time    `json:"snapshot_valid_until,omitempty"`
	Refusal            string        `json:"refusal,omitempty"`
	SnapshotAt         *time.Time    `json:"snapshot_at,omitempty"`
	PolicyRevision     string        `json:"policy_revision"`
	Priority           *int64        `json:"priority,omitempty"`
	Weight             *int64        `json:"weight,omitempty"`
	MinimumIdle        *int64        `json:"minimum_idle,omitempty"`
	MaximumRunners     *int64        `json:"maximum_runners,omitempty"`
	GroupLimit         *int64        `json:"group_limit,omitempty"`
	WaitSeconds        *int64        `json:"wait_seconds,omitempty"`
	Fairness           string        `json:"fairness,omitempty"`
	Candidates         []Candidate   `json:"candidates"`
	Competitors        []string      `json:"competitors,omitempty"`
}

type Candidate struct {
	Group          string     `json:"group,omitempty"`
	Requested      *Resources `json:"requested,omitempty"`
	HigherPriority bool       `json:"higher_priority_competitor,omitempty"`
	Server         string     `json:"server"`
	Pool           string     `json:"pool"`
	Profile        string     `json:"profile,omitempty"`
	Eligible       *bool      `json:"eligible,omitempty"`
	Selected       bool       `json:"selected"`
	Rank           *int64     `json:"rank,omitempty"`
	Reasons        []string   `json:"reasons,omitempty"`
	Capacity       *Resources `json:"capacity,omitempty"`
	Reserved       *Resources `json:"reserved,omitempty"`
	RegisteredIdle *int64     `json:"registered_idle,omitempty"`
	Busy           *int64     `json:"busy,omitempty"`
	Creating       *int64     `json:"creating,omitempty"`
	Prepared       *int64     `json:"prepared,omitempty"`
	Idle           *int64     `json:"idle,omitempty"`
	Assignments    []string   `json:"assignments,omitempty"`
}

func validText(text string) bool {
	return len(text) <= 256 && utf8.ValidString(text) && strings.TrimSpace(text) == text && strings.IndexFunc(text, unicode.IsControl) < 0
}

func validList(values []string) bool {
	if len(values) > 64 {
		return false
	}
	for _, v := range values {
		if v == "" || !validText(v) {
			return false
		}
	}
	return true
}

func validCounts(values ...*int64) bool {
	for _, n := range values {
		if n != nil && (*n < 0 || *n > 1<<53-1) {
			return false
		}
	}
	return true
}

func (r *Resources) valid() bool {
	return r == nil || (*r != Resources{} && validCounts(r.CPU, r.RAM, r.Disk, r.Runners))
}

func (d *Decision) valid() bool {
	if d == nil {
		return true
	}
	if !validText(d.Refusal) || d.PolicyRevision == "" || !validText(d.PolicyRevision) || !validText(d.Fairness) || !validList(d.Competitors) || len(d.Candidates) < 1 && d.Refusal == "" || len(d.Candidates) > 64 || !validCounts(d.Priority, d.Weight, d.MinimumIdle, d.MaximumRunners, d.GroupLimit, d.WaitSeconds) {
		return false
	}
	if !validText(d.Strategy) || len(d.Alternatives) > 7 {
		return false
	}
	strategies := map[string]bool{}
	for _, a := range d.Alternatives {
		if a.CostMicros == nil && (a.Currency != "" || a.CompletionSeconds != 0) {
			return false
		}
		if a.Strategy == "" || strategies[a.Strategy] || !validText(a.Strategy) || !validText(a.Fallback) || !validText(a.Host) || !validText(a.Pool) || !validText(a.Currency) || (a.Host == "") != (a.Pool == "") || a.Excluded && a.Host != "" || !validCounts(a.CostMicros, &a.CompletionSeconds) || (a.CostMicros != nil) != (a.Currency != "" && a.CompletionSeconds > 0 && a.Host != "") {
			return false
		}
		strategies[a.Strategy] = true
	}
	selected := false
	seen := map[[3]string]bool{}
	for _, c := range d.Candidates {
		key := [3]string{c.Server, c.Pool, c.Profile}
		if !validText(c.Group) || !c.Requested.valid() || seen[key] || c.Server == "" || c.Pool == "" || !validText(c.Server) || !validText(c.Pool) || !validText(c.Profile) || !validList(c.Reasons) || !validList(c.Assignments) || !c.Capacity.valid() || !c.Reserved.valid() || !validCounts(c.Prepared, c.Idle, c.Rank, c.RegisteredIdle, c.Busy, c.Creating) || c.Rank != nil && *c.Rank == 0 {
			return false
		}
		seen[key] = true
		if c.Selected {
			if selected || c.Eligible == nil || !*c.Eligible {
				return false
			}
			selected = true
		}
	}
	return true
}

var kinds = strings.Fields("queued queue_observed superseded cancelled unserved registration_observed assignment_observed created_observed started_observed delete_observed process_retired placement create_authorized start_authorized delete_authorized decision reserved preparing prepared preparation_failed prepared_hit prepared_miss create_requested created started guest_ready registered available assigned execution_started completed cleanup cleanup_failed terminated released preparation_returned sample idle held unavailable withdrawn outage cleanup_verified")

func (e Event) validate(now time.Time) error {
	if e.Sequence != 0 || e.EventID == "" || e.Source == "" || !slices.Contains(kinds, e.Kind) || !slices.Contains([]string{"provider", "controller", "inferred"}, e.Confidence) {
		return ErrInvalid
	}
	if e.OccurredAt.Year() < 2000 || e.OccurredAt.After(e.ObservedAt) || e.ObservedAt.After(now) || e.Attempt < 0 || e.Attempt > 1_000_000 {
		return ErrInvalid
	}
	if e.Until != nil && (!e.Until.After(e.OccurredAt) || e.Until.After(e.ObservedAt) || !slices.Contains([]string{"prepared", "idle", "held", "unavailable", "assigned", "cleanup", "outage"}, e.Kind)) {
		return ErrInvalid
	}
	if (e.JobID != "" && e.Repository == "") || (e.JobID == "" && e.RequestID == "" && e.Server == "" && e.Repository == "") || (e.Attempt > 0 && e.RunID == "") {
		return ErrInvalid
	}
	if e.JobID == "" && slices.Contains([]string{"decision", "queued", "queue_observed", "cancelled", "superseded", "unserved", "completed", "execution_started"}, e.Kind) {
		return ErrInvalid
	}
	if e.Kind == "cleanup_verified" && (e.RequestID == "" || e.Repository == "" || e.Server == "" || e.Pool == "" || e.Confidence != "provider") {
		return ErrInvalid
	}
	for _, s := range []string{e.EventID, e.Source, e.AttemptSource, e.Repository, e.Workflow, e.Revision, e.RunID, e.JobID, e.LogicalJob, e.Matrix, e.RunnerID, e.Profile, e.ProfileRevision, e.Group, e.Server, e.Pool, e.RequestID, e.Result} {
		if !validText(s) {
			return ErrInvalid
		}
	}
	if !validList(e.Labels) || !e.Resources.valid() || !e.Decision.valid() || (e.Kind == "decision") != (e.Decision != nil) || (e.Kind == "sample") != (e.Sample != nil) {
		return ErrInvalid
	}
	if d := e.Decision; d != nil && d.SnapshotValidUntil != nil && (d.SnapshotAt == nil || !d.SnapshotValidUntil.After(*d.SnapshotAt) || d.SnapshotValidUntil.Year() > 2200) {
		return ErrInvalid
	}
	if d := e.Decision; d != nil && d.SnapshotAt != nil && (d.SnapshotAt.Year() < 2000 || d.SnapshotAt.After(e.OccurredAt)) {
		return ErrInvalid
	}
	if s := e.Sample; s != nil {
		if !s.validScope(e) || !validCounts(s.CPUBusyBP, s.MemoryTotalBytes, s.MemoryAvailableBytes, s.MemoryStallBP, s.IOStallBP, s.OOMKills, s.ThrottledNanos) {
			return ErrInvalid
		}
		for _, bp := range []*int64{s.CPUBusyBP, s.MemoryStallBP, s.IOStallBP} {
			if bp != nil && *bp > 10000 {
				return ErrInvalid
			}
		}
		if s.MemoryTotalBytes != nil && *s.MemoryTotalBytes == 0 || s.MemoryAvailableBytes != nil && (s.MemoryTotalBytes == nil || *s.MemoryAvailableBytes > *s.MemoryTotalBytes) {
			return ErrInvalid
		}
		if s.StorageScope != "" && s.StorageScope != "root" && s.StorageScope != "runner" {
			return ErrInvalid
		}
		if s.StorageScope != "" || s.CPUBusyBP != nil || s.MemoryTotalBytes != nil || s.MemoryStallBP != nil || s.IOStallBP != nil {
			if e.Server == "" || e.JobID != "" || s.StorageScope == "root" && e.Pool != "" || s.StorageScope == "runner" && e.Pool == "" {
				return ErrInvalid
			}
		}
		if s.StorageScope != "" && s.StorageTotalBytes == nil && s.StorageTotalInodes == nil {
			return ErrInvalid
		}
		if s.StorageTotalBytes != nil || s.StorageAvailableBytes != nil || s.StorageTotalInodes != nil || s.StorageAvailableInodes != nil {
			if e.Server == "" || e.JobID != "" || !validCounts(s.StorageTotalBytes, s.StorageAvailableBytes, s.StorageTotalInodes, s.StorageAvailableInodes) {
				return ErrInvalid
			}
			for _, pair := range [][2]*int64{{s.StorageTotalBytes, s.StorageAvailableBytes}, {s.StorageTotalInodes, s.StorageAvailableInodes}} {
				total, available := pair[0], pair[1]
				if total != nil && *total == 0 || available != nil && (total == nil || *available > *total) {
					return ErrInvalid
				}
			}
		}
		if *s == (Sample{}) || !validCounts(s.CPUMillis, s.MemoryBytes, s.DiskBytes, s.TempBytes, s.Inodes, s.RXBytes, s.TXBytes) || s.CPUSeconds != nil && (*s.CPUSeconds < 0 || *s.CPUSeconds > 1<<53-1) {
			return ErrInvalid
		}
	}
	return nil
}

func (s *Sample) validScope(e Event) bool {
	if !validCounts(s.DiskReadBytes, s.DiskWriteBytes, s.HostTicksExecuting, s.HostTicksTotal, s.HostUptimeMS, s.OnlineCPUs, s.ManagedCPUMillis, s.ManagedSinceMS, s.RootReadBytesPerSecond, s.RootWriteBytesPerSecond, s.RootFreeInodes) {
		return false
	}
	if (s.DiskReadBytes != nil || s.DiskWriteBytes != nil) && (e.JobID == "" || e.RequestID == "" || e.RunnerID == "" || e.Server == "") {
		return false
	}
	physical := s.HostTicksExecuting != nil || s.HostTicksTotal != nil || s.OnlineCPUs != nil || s.HostUptimeMS != nil
	managed := s.ManagedCPUMillis != nil || s.ManagedSinceMS != nil
	root := s.RootFreeInodes != nil || s.RootReadBytesPerSecond != nil || s.RootWriteBytesPerSecond != nil
	if !physical && !managed && !root {
		return s.HostBootSHA256 == ""
	}
	if e.Server == "" || e.Pool != "" || e.JobID != "" || e.Repository != "" || e.Group != "" ||
		e.RunnerID != "" || e.RequestID != "" || e.Workflow != "" || e.RunID != "" || e.Profile != "" ||
		e.Matrix != "" || e.LogicalJob != "" || e.Revision != "" || e.ProfileRevision != "" ||
		len(e.Labels) != 0 || e.Result != "" || e.Resources != nil {
		return false
	}
	if s.CPUSeconds != nil || s.CPUMillis != nil || s.MemoryBytes != nil || s.DiskBytes != nil ||
		s.OOMKills != nil || s.ThrottledNanos != nil || s.RXBytes != nil || s.TXBytes != nil ||
		s.TempBytes != nil || s.Inodes != nil {
		return false
	}
	if (s.RootReadBytesPerSecond == nil) != (s.RootWriteBytesPerSecond == nil) || physical && managed {
		return false
	}
	if physical || managed {
		raw, err := hex.DecodeString(s.HostBootSHA256)
		if err != nil || len(raw) != 32 || s.HostBootSHA256 == strings.Repeat("0", 64) || s.HostBootSHA256 != hex.EncodeToString(raw) {
			return false
		}
	} else if s.HostBootSHA256 != "" {
		return false
	}
	if physical {
		return s.HostTicksExecuting != nil && s.HostTicksTotal != nil && *s.HostTicksTotal > 0 && *s.HostTicksExecuting <= *s.HostTicksTotal && s.OnlineCPUs != nil && *s.OnlineCPUs > 0 && *s.OnlineCPUs <= 4096
	}
	if managed {
		return s.ManagedCPUMillis != nil && *s.ManagedCPUMillis <= 4096100 && s.ManagedSinceMS != nil && *s.ManagedSinceMS < e.OccurredAt.UnixMilli() && e.OccurredAt.UnixMilli()-*s.ManagedSinceMS <= 150000
	}
	return true
}
