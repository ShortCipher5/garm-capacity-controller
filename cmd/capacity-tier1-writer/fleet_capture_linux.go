package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

// Retention for the full fleet audience is separately opted in, even when
// short-lived display is already enabled. No additional GitHub or host reads.
type fleetCaptureConfig struct {
	HostReplayMinutes int            `json:"host_replay_minutes,omitempty"`
	HostOS            bool           `json:"host_os,omitempty"`
	Workflows         []captureScope `json:"workflows,omitempty"`
}
type captureScope struct {
	Repository int64 `json:"repository_id"`
	Workflow   int64 `json:"workflow_id"`
}

func (c fleetCaptureConfig) valid() bool {
	if c.HostReplayMinutes != 0 && (!c.HostOS || c.HostReplayMinutes < 3 || c.HostReplayMinutes > 60) {
		return false
	}
	if len(c.Workflows) > 64 || !c.HostOS && len(c.Workflows) == 0 {
		return false
	}
	seen := map[captureScope]bool{}
	for _, s := range c.Workflows {
		if s.Repository <= 0 || s.Workflow <= 0 || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}

type fleetCapture struct {
	config  fleetCaptureConfig
	store   *admission.SQLiteStore
	archive *observations.Archive
	current func(context.Context) bool
}

func captureNumber(n int64) string {
	if n <= 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}
func captureID(e observations.Event) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%q", []string{e.Source, e.Repository, e.JobID, e.RequestID, e.Server, e.Kind, e.OccurredAt.UTC().Format(time.RFC3339Nano)}))))
}
func captureIdentity(key cihealth.JobKey) observations.Event {
	a := key.Attempt
	return observations.Event{AttemptSource: a.Source, Repository: captureNumber(a.RepositoryID), Workflow: captureNumber(a.WorkflowID), JobID: captureNumber(key.JobID), RunID: captureNumber(a.RunID), Attempt: a.Attempt}
}
func appendPoint(out []observations.Event, e observations.Event, kind string, at, seen time.Time) []observations.Event {
	if at.IsZero() || seen.IsZero() || at.After(seen) {
		return out
	}
	e.Kind = kind
	e.OccurredAt, e.ObservedAt = at.UTC(), seen.UTC()
	e.EventID = captureID(e)
	if e.AttemptSource != "" {
		e.LegacyCaptureID = e.EventID
		e.EventID = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%q", []string{e.LegacyCaptureID, e.AttemptSource, e.Workflow, e.RunID, captureNumber(e.Attempt)}))))
	}
	return append(out, e)
}

func queueEvidence(j cihealth.JobFacts) []observations.Event {
	// Never convert creation, first sight or an observed age into arrival.
	e := captureIdentity(j.Key)
	e.Source, e.Confidence = "github-workflow", "provider"
	var out []observations.Event
	if j.Clock.Phase == cihealth.Completed && j.Clock.Conclusion == cihealth.ConclusionCancelled {
		out = appendPoint(out, e, "cancelled", j.Clock.CompletedAt, j.Clock.ObservedAt)
	}
	if !j.QueuedAt.IsZero() && (j.Clock.StartedAt.IsZero() || !j.QueuedAt.After(j.Clock.StartedAt)) {
		out = appendPoint(out, e, "queued", j.QueuedAt, j.Clock.ObservedAt)
	}
	at := j.FirstQueuedObservedAt
	if at.IsZero() && j.Clock.Phase == cihealth.Queued && j.Clock.StartedAt.IsZero() && j.Clock.CompletedAt.IsZero() {
		at = j.Clock.ObservedAt
	}
	if !at.After(j.Clock.ObservedAt) && (j.Clock.StartedAt.IsZero() || !at.After(j.Clock.StartedAt)) {
		out = appendPoint(out, e, "queue_observed", at, at)
	}
	return out
}
func captureValue(v cihealth.ResourceValue) *int64 {
	if !v.Known || v.Value >= 1<<53 {
		return nil
	}
	n := int64(v.Value)
	return &n
}
func measuredPoints(out []observations.Event, base observations.Event, row admission.DirJobHistoryRow) []observations.Event {
	if row.Usage == nil || row.CompletedAt.IsZero() {
		return out
	}
	for i, p := range row.Points {
		if p.Before.Before(row.StartedAt) || p.After.After(row.CompletedAt) || p.After.Before(p.Before) {
			continue
		}
		// Replay I/O under a distinct identity so upgrading does not change
		// the payload of an already archived CPU/memory observation.
		io := observations.Sample{DiskReadBytes: captureValue(p.DiskReadBytes), DiskWriteBytes: captureValue(p.DiskWriteBytes)}
		if io != (observations.Sample{}) && base.RequestID != "" && base.RunnerID != "" && base.Server != "" {
			e := base
			e.Source, e.Confidence, e.Sample = "dir-writer-io", "provider", &io
			out = appendPoint(out, e, "sample", p.After, p.After)
		}
		s := observations.Sample{MemoryBytes: captureValue(p.MemoryBytes), DiskBytes: captureValue(p.DiskUsedBytes), OOMKills: captureValue(p.OOMKills), ThrottledNanos: captureValue(p.ThrottledNanos)}
		if p.CPUTimeNanos.Known {
			seconds := float64(p.CPUTimeNanos.Value) / 1e9
			s.CPUSeconds = &seconds
			if i > 0 {
				prev := row.Points[i-1]
				elapsed := p.After.Sub(prev.After)
				if !prev.Before.Before(row.StartedAt) && !prev.After.Before(prev.Before) && !prev.After.After(p.Before) && prev.Device == p.Device && prev.Inode == p.Inode && prev.CPUTimeNanos.Known && p.CPUTimeNanos.Value >= prev.CPUTimeNanos.Value && elapsed > 0 && p.After.Sub(prev.Before) <= cihealth.MaxJobResourceGap {
					rate := float64(p.CPUTimeNanos.Value-prev.CPUTimeNanos.Value) * 1000 / float64(elapsed)
					if rate < 1<<53 {
						n := int64(rate)
						s.CPUMillis = &n
					}
				}
			}
		}
		if s == (observations.Sample{}) {
			continue
		}
		base.Sample = &s
		base.Confidence = "provider"
		out = appendPoint(out, base, "sample", p.After, p.After)
	}
	return out
}
func originalEvidence(row admission.DirJobHistoryRow) []observations.Event {
	if row.RequestKey == "" || row.Host == "" || row.RunnerID <= 0 || row.Job.JobID <= 0 {
		return nil
	}
	base := captureIdentity(row.Job)
	base.RunnerID = captureNumber(row.RunnerID)
	base.Source, base.Confidence = "dir-writer", "controller"
	base.Group, base.Profile, base.ProfileRevision = row.GroupID, row.Profile, captureNumber(row.Revision)
	base.Server, base.Pool, base.RequestID = row.Host, row.Pool, row.RequestKey
	var out []observations.Event
	for _, name := range []string{"lane_reserved", "placement", "create_authorized", "created_observed", "start_authorized", "started_observed", "registration_observed", "assignment_observed", "delete_authorized", "delete_observed", "process_retired", "released"} {
		e := base
		at := row.Timeline[name]
		if at.IsZero() {
			continue
		}
		if name == "lane_reserved" {
			name = "reserved"
			ram, disk := row.Resources.RAM<<20, row.Resources.Disk<<20
			e.Resources = &observations.Resources{CPU: &row.Resources.CPU, RAM: &ram, Disk: &disk, Runners: &row.Resources.Runners}
		}
		out = appendPoint(out, e, name, at, at)
	}
	base.Confidence = "provider"
	out = appendPoint(out, base, "execution_started", row.StartedAt, row.Timeline["assignment_observed"])
	if !row.CompletedAt.IsZero() {
		e := base
		e.Result = string(cihealthsource.SourceConclusion(row.Conclusion))
		out = appendPoint(out, e, "completed", row.CompletedAt, row.ObservedAt)
	}
	return measuredPoints(out, base, row)
}

// Reconcile a bounded sliding window. Each exact event is immutable. A
// missing release on one pass may arrive in a later pass after retirement.
func (c *fleetCapture) recordCycle(parent context.Context, source *demandobserver.CIHealthSource, cycle cihealthsource.Cycle) {
	if source == nil || !cycle.ObservedBy(source) {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	approved := map[captureScope]bool{}
	for _, s := range c.config.Workflows {
		approved[s] = true
	}
	repos := map[int64]demandrepair.CIRepository{}
	for _, r := range source.Repositories() {
		repos[r.GitHubID] = r
	}
	seen := map[captureScope]bool{}
	partial := false
	for _, a := range cycle.Facts() {
		k := a.Key
		scope := captureScope{k.RepositoryID, k.WorkflowID}
		repo, ok := repos[k.RepositoryID]
		if !ok || !approved[scope] || k.Source != source.SourceID() {
			continue
		}
		_, lease, ok := cycle.WorkflowLease(source, k)
		if !ok || !lease() {
			partial = true
			continue
		}
		current := func() bool { return ctx.Err() == nil && source.LifetimeActive() && lease() && c.current(ctx) }
		var events []observations.Event
		for _, j := range a.Jobs {
			if j.Key.Attempt == k {
				events = append(events, queueEvidence(j)...)
			}
		}
		if !seen[scope] {
			seen[scope] = true
			rows, limited, err := c.store.GuardedDirJobEvidence(ctx, cihealth.TrendScope{Source: k.Source, RepositoryID: k.RepositoryID, WorkflowID: k.WorkflowID}, repo, cycle.ObservedAt())
			if err != nil || limited {
				partial = true
			}
			for _, row := range rows {
				events = append(events, originalEvidence(row)...)
			}
		}
		for len(events) > 0 {
			n := min(len(events), observations.MaxBatch)
			if _, err := c.archive.Capture(ctx, events[:n], current); err != nil {
				partial = true
				break
			}
			events = events[n:]
		}
		if ctx.Err() != nil {
			partial = true
			break
		}
	}
	if partial && parent.Err() == nil {
		log.Print("fleet observation capture incomplete, check workflow scope, history limits and archive")
	}
}

func hostSample(host string, p admission.FleetObservation) []observations.Event {
	if p.OS == nil || !p.OS.Valid() || p.OSBindingSequence <= 0 {
		return nil
	}
	os := p.OS
	at := time.UnixMilli(os.ObservedUnixMillis).UTC()
	if at.After(p.ObservedAt) || at.Before(p.ObservedAt.Add(-time.Minute)) {
		return nil
	}
	kib := func(n *uint64) *int64 {
		if n == nil || *n >= 1<<43 {
			return nil
		}
		b := int64(*n) << 10
		return &b
	}
	var s observations.Sample
	if os.CPUNonIdleBP != nil {
		n := int64(*os.CPUNonIdleBP)
		s.CPUBusyBP = &n
	}
	if os.MemoryStallBP != nil {
		n := int64(*os.MemoryStallBP)
		s.MemoryStallBP = &n
	}
	if os.IOStallBP != nil {
		n := int64(*os.IOStallBP)
		s.IOStallBP = &n
	}
	if s.MemoryTotalBytes = kib(os.RAMKiB); s.MemoryTotalBytes != nil {
		s.MemoryAvailableBytes = kib(os.AvailableRAMKiB)
	}
	if s.StorageTotalBytes = kib(os.RootKiB); s.StorageTotalBytes != nil {
		s.StorageScope = "root"
		s.StorageAvailableBytes = kib(os.AvailableRootKiB)
	}
	// Independent event identities preserve immutable legacy gauges when
	// replaying signed samples captured by an earlier writer.
	var out []observations.Event
	emit := func(source string, when time.Time, sample observations.Sample) {
		if sample == (observations.Sample{}) {
			return
		}
		e := observations.Event{Source: source + captureNumber(p.OSBindingSequence), Server: host, Confidence: "provider", Sample: &sample}
		out = appendPoint(out, e, "sample", when, p.ObservedAt)
	}
	emit("signed-os-", at, s)
	value := func(x *uint64) *int64 {
		if x == nil || *x >= 1<<53 {
			return nil
		}
		n := int64(*x)
		return &n
	}
	root := observations.Sample{RootReadBytesPerSecond: value(os.RootReadPerSecond), RootWriteBytesPerSecond: value(os.RootWritePerSecond)}
	c := os.Counters
	if c != nil {
		root.RootFreeInodes = value(c.Inodes)
	}
	emit("signed-os-root-", at, root)
	if c == nil {
		return out
	}
	// Exclude waiting and stolen time, and do not count Linux guest ticks
	// twice. The first eight /proc/stat fields already include guest usage.
	var total, exec int64
	for i, v := range c.Ticks {
		if v >= 1<<53 || total+int64(v) >= 1<<53 {
			return out
		}
		total += int64(v)
		if i != 3 && i != 4 && i != 7 {
			exec += int64(v)
		}
	}
	if total == 0 {
		return out
	}
	physical := observations.Sample{HostTicksExecuting: &exec, HostTicksTotal: &total, OnlineCPUs: &c.Online, HostBootSHA256: c.Boot}
	if c.Uptime > 0 && c.Uptime < 1<<53 {
		physical.HostUptimeMS = &c.Uptime
	}
	emit("signed-os-cpu-", time.UnixMilli(c.At), physical)
	// The last verified actuator readback need not coincide with the
	// inventory sample. Keep its original interval including on replay.
	if r := c.Runtime; r != nil && r.Boot == c.Boot && r.Boundary > 0 && r.Applied >= 10 && r.Applied <= r.Ceiling && r.Ceiling <= 4096000 && r.Managed != nil && *r.Managed >= 0 && *r.Managed <= c.Online*1000+100 && r.Since > 0 && r.Since < r.At && r.At-r.Since <= 150000 && r.At <= at.UnixMilli() && at.UnixMilli()-r.At <= 90000 {
		emit("signed-os-managed-", time.UnixMilli(r.At), observations.Sample{HostBootSHA256: c.Boot, ManagedCPUMillis: r.Managed, ManagedSinceMS: &r.Since})
	}
	return out
}

func (c *fleetCapture) watchHosts(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := c.collectHosts(ctx); err != nil && ctx.Err() == nil {
			log.Print("fleet OS archive capture incomplete")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (c *fleetCapture) collectHosts(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	if !c.current(ctx) {
		return observations.ErrArchive
	}
	view, err := c.store.ReadFleetRunnerSnapshot(ctx)
	if err != nil {
		return err
	}
	return c.replayHosts(ctx, view.HostBindings, time.Now().UTC(), c.store.FleetHistory)
}

// One source row per UTC minute, including both boundary minutes. Replay
// original timestamps and identities so overlap and restarts are idempotent.
func (c *fleetCapture) replayHosts(ctx context.Context, bindings map[string]admission.HostBinding, now time.Time, history func(context.Context, string, time.Time, time.Time, int) ([]admission.FleetObservation, error)) error {
	minutes := max(3, c.config.HostReplayMinutes)
	since := now.Add(-time.Duration(minutes) * time.Minute)
	var incomplete error
	for host, binding := range bindings {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		points, err := history(ctx, host, since, now, minutes+1)
		if err != nil {
			incomplete = err
			continue
		}
		var events []observations.Event
		for _, p := range points {
			if p.OSBindingSequence == binding.Sequence && !p.ObservedAt.Before(since) && !p.ObservedAt.After(now) {
				events = append(events, hostSample(host, p)...)
			}
		}
		if len(events) == 0 {
			continue
		}
		if _, err := c.archive.Capture(ctx, events, func() bool { return c.current(ctx) }); err != nil {
			incomplete = err
			if !c.current(ctx) {
				return err
			}
		}
	}
	return incomplete
}
