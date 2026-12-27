package adminview

import (
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
)

// Maintenance suppresses local reminders only. Evidence continues to be recorded.
type MaintenanceWindow struct {
	Host  string    `json:"host"`
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

func (c *IncidentConfig) defaults() bool {
	if c.AnomalyPercent != 0 && (c.AnomalyPercent < 10 || c.AnomalyPercent > 200) {
		return false
	}
	if c.IntervalSeconds == 0 {
		c.IntervalSeconds = 60
	}
	if c.StageSeconds == 0 {
		c.StageSeconds = 900
	}
	if c.TempGrowthMiB == 0 {
		c.TempGrowthMiB = 1024
	}
	if c.IntervalSeconds < 15 || c.IntervalSeconds > 300 || c.StageSeconds < 60 || c.StageSeconds > 43200 || c.TempGrowthMiB < 1 || c.TempGrowthMiB > 1<<30 || len(c.Maintenance) > 128 {
		return false
	}
	for _, w := range c.Maintenance {
		if !managementText(w.Host, 256) || w.Host == "Fleet" || w.Host == "Workflow sample" || w.Start.IsZero() || !w.End.After(w.Start) || w.End.Sub(w.Start) > 30*24*time.Hour {
			return false
		}
	}
	return true
}
func (c IncidentConfig) interval() time.Duration {
	return time.Duration(c.IntervalSeconds) * time.Second
}

func saturated(a, b admission.Resources) bool {
	return b.Runners > 0 && a.Runners >= b.Runners || b.CPU > 0 && a.CPU >= b.CPU || b.RAM > 0 && a.RAM >= b.RAM || b.Disk > 0 && a.Disk >= b.Disk
}

func incidentAdvice(rule string) (string, string) {
	switch {
	case rule == "Shared server resource policy":
		return "warning", "Check signed history, quota and host-wide load. Offer future jobs another approved route. Running work keeps its original limits."
	case strings.HasPrefix(rule, "Workload anomaly"):
		return "warning", "Compare successful runs, skipped steps, cache behavior, host contention and profile changes. The deviation alone cannot establish a cause."
	case rule == "Evaluation failed" || rule == "Collection gap" || strings.Contains(rule, "coverage"):
		return "critical", "Check evaluator logs, snapshot access and the last complete observation."
	case rule == "Host unavailable" || rule == "Stale observation" || strings.Contains(rule, "feed"):
		return "critical", "Check the host connection, observer and binding before scheduling."
	case strings.HasPrefix(rule, "Queue delay"):
		return "warning", "Open the waiting job and compare its eligibility, competing work and limits."
	case strings.Contains(rule, "storage") || strings.Contains(rule, "low ·") || strings.Contains(rule, "filesystem"):
		return "critical", "Inspect filesystem headroom and original owners. Preserve unresolved charges."
	case strings.Contains(rule, "pressure"):
		return "warning", "Compare measured demand and reservations before increasing concurrency."
	case strings.Contains(rule, "Provisioning terminal") || strings.Contains(rule, "allocation") || strings.Contains(rule, "provisioning") || strings.Contains(rule, "prepar") || strings.Contains(rule, "registration"):
		return "critical", "Inspect the original allocation, provider receipts and registration status."
	case strings.Contains(rule, "idle"):
		return "warning", "Check eligible stock pool targets, active assignments and registrations."
	case strings.Contains(rule, "cleanup") || strings.Contains(rule, "inventory") || strings.Contains(rule, "Held") || strings.Contains(rule, "release"):
		return "critical", "Reconcile the original resource, inventory and retirement proof before reuse."
	}
	return "warning", "Review charged capacity, active assignments and configured limits."
}

// Treat missing audit ranges as unknown until the complete rolling window
// has elapsed. Replayed observations of one operation count only once.
func (r *IncidentReport) nativeFailures(now time.Time, events []Event, out map[signal]bool) {
	since := now.Add(-30 * time.Minute)
	pending := make(map[string]time.Time, len(r.PendingProvision))
	for id, at := range r.PendingProvision {
		pending[id] = at
	}
	recent := map[string]time.Time{}
	for id, seen := range r.Outcomes {
		if seen.After(since) {
			recent[id] = seen
		}
	}
	events = append([]Event{}, events...)
	sort.Slice(events, func(i, j int) bool { return events[i].Sequence < events[j].Sequence })
	previousSequence := r.LastSequence
	gap := len(events) == 0 || events[len(events)-1].Sequence < r.LastSequence
	for _, e := range events {
		if e.Sequence <= r.LastSequence {
			continue
		}
		if e.Sequence != r.LastSequence+1 && (r.LastSequence > 0 || e.At.After(since)) {
			gap = true
		}
		r.LastSequence = e.Sequence
		if e.At.After(now) || e.At.IsZero() {
			gap = true
			continue
		}
		if e.Kind != "native_operation_recorded" {
			continue
		}
		id, state, ok := strings.Cut(e.RequestKey, ":")
		if _, err := hex.DecodeString(id); err != nil || !ok || len(id) != 64 || (state != "failed" && state != "succeeded" && state != "accepted" && state != "unknown") {
			gap = true
			continue
		}
		if state == "accepted" || state == "unknown" {
			if _, tracked := pending[id]; !tracked {
				if len(pending) >= 256 {
					r.ProvisionOverflow = true
					gap = true
					continue
				}
				pending[id] = e.At
			}
			continue
		}
		// A late terminal observation from before the outstanding receipt
		// cannot resolve it, even if it arrived with a higher audit sequence.
		if started, ok := pending[id]; ok && e.At.Before(started) {
			gap = true
			continue
		}
		delete(pending, id)
		if !e.At.After(since) {
			continue
		}
		if state == "failed" {
			recent[id] = e.At
			if r.LastProvisionFailure == nil || e.At.After(*r.LastProvisionFailure) {
				at := e.At
				r.LastProvisionFailure = &at
			}
		} else if r.LastProvisionSuccess == nil || e.At.After(*r.LastProvisionSuccess) {
			at := e.At
			r.LastProvisionSuccess = &at
		}
	}
	if gap {
		r.AuditGap = &now
	}
	r.PendingProvision = pending
	missing := false
	for _, at := range pending {
		if now.Sub(at) >= 15*time.Minute {
			missing = true
			break
		}
	}
	if missing || !gap && !r.ProvisionOverflow {
		out[signal{"Fleet", "Provisioning terminal evidence missing"}] = missing
	}
	if r.ProvisionOverflow {
		out[signal{"Fleet", "Provisioning evidence coverage exhausted"}] = true
	}
	r.Outcomes = recent
	if gap || r.LastSequence > previousSequence || r.AuditGap == nil {
		out[signal{"Fleet", "Audit coverage gap"}] = gap
	}
	key := signal{"Fleet", "Repeated provisioning failures in 30 min"}
	if len(recent) >= 2 {
		out[key] = true
		return
	}
	// Silence, an expired rolling window and a restart cannot prove the
	// provider recovered. Require an explicit newer success after the last
	// failure and any coverage gap, including journals from older versions.
	if gap || len(pending) > 0 || r.ProvisionOverflow || r.LastProvisionSuccess == nil || r.LastProvisionFailure != nil && !r.LastProvisionSuccess.After(*r.LastProvisionFailure) || r.AuditGap != nil && !r.LastProvisionSuccess.After(*r.AuditGap) {
		return
	}
	for _, row := range r.Rows {
		if row.Scope == key.Scope && row.Rule == key.Rule && row.Recovered == nil && !r.LastProvisionSuccess.After(row.Opened) {
			return
		}
	}
	out[key] = false
}

func (h *Handler) monitorSignals(ctx context.Context, now time.Time, view Overview, s admission.SQLiteSnapshot, out map[signal]bool, evidence map[signal]string) {
	h.pressureWarnings(ctx, out, evidence)
	out[signal{"Fleet", "Inconsistent inventory"}] = s.GuardedInventoryHold != ""
	out[signal{"Fleet", "Capacity saturated"}] = saturated(view.Global.Allocated, view.Global.Budget)
	if s.GuardedInventoryHold != "" {
		evidence[signal{"Fleet", "Inconsistent inventory"}] = s.GuardedInventoryHold
	}
	if s.FleetSummary != nil && s.FleetSummary.Preparations != nil {
		for _, p := range *s.FleetSummary.Preparations {
			k := signal{p.Host, "Missing prepared capacity · " + p.Pool}
			out[k] = p.Effective > p.Confirmed
			evidence[k] = fmt.Sprintf("%d confirmed of %d effective · %s", p.Confirmed, p.Effective, p.Reason)
		}
	}
	for _, host := range view.Hosts {
		if r := host.FairStatus; r != nil {
			k := signal{host.ID, "Shared server resource policy"}
			if r.Held || r.Warning {
				out[k] = true
				evidence[k] = r.Reason
			} else if host.Fresh && len(r.Windows) > 0 && r.At > 0 && r.At <= now.UnixMilli() && now.UnixMilli()-r.At <= pressurepolicy.MaxCounterGap.Milliseconds() {
				out[k] = false
			}
		}
		if !host.Fresh || host.MonitoringBindingSequence <= 0 {
			continue
		}
		points, err := h.store.FleetHistory(ctx, host.ID, now.Add(-5*time.Minute), now, 5)
		if err != nil {
			points = nil
		}
		pressureSignals(now, host, points, h.incidents.config.FreePercent, out, evidence)
	}
	if s.Ready && s.GuardedInventoryHold == "" {
		activation, authority, err := h.store.LookupTier1Activation(ctx)
		policy, policyErr := h.store.BrokerPolicy(ctx)
		if err == nil && policyErr == nil && authority.Status == "active" {
			idleSignals(policy, activation.Spec, s, out, evidence)
		}
	}
	if h.observations != nil {
		var events []observations.Event
		synthetic := false
		filter := observations.Filter{IncidentWindow: true, Limit: observations.MaxBatch, From: now.Add(-24 * time.Hour), Until: now, Synthetic: &synthetic}
		complete := false
		for i := 0; i < 16; i++ {
			page, err := h.observations.Query(ctx, filter)
			if err != nil {
				break
			}
			events = append(events, page.Events...)
			if page.NextBefore == 0 {
				complete = true
				break
			}
			filter.Before = page.NextBefore
		}
		out[signal{"Fleet", "Lifecycle coverage gap"}] = !complete
		h.incidents.config.lifecycleSignals(now, events, complete, out, evidence)
		h.incidents.config.storageSignals(now, events, complete, out, evidence)
	}
}

// Two distinct signed OS observations are required for sustained pressure.
// The current point alone can verify that a pressure condition has cleared.
func pressureSignals(now time.Time, host Host, points []admission.FleetObservation, freePercent int64, out map[signal]bool, evidence map[signal]string) {
	var prev map[string]float64
	var last time.Time
	missing := signal{host.ID, "OS feed stale"}
	out[missing] = true
	for _, p := range points {
		os := p.OS
		if os == nil || p.OSBindingSequence != host.MonitoringBindingSequence {
			continue
		}
		at := time.UnixMilli(os.ObservedUnixMillis)
		if at.After(now) || now.Sub(at) > 3*time.Minute || !at.After(last) {
			continue
		}
		out[missing] = false
		current := map[string]float64{}
		if os.CPUNonIdleBP != nil {
			current["Sustained CPU pressure"] = float64(*os.CPUNonIdleBP) / 100
		}
		for rule, pair := range map[string][2]*uint64{"Sustained memory pressure": {os.AvailableRAMKiB, os.RAMKiB}, "Root filesystem pressure": {os.AvailableRootKiB, os.RootKiB}} {
			if pair[0] != nil && pair[1] != nil && *pair[1] > 0 {
				current[rule] = 100 * (1 - float64(*pair[0])/float64(*pair[1]))
			}
		}
		for _, rule := range []string{"Sustained CPU pressure", "Sustained memory pressure", "Root filesystem pressure"} {
			k := signal{host.ID, rule}
			delete(out, k)
			used, ok := current[rule]
			if !ok {
				continue
			}
			threshold := float64(100 - freePercent)
			if used < threshold || rule == "Root filesystem pressure" || (prev[rule] >= threshold && at.Sub(last) <= 2*time.Minute) {
				out[k] = used >= threshold
				evidence[k] = fmt.Sprintf("%.1f%% used · threshold %.0f%% · %s", used, threshold, at.UTC().Format(time.RFC3339))
			}
		}
		last, prev = at, current
	}
}

// Retained beginnings are evidence of an outstanding observation, never
// proof of the machine state. A missing or truncated page cannot close it.
func (c IncidentConfig) lifecycleSignals(now time.Time, events []observations.Event, complete bool, out map[signal]bool, evidence map[signal]string) {
	byRequest := map[[3]string][]observations.Event{}
	for _, e := range events {
		if e.Synthetic || e.Confidence == "inferred" || e.RequestID == "" || e.Server == "" || e.OccurredAt.After(now) {
			continue
		}
		k := [3]string{e.Source, e.Server, e.RequestID}
		byRequest[k] = append(byRequest[k], e)
	}
	for id, rows := range byRequest {
		sort.Slice(rows, func(i, j int) bool { return rows[i].OccurredAt.Before(rows[j].OccurredAt) })
		times := map[string]time.Time{}
		var samples []observations.Event
		failures := 0
		for _, row := range rows {
			times[row.Kind] = row.OccurredAt
			if row.Kind == "sample" && row.Sample != nil && row.Sample.TempBytes != nil && now.Sub(row.OccurredAt) <= 15*time.Minute {
				samples = append(samples, row)
			}
			if row.Kind == "cleanup_failed" && now.Sub(row.OccurredAt) <= 30*time.Minute {
				failures++
			}
		}
		key := func(rule string) signal { return signal{id[1], fmt.Sprintf("%s · %q/%q", rule, id[0], id[2])} }
		k := key("Repeated cleanup failures")
		if times["cleanup_verified"].After(times["cleanup_failed"]) || times["released"].After(times["cleanup_failed"]) {
			if complete {
				out[k] = false
			}
		} else if failures >= 2 {
			out[k] = true
			evidence[k] = fmt.Sprintf("%d failure events in 30 minutes", failures)
		}
		// Pages are ordered by ingestion sequence, not occurrence time.
		// Even a matching pair can omit a later trigger on an unread page.
		if !complete {
			continue
		}
		for _, stage := range []struct {
			name, begin string
			ends        []string
		}{
			{"Extended preparation", "preparing", []string{"prepared", "preparation_failed", "released"}},
			{"Awaiting registration evidence", "started", []string{"registered", "terminated", "released"}},
			{"Awaiting release evidence", "cleanup", []string{"released"}},
		} {
			k := key(stage.name)
			begin := times[stage.begin]
			for _, end := range stage.ends {
				if times[end].After(begin) {
					out[k] = false
					break
				}
			}
			if _, ok := out[k]; !ok && !begin.IsZero() && now.Sub(begin) >= time.Duration(c.StageSeconds)*time.Second {
				out[k] = true
				evidence[k] = fmt.Sprintf("Last %s at %s · check missing observations", stage.begin, begin.UTC().Format(time.RFC3339))
			}
		}
		k = key("Temporary storage growth")
		if times["released"].After(times["sample"]) {
			out[k] = false
		} else if len(samples) >= 2 {
			a, b := samples[len(samples)-2], samples[len(samples)-1]
			if b.OccurredAt.After(a.OccurredAt) && b.OccurredAt.Sub(a.OccurredAt) <= 5*time.Minute && now.Sub(b.OccurredAt) <= 3*time.Minute {
				growth := *b.Sample.TempBytes - *a.Sample.TempBytes
				out[k] = growth >= c.TempGrowthMiB<<20
				evidence[k] = fmt.Sprintf("%d MiB change over %.0f s", growth>>20, b.OccurredAt.Sub(a.OccurredAt).Seconds())
			}
		}
	}
}

// IncidentSink receives bounded rehearsals. The writer installs only an
// in-memory preview sink. There is no network or remediation transport.
type IncidentSink interface{ LocalPreview(Incident) }
type incidentPreview []uint64

func (p *incidentPreview) LocalPreview(row Incident) { *p = append(*p, row.ID) }
func rehearseIncidents(r IncidentReport, now time.Time, sink IncidentSink) {
	if r.Unavailable || r.Checked.After(now) || now.Sub(r.Checked) > 2*time.Duration(r.IntervalSeconds)*time.Second {
		return
	}
	for _, row := range r.Rows {
		if row.Recovered != nil || row.Unknown || row.Muted != nil && row.Muted.After(now) || row.MaintenanceUntil != nil && row.MaintenanceUntil.After(now) {
			continue
		}
		sink.LocalPreview(row)
	}
}

// Only compare a supported stock target with confirmed linked idle inventory.
// A policy target and ledger state cannot establish GitHub availability.
func idleSignals(policy admission.BrokerPolicy, spec admission.Tier1ActivationSpec, s admission.SQLiteSnapshot, out map[signal]bool, evidence map[signal]string) {
	counts := map[string]int64{}
	uncertain := map[string]bool{}
	for _, item := range s.Inventory {
		r, ok := s.Reservations[item.ReservationKey]
		if !ok || r.Request.Host != item.Host || r.Request.Pool != item.Pool || item.State != r.State || item.State == "unknown" {
			uncertain[item.Pool] = true
			continue
		}
		if item.State == "idle" {
			counts[item.Pool] += item.Resources.Runners
		}
	}
	for _, repo := range policy.Repositories {
		for _, pool := range repo.Pools {
			if _, ok := s.Config.Pools[pool.ID]; !ok || pool.WarmIdle == 0 || spec.GuardsDirPool(pool.ID) || spec.IsPoolDetached(pool.ID) || uncertain[pool.ID] {
				continue
			}
			k := signal{"Fleet", "Below stock idle target · " + pool.ID}
			out[k] = counts[pool.ID] < pool.WarmIdle
			evidence[k] = fmt.Sprintf("%d linked idle inventory slots · policy target %d · GitHub availability unverified", counts[pool.ID], pool.WarmIdle)
		}
	}
}

// Only provider samples for a named server storage pool participate. Guest
// disk usage, root disk space and job samples cannot stand in for this feed.
func (c IncidentConfig) storageSignals(now time.Time, events []observations.Event, complete bool, out map[signal]bool, evidence map[signal]string) {
	type key struct{ source, host, pool, unit string }
	type point struct {
		at          time.Time
		free, total int64
	}
	readings := map[key][]point{}
	for _, e := range events {
		if e.Kind != "sample" || e.Confidence != "provider" || e.Server == "" || e.Source == "" || e.JobID != "" || e.Pool == "" || e.Synthetic || e.Sample == nil || e.OccurredAt.After(now) {
			continue
		}
		for unit, pair := range map[string][2]*int64{"bytes": {e.Sample.StorageAvailableBytes, e.Sample.StorageTotalBytes}, "inodes": {e.Sample.StorageAvailableInodes, e.Sample.StorageTotalInodes}} {
			if pair[0] == nil || pair[1] == nil || *pair[1] <= 0 || *pair[0] < 0 || *pair[0] > *pair[1] {
				continue
			}
			k := key{e.Source, e.Server, e.Pool, unit}
			readings[k] = append(readings[k], point{e.OccurredAt, *pair[0], *pair[1]})
		}
	}
	for k, series := range readings {
		sort.Slice(series, func(i, j int) bool { return series[i].at.After(series[j].at) })
		p := series[0]
		name := fmt.Sprintf("%s · %q/%q", k.unit, k.source, k.pool)
		stale := signal{k.host, "Runner storage feed stale · " + name}
		if !complete || len(series) > 1 && p.at.Equal(series[1].at) {
			continue
		}
		out[stale] = now.Sub(p.at) > 3*time.Minute
		if out[stale] {
			continue
		}
		low := signal{k.host, "Runner storage low · " + name}
		out[low] = float64(p.free)*100 <= float64(p.total)*float64(c.FreePercent)
		evidence[low] = fmt.Sprintf("%d of %d %s free · %s", p.free, p.total, k.unit, p.at.UTC().Format(time.RFC3339))
		if len(series) < 3 {
			continue
		}
		b, a := series[1], series[2]
		if a.total != p.total || b.total != p.total || !a.at.Before(b.at) || !b.at.Before(p.at) || b.at.Sub(a.at) > 3*time.Minute || p.at.Sub(b.at) > 3*time.Minute {
			continue
		}
		trend := signal{k.host, "Runner storage decline · " + name}
		out[trend] = false
		if a.free > b.free && b.free > p.free {
			minutes := float64(p.free) * p.at.Sub(a.at).Minutes() / float64(a.free-p.free)
			out[trend] = minutes <= 60
			evidence[trend] = fmt.Sprintf("%.1f minutes to zero at the last three readings' net rate", minutes)
		}
	}
}
