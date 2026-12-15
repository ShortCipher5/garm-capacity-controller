package adminview

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

// Keep this read independent of lifecycle pagination. Incomplete history
// supplies neither an alert nor proof that an existing alert has cleared.
func (h *Handler) workloadSignals(ctx context.Context, now time.Time, out map[signal]bool, input evaluation) {
	if h.observations == nil || h.incidents.config.AnomalyPercent == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	gap := signal{"Fleet", "Workload history coverage gap"}
	out[gap] = true
	synthetic := false
	f := observations.Filter{Limit: observations.MaxBatch, From: now.Add(-30 * 24 * time.Hour), Until: now, Synthetic: &synthetic}
	var events []observations.Event
	for range 32 {
		p, err := h.observations.Query(ctx, f)
		if err != nil {
			return
		}
		events = append(events, p.Events...)
		if p.NextBefore == 0 {
			out[gap] = false
			remaining := 16
			h.incidents.config.scoreWorkloads(now, events, out, input, func(j workloadRun) string {
				if remaining == 0 || ctx.Err() != nil || h.store == nil {
					return " · CPU restriction coverage unavailable"
				}
				remaining--
				rows, err := h.store.FleetHistory(ctx, j.key.server, j.start, j.end, 500)
				if err != nil {
					return " · CPU restriction coverage unavailable"
				}
				return restrictionOverlap(j, rows)
			})
			return
		}
		f.Before = p.NextBefore
	}
	input.evidence[gap] = "More than 8192 retained events in 30 days. Workload comparisons withheld."
}

type workloadKey struct{ repo, workflow, revision, leg, matrix, group, server, profile, version string }
type workloadRun struct {
	key        workloadKey
	id, run    string
	attempt    int64
	success    bool
	start, end time.Time
	values     map[string]float64
}

func workloadEvidence(events []observations.Event) (workloadRun, bool) {
	var j workloadRun
	k := &j.key
	var request, runner string
	times := map[string]time.Time{}
	counts := map[string]int{}
	merge := func(dst *string, value string) bool {
		if value == "" {
			return true
		}
		if *dst != "" && *dst != value {
			return false
		}
		*dst = value
		return true
	}
	sort.Slice(events, func(a, b int) bool { return events[a].OccurredAt.Before(events[b].OccurredAt) })
	for _, e := range events {
		if !merge(&k.workflow, e.Workflow) {
			return j, false
		}
		if e.Kind == "decision" {
			continue
		}
		k.repo, j.id = e.Repository, e.JobID
		if !merge(&k.revision, e.Revision) || !merge(&k.leg, e.LogicalJob) || !merge(&k.matrix, e.Matrix) || !merge(&k.group, e.Group) || !merge(&k.server, e.Server) || !merge(&k.profile, e.Profile) || !merge(&k.version, e.ProfileRevision) || !merge(&j.run, e.RunID) || !merge(&request, e.RequestID) || !merge(&runner, e.RunnerID) {
			return j, false
		}
		if e.Attempt != 0 {
			if j.attempt != 0 && e.Attempt != j.attempt {
				return j, false
			}
			j.attempt = e.Attempt
		}
		switch e.Kind {
		case "cancelled", "unserved", "superseded":
			return j, false
		case "completed":
			if e.Result != "success" && e.Result != "failure" {
				return j, false
			}
			j.success = e.Result == "success"
		}
		times[e.Kind] = e.OccurredAt
		counts[e.Kind]++
	}
	j.start, j.end = times["execution_started"], times["completed"]
	if k.workflow == "" || k.revision == "" || k.leg == "" || k.matrix == "" || k.group == "" || k.server == "" || k.profile == "" || k.version == "" || j.run == "" || j.attempt < 1 || counts["execution_started"] != 1 || counts["completed"] != 1 || !j.start.Before(j.end) {
		return j, false
	}
	j.values = map[string]float64{"Execution s": j.end.Sub(j.start).Seconds()}
	for name, pair := range map[string][2]string{"Queue s": {"queued", "execution_started"}, "Provisioning s": {"create_requested", "available"}} {
		a, b := pair[0], pair[1]
		if counts[a] == 1 && counts[b] == 1 && !times[b].Before(times[a]) {
			j.values[name] = times[b].Sub(times[a]).Seconds()
		}
	}
	// Each resource must independently cover the execution interval.
	for _, name := range []string{"CPU mCPU", "Memory MiB", "Disk MiB", "Temporary MiB"} {
		previous := j.start
		maxGap := j.end.Sub(j.start) / 10
		n := 0
		var peak int64
		for _, e := range events {
			if e.Sample == nil || e.OccurredAt.Before(j.start) || e.OccurredAt.After(j.end) {
				continue
			}
			v := e.Sample.CPUMillis
			switch name {
			case "Memory MiB":
				v = e.Sample.MemoryBytes
			case "Disk MiB":
				v = e.Sample.DiskBytes
			case "Temporary MiB":
				v = e.Sample.TempBytes
			}
			if v == nil {
				continue
			}
			if e.OccurredAt.Sub(previous) > maxGap {
				n = 0
				break
			}
			if n == 0 || e.OccurredAt.After(previous) {
				n++
			}
			previous = e.OccurredAt
			peak = max(peak, *v)
		}
		if n >= 10 && j.end.Sub(previous) <= maxGap {
			value := float64(peak)
			if name != "CPU mCPU" {
				value /= 1 << 20
			}
			j.values[name] = value
		}
	}
	return j, true
}

func workloadMedian(values []float64) float64 {
	sort.Float64s(values)
	n := len(values)
	return (values[(n-1)/2] + values[n/2]) / 2
}

func (c IncidentConfig) scoreWorkloads(now time.Time, events []observations.Event, out map[signal]bool, input evaluation, overlap ...func(workloadRun) string) {
	jobs := map[[2]string][]observations.Event{}
	for _, e := range events {
		if e.Synthetic || e.Confidence == "inferred" || e.Repository == "" || e.JobID == "" || e.OccurredAt.After(now) || now.Sub(e.OccurredAt) > 30*24*time.Hour {
			continue
		}
		id := [2]string{e.Repository, e.JobID}
		jobs[id] = append(jobs[id], e)
	}
	groups := map[workloadKey][]workloadRun{}
	across := map[workloadKey][]workloadRun{}
	for _, rows := range jobs {
		if j, ok := workloadEvidence(rows); ok {
			groups[j.key] = append(groups[j.key], j)
			if j.success && j.attempt == 1 {
				k := j.key
				k.server, k.profile, k.version = "", "", ""
				across[k] = append(across[k], j)
			}
		}
	}
	// A new placement can lack a local baseline. Retain the previous
	// uninterrupted placement as a separate, lower-confidence comparison.
	changed := map[workloadKey][]workloadRun{}
	for _, runs := range across {
		if len(runs) < 6 {
			continue
		}
		sort.Slice(runs, func(a, b int) bool { return runs[a].end.After(runs[b].end) })
		j := runs[0]
		prior := 1
		for prior < len(runs) && runs[prior].key == j.key {
			prior++
		}
		if prior >= len(runs) || !runs[prior].end.Before(j.start) {
			continue
		}
		for _, r := range runs[prior:] {
			if r.key != runs[prior].key {
				break
			}
			changed[j.key] = append(changed[j.key], r)
		}
	}
	for k, list := range groups {
		sort.Slice(list, func(a, b int) bool { return list[a].end.After(list[b].end) })
		if now.Sub(list[0].end) > 24*time.Hour || len(list) > 1 && list[0].end.Equal(list[1].end) {
			continue
		}
		j := list[0]
		emit := func(name string, value, floor float64, history []float64, placement string) {
			if len(history) < 5 {
				return
			}
			median := workloadMedian(history)
			p95 := history[int(math.Ceil(float64(len(history))*.95))-1]
			for i, x := range history {
				history[i] = math.Abs(x - median)
			}
			threshold := max(floor, median*float64(c.AnomalyPercent)/100, 4.4478*workloadMedian(history))
			confidence := "limited"
			if len(history) >= 10 {
				confidence = "moderate"
			}
			if len(history) >= 20 {
				confidence = "high"
			}
			if placement != "" {
				confidence = "limited"
			}
			key := signal{k.server, fmt.Sprintf("Workload anomaly · %s · %q/%q/%q/%q/%q · %q/%q/%q", name, k.repo, k.workflow, k.revision, k.leg, k.matrix, k.group, k.profile, k.version)}
			delta := value - median
			out[key] = math.Abs(delta) > threshold
			direction := "high"
			if delta < 0 {
				direction = "low"
			}
			if name == "Execution s" {
				direction = "slow"
				if delta < 0 {
					direction = "fast"
				}
			}
			input.measured[key] = j.end
			input.evidence[key] = fmt.Sprintf("Job %q · %s · %s %.2f · median %.2f · P95 %.2f · deviation %+.2f · limit ±%.2f · n=%d · %s confidence", j.id, j.end.UTC().Format(time.RFC3339), direction, value, median, p95, delta, threshold, len(history), confidence) + placement
			if out[key] && name == "Execution s" && len(overlap) > 0 {
				input.evidence[key] += overlap[0](j)
			}
		}
		if len(list) >= 30 {
			for _, name := range []string{"Failure %", "Retry %"} {
				rates := make([]float64, 6)
				for i, r := range list[:30] {
					if name == "Failure %" && !r.success || name == "Retry %" && r.attempt > 1 {
						rates[i/5] += 20
					}
				}
				emit(name, rates[0], 20, rates[1:], "")
			}
		}
		if !j.success || j.attempt != 1 {
			continue
		}
		for name, value := range j.values {
			var history []float64
			seen := map[string]bool{j.run: true}
			for _, r := range list[1:] {
				v, ok := r.values[name]
				if ok && r.success && r.attempt == 1 && r.end.Before(j.start) && !seen[r.run] {
					history = append(history, v)
					seen[r.run] = true
					if len(history) == 30 {
						break
					}
				}
			}
			floor := 64.
			switch name {
			case "Execution s", "Queue s", "Provisioning s":
				floor = 5
			case "CPU mCPU":
				floor = 100
			}
			placement := ""
			if prior := changed[k]; name == "Execution s" && len(history) < 5 && len(prior) >= 5 {
				old := prior[0].key
				placement = fmt.Sprintf(" · previous host/profile/revision %q/%q/%q", old.server, old.profile, old.version)
				history = nil
				for _, r := range prior {
					if !seen[r.run] {
						history = append(history, r.values[name])
						seen[r.run] = true
						if len(history) == 30 {
							break
						}
					}
				}
			}
			emit(name, value, floor, history, placement)
		}
	}
}

// Match only verified reporting intervals fully within the execution.
// Slice throttling can affect a sibling service instead of this workflow.
func restrictionOverlap(j workloadRun, rows []admission.FleetObservation) string {
	var intervals, limited, throttled int
	var end int64
	for _, row := range rows {
		if row.OS == nil || row.OS.Counters == nil {
			continue
		}
		c := row.OS.Counters
		r := c.Runtime
		if r == nil || r.Boot != c.Boot || r.Since < j.start.UnixMilli() || r.At > j.end.UnixMilli() || r.Since >= r.At || r.Since < end || r.Applied <= 0 || r.Applied > r.Ceiling {
			continue
		}
		intervals++
		end = r.At
		if r.Applied < r.Ceiling {
			limited++
		}
		if r.Throttled != nil && *r.Throttled > 0 {
			throttled++
		}
	}
	if intervals == 0 {
		return " · CPU restriction coverage unavailable"
	}
	return fmt.Sprintf(" · %d sampled runner intervals, %d reduced quota readings, %d with aggregate throttling. Coincidence alone cannot establish a cause.", intervals, limited, throttled)
}
