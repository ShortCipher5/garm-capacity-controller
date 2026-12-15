package pressurepolicy

import (
	"math"
	"time"
)

// CPUWindow is a full-host allowance. 5000 basis points for 180 minutes
// permits 90 full-host minutes, independent of polling frequency.
type CPUWindow struct {
	Minutes int64 `json:"minutes"`
	Limit   int64 `json:"limit_bp"`
}
type FairUse struct {
	Shared     bool   `json:"prefer_dedicated,omitempty"`
	Mode       string `json:"mode,omitempty"`
	Accounting string `json:"accounting,omitempty"`
	HeavyCPU   int64  `json:"heavy_cpu_millis,omitempty"`
	HeavyMax   int64  `json:"heavy_max,omitempty"`
	Recovery   int64  `json:"recovery_bp,omitempty"`

	Windows   []CPUWindow `json:"windows"`
	Capacity  int64       `json:"quota_millis,omitempty"`
	Instant   int64       `json:"instant_bp,omitempty"`
	Preferred int64       `json:"preferred_bp,omitempty"`
	Burst     int64       `json:"burst_seconds,omitempty"`
	Reserve   int64       `json:"reserve_bp,omitempty"`
	Warning   int64       `json:"warning_bp,omitempty"`
	Stabilize int64       `json:"stabilize_seconds,omitempty"`
	Memory    int64       `json:"minimum_memory_mib,omitempty"`
	Storage   int64       `json:"minimum_root_mib,omitempty"`
	Inodes    int64       `json:"minimum_root_inodes,omitempty"`
}

func (p FairUse) Valid() bool {
	switch p.Mode {
	case "", "observe", "warn", "restrict", "redirect", "enforce":
	default:
		return false
	}
	if p.Accounting != "" && p.Accounting != "executing" && p.Accounting != "non_idle" || p.HeavyCPU < 0 || p.HeavyCPU > 4096000 || p.HeavyMax < 0 || p.HeavyMax > 1000000 || (p.HeavyCPU == 0) != (p.HeavyMax == 0) || p.Recovery < 0 || p.Recovery >= 10000-p.Reserve || p.Recovery > 0 && p.Stabilize == 0 {
		return false
	}
	if len(p.Windows) < 1 || len(p.Windows) > 8 || p.Capacity < 0 || p.Capacity > 4096000 || p.Instant < 0 || p.Instant > 10000 || p.Preferred < 0 || p.Preferred > 10000 || p.Instant > 0 && p.Preferred > p.Instant || p.Burst < 0 || p.Burst > 3600 || p.Preferred == 0 && p.Burst != 0 || p.Reserve < 0 || p.Reserve >= 10000 || p.Warning < 0 || p.Warning >= 10000 || p.Stabilize < 0 || p.Stabilize > 3600 || p.Memory < 0 || p.Memory > 1<<40 || p.Storage < 0 || p.Storage > 1<<40 || p.Inodes < 0 || p.Inodes > 1<<52 {
		return false
	}
	seen := map[int64]bool{}
	for _, w := range p.Windows {
		if w.Minutes < 5 || w.Minutes > 1440 || w.Limit < 1 || w.Limit > 10000 || seen[w.Minutes] {
			return false
		}
		seen[w.Minutes] = true
	}
	return true
}

type Counter struct {
	Uptime                           int64
	Execution                        *uint64
	Runtime                          *RuntimeReport
	At                               int64
	Boot                             string
	Online                           int64
	Ticks                            [8]uint64
	Instant, Memory, Storage, Inodes *uint64
}
type WindowUse struct {
	CPUWindow
	Average    float64  `json:"average_bp"`
	Remaining  float64  `json:"remaining_seconds"`
	Exhaustion *float64 `json:"exhaustion_seconds,omitempty"`
	Recovery   *float64 `json:"recovery_seconds,omitempty"`
}
type FairStatus struct {
	Runtime   *RuntimeReport `json:"runtime,omitempty"`
	Breakdown *Breakdown     `json:"breakdown,omitempty"`
	Binding   int64          `json:"binding_minutes,omitempty"`

	Held    bool        `json:"held"`
	Warning bool        `json:"warning"`
	Reason  string      `json:"reason"`
	At      int64       `json:"observed_ms,omitempty"`
	Current int64       `json:"current_bp,omitempty"`
	Windows []WindowUse `json:"windows,omitempty"`
}

const MaxCounterGap = 150 * time.Second

type interval struct{ from, to, bp int64 }

func counterInterval(a, b Counter, quota int64, executing bool) (interval, bool) {
	if a.At <= 0 || b.At <= a.At || b.At-a.At > MaxCounterGap.Milliseconds() || a.Boot == "" || a.Boot != b.Boot || a.Online != b.Online || b.Online < 1 || b.Online > 4096 {
		return interval{}, false
	}
	if a.Uptime > 0 || b.Uptime > 0 {
		if a.Uptime <= 0 || b.Uptime <= a.Uptime || math.Abs(float64((b.At-a.At)-(b.Uptime-a.Uptime))) > 2000 {
			return interval{}, false
		}
	}
	var total int64
	for i, v := range b.Ticks {
		if v < a.Ticks[i] || v-a.Ticks[i] > 1<<32 {
			return interval{}, false
		}
		total += int64(v - a.Ticks[i])
	}
	if total == 0 || total > 100000000 {
		return interval{}, false
	}
	idle := int64(b.Ticks[3] - a.Ticks[3])
	if executing {
		idle += int64(b.Ticks[4]-a.Ticks[4]) + int64(b.Ticks[7]-a.Ticks[7])
	}
	effective := b.Online * 1000
	if quota > 0 {
		effective = min(effective, quota)
	}
	// Round upward to the next basis point. A single division avoids
	// truncating each CPU or adding guest time already present in user.
	n, d := (total-idle)*10000*b.Online*1000, total*effective
	return interval{a.At, b.At, (n + d - 1) / d}, true
}

// Integrate the clipped portion of each disjoint counter interval. Within
// an interval only its mean is known. Extrapolations use that same model.
func usage(xs []interval, end int64, w CPUWindow) WindowUse {
	span := w.Minutes * 60000
	start := end - span
	limit := span * w.Limit
	used := usageAt(xs, end, w)
	out := WindowUse{CPUWindow: w, Average: float64(used) / float64(span), Remaining: float64(limit-used) / 1e7}
	// Estimate first crossing while older work rolls out. Do not assume
	// future idleness for an admission decision.
	rate := xs[len(xs)-1].bp
	var elapsed int64
	for _, x := range xs {
		ms := max(0, x.to-max(start, x.from))
		if ms == 0 {
			continue
		}
		slope := rate - x.bp
		if slope > 0 && used < limit && used+ms*slope >= limit || slope < 0 && used >= limit && used+ms*slope < limit {
			secs := (float64(elapsed) + float64(limit-used)/float64(slope)) / 1000
			if slope > 0 {
				out.Exhaustion = &secs
			} else {
				out.Recovery = &secs
			}
			break
		}
		used += ms * slope
		elapsed += ms
	}
	return out
}
func (p FairUse) EvaluateLimits(now time.Time, points []Counter) FairStatus {
	result := FairStatus{}
	hold := func(reason string) FairStatus { result.Held = true; result.Reason = reason; return result }
	if !p.Valid() || len(points) < 2 {
		return hold("Waiting for signed CPU counters")
	}
	last := points[len(points)-1]
	result.At = last.At
	if last.At > now.UnixMilli() || now.UnixMilli()-last.At > MaxCounterGap.Milliseconds() {
		return hold("Host measurements are stale or ahead of the writer clock")
	}
	var xs []interval
	for i := 1; i < len(points); i++ {
		a, b := points[i-1], points[i]
		if b.At <= a.At {
			return hold("CPU timestamps are not strictly increasing")
		}
		x, ok := counterInterval(a, b, p.Capacity, p.Accounting == "executing")
		if !ok {
			xs = nil
			continue
		}
		xs = append(xs, x)
	}
	if len(xs) == 0 {
		return hold("CPU counter gap or host restart")
	}
	result.Current = xs[len(xs)-1].bp
	result.Breakdown = split(points[len(points)-2], last)
	var duration int64
	for _, w := range p.Windows {
		duration = max(duration, w.Minutes*60000)
	}
	stable := p.Stabilize * 1000
	if last.At-xs[0].from < max(duration+stable, p.Burst*1000) {
		return hold("Collecting a continuous CPU window after enrollment or a gap")
	}
	for _, w := range p.Windows {
		u := usage(xs, last.At, w)
		result.Windows = append(result.Windows, u)
		if p.Warning > 0 && u.Average >= float64(w.Limit*p.Warning)/10000 {
			result.Warning = true
		}
	}
	for _, w := range result.Windows {
		if w.Remaining <= 0 {
			result.Binding = w.Minutes
			return hold("Rolling CPU allowance exhausted")
		}
		if w.Average >= float64(w.Limit*(10000-p.Reserve))/10000 {
			result.Binding = w.Minutes
			return hold("Rolling CPU safety margin reached")
		}
	}
	// Require a complete stabilization period below limits. A sliding sum
	// is piecewise linear with breakpoints at either edge of each interval.
	if stable > 0 {
		threshold := 10000 - p.Reserve
		if p.Recovery > 0 {
			threshold = p.Recovery
		}
		for _, w := range p.Windows {
			if max(usageAt(xs, last.At, w), usageAt(xs, last.At-stable, w)) >= w.Limit*w.Minutes*6*threshold {
				result.Binding = w.Minutes
				return hold("Waiting for CPU utilization to stabilize")
			}
			for _, x := range xs {
				for _, at := range []int64{x.from, x.from + w.Minutes*60000} {
					if at >= last.At-stable && at < last.At && usageAt(xs, at, w) >= w.Limit*w.Minutes*6*threshold {
						result.Binding = w.Minutes
						return hold("Waiting for CPU utilization to stabilize")
					}
				}
			}
		}
	}
	if p.Instant > 0 {
		if p.Accounting == "executing" {
			last.Instant = last.Execution
		}
		if last.Instant == nil {
			return hold("Current CPU measurement unavailable")
		}
		current := float64(*last.Instant)
		if p.Capacity > 0 {
			current *= math.Max(1, float64(last.Online*1000)/float64(p.Capacity))
		}
		if current >= float64(p.Instant) {
			return hold("Instantaneous CPU limit reached")
		}
	}
	if p.Preferred > 0 {
		var ms int64
		for i := len(xs) - 1; i >= 0 && xs[i].bp >= p.Preferred; i-- {
			ms += xs[i].to - xs[i].from
		}
		if ms > 0 {
			result.Warning = true
			if ms >= p.Burst*1000 {
				return hold("Preferred CPU target exceeded beyond the burst allowance")
			}
		}
	}
	if p.Memory > 0 && (last.Memory == nil || *last.Memory < uint64(p.Memory)*1024) {
		return hold("Available memory below reserve or unknown")
	}
	if p.Storage > 0 && (last.Storage == nil || *last.Storage < uint64(p.Storage)*1024) {
		return hold("Root storage below reserve or unknown")
	}
	if p.Inodes > 0 && (last.Inodes == nil || *last.Inodes < uint64(p.Inodes)) {
		return hold("Root inodes below reserve or unknown")
	}
	result.Reason = "Within reviewed admission limits"
	if result.Warning {
		result.Reason = "Approaching CPU allowance or above preferred load"
	}
	return result
}
func usageAt(xs []interval, end int64, w CPUWindow) int64 {
	var total int64
	for _, x := range xs {
		total += max(0, min(end, x.to)-max(end-w.Minutes*60000, x.from)) * x.bp
	}
	return total
}
