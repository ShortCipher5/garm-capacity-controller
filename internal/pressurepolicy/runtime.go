package pressurepolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// RuntimeReport covers only the dedicated runner subtree. It is carried by
// the existing signed metrics channel, never accepted as mutation authority.
type RuntimeReport struct {
	ServiceSet string     `json:"service_set_sha256,omitempty"`
	Prior      []int64    `json:"prior_millis,omitempty"`
	Floor      int64      `json:"floor_millis,omitempty"`
	Shares     []int64    `json:"shares_millis,omitempty"`
	Usage      []int64    `json:"usage_millis,omitempty"`
	DIR        []DIRSlice `json:"dir_slices,omitempty"`
	Preferred  int64      `json:"preferred_bp,omitempty"`
	Window     int64      `json:"window_minutes,omitempty"`
	Limit      int64      `json:"limit_bp,omitempty"`
	Average    *int64     `json:"average_bp,omitempty"`

	Since   int64 `json:"since_ms,omitempty"`
	Limited bool  `json:"hold_admission,omitempty"`

	Policy    string `json:"policy_sha256"`
	Boot      string `json:"boot_sha256"`
	Boundary  uint64 `json:"boundary_inode"`
	At        int64  `json:"at_ms"`
	Applied   int64  `json:"applied_millis"`
	Ceiling   int64  `json:"ceiling_millis"`
	Managed   *int64 `json:"managed_millis,omitempty"`
	Other     *int64 `json:"other_millis,omitempty"`
	Throttled *int64 `json:"throttled_us,omitempty"`
	Reason    string `json:"reason"`
}
type Breakdown struct {
	Executing int64 `json:"executing_bp"`
	System    int64 `json:"system_bp"`
	Wait      int64 `json:"iowait_bp"`
	Steal     int64 `json:"steal_bp"`
}

func split(a, b Counter) *Breakdown {
	var delta [8]int64
	var total int64
	for i, n := range b.Ticks {
		delta[i] = int64(n - a.Ticks[i])
		total += delta[i]
	}
	if total <= 0 {
		return nil
	}
	return &Breakdown{(total - delta[3] - delta[4] - delta[7]) * 10000 / total, (delta[2] + delta[5] + delta[6]) * 10000 / total, delta[4] * 10000 / total, delta[7] * 10000 / total}
}
func (p FairUse) Digest() string {
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Active is false for both monitoring modes, including heavy limits and placement.
func (p *FairUse) Active() bool {
	return p != nil && p.Mode != "observe" && p.Mode != "warn"
}

func (p FairUse) ApplyMode(r FairStatus) FairStatus {
	switch p.Mode {
	case "observe", "warn":
		r.Warning = p.Mode == "warn" && (r.Warning || r.Held)
		r.Held = false
	}
	return r
}
func (p FairUse) Evaluate(now time.Time, points []Counter) FairStatus {
	r := p.EvaluateLimits(now, points)
	if len(points) > 0 {
		last := points[len(points)-1]
		if v := last.Runtime; v != nil && (len(v.DIR) == 0 && len(v.ServiceSet) == 64 && len(v.Shares) == 0 && len(v.Usage) == 0 && len(v.Prior) == 0 && v.Floor == 0 || v.ValidShares()) && v.Boot == last.Boot && v.At > 0 && v.At <= now.UnixMilli() && now.UnixMilli()-v.At <= 90000 && v.Boundary != 0 && v.Applied >= 10 && v.Applied <= v.Ceiling && v.Ceiling <= 4096000 {
			r.Runtime = v
		}
	}
	if p.Mode == "enforce" && (r.Runtime == nil || r.Runtime.Policy != p.Digest()) {
		r.Held = true
		r.Reason = "Waiting for fresh runner CPU readback matching the approved policy"
	}
	if p.Mode == "enforce" && r.Runtime != nil && r.Runtime.Policy == p.Digest() && r.Runtime.Limited {
		r.Held = true
		r.Reason = "Runner boundary at protective floor. " + r.Runtime.Reason
	}
	return p.ApplyMode(r)
}
