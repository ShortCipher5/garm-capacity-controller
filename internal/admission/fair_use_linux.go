package admission

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
)

type FairUse = pressurepolicy.FairUse
type FairStatus = pressurepolicy.FairStatus

// Resolve the current binding and its signed observations inside the same
// transaction as the policy and reservation. Never consult the browser or
// an out-of-transaction cache. Query by host and minute, bounded to 25h + gap.
func fairStatus(tx *sql.Tx, c Config, id string, now time.Time) FairStatus {
	p := c.Hosts[id].FairUse
	if p == nil {
		return FairStatus{}
	}
	missing := p.ApplyMode(FairStatus{Held: true, Reason: "Signed host history unavailable for this binding"})
	bindings, err := sqliteHostBindings(tx, c)
	if err != nil || bindings[id].Sequence <= 0 {
		return missing
	}
	var minutes int64
	for _, w := range p.Windows {
		minutes = max(minutes, w.Minutes)
	}
	history := max(time.Duration(minutes)*time.Minute+time.Duration(p.Stabilize)*time.Second, time.Duration(p.Burst)*time.Second)
	since := now.Add(-history - 2*pressurepolicy.MaxCounterGap)
	rows, err := tx.Query(`SELECT observed_ms,payload FROM fleet_observations WHERE host=? AND minute>=? ORDER BY minute LIMIT 1510`, id, since.Unix()/60)
	if err != nil {
		return missing
	}
	defer rows.Close()
	var points []pressurepolicy.Counter
	for rows.Next() {
		var at int64
		var raw []byte
		var o FleetObservation
		if rows.Scan(&at, &raw) != nil || json.Unmarshal(raw, &o) != nil || o.ObservedAt.UnixMilli() != at || !o.valid() || at > now.UnixMilli() {
			return missing
		}
		m := o.OS
		if m == nil || m.Counters == nil || o.OSBindingSequence != bindings[id].Sequence {
			points = nil
			continue
		}
		sample := m.Counters
		points = append(points, pressurepolicy.Counter{Uptime: sample.Uptime, At: sample.At, Boot: sample.Boot, Online: sample.Online, Ticks: sample.Ticks, Instant: m.CPUNonIdleBP, Execution: sample.Execution, Runtime: sample.Runtime, Memory: m.AvailableRAMKiB, Storage: m.AvailableRootKiB, Inodes: sample.Inodes})
	}
	if rows.Err() != nil {
		return missing
	}
	return p.Evaluate(now, points)
}
func fairStatuses(tx *sql.Tx, c Config, now time.Time) map[string]FairStatus {
	var out map[string]FairStatus
	for id, h := range c.Hosts {
		if h.FairUse != nil {
			if out == nil {
				out = map[string]FairStatus{}
			}
			out[id] = fairStatus(tx, c, id, now)
		}
	}
	return out
}
