package managedprojection

import (
	"bytes"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"regexp"
)

var guardianState = regexp.MustCompile(`^[a-z_]{1,32}$`)
var guardianName = regexp.MustCompile(`^[a-zA-Z0-9-]{1,63}$`)

// GuardianInstances binds repository indirectly: stock v0.2.2 Instance rows
// have no repo field, so the caller brackets this list with exact pool facts.
// Never serialize sibling rows, raw provider IDs, jobs, or settings.
func GuardianInstances(raw []byte, pin PoolPin) ([]byte, error) {
	bad := managedgarm.ErrBoundary
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || len(raw) > 4<<20 || raw[0] != '[' {
		return nil, bad
	}
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || len(rows) > 10000 {
		return nil, bad
	}
	out := []map[string]any{}
	ids, names, agents := map[string]bool{}, map[string]bool{}, map[uint64]bool{}
	for _, row := range rows {
		var m map[string]json.RawMessage
		if !singleObject(row) || json.Unmarshal(row, &m) != nil {
			return nil, bad
		}
		var pool, provider string
		if p, exists := m["pool_id"]; exists && json.Unmarshal(p, &pool) != nil {
			return nil, bad
		}
		if json.Unmarshal(m["provider_name"], &provider) != nil || provider == "" {
			return nil, bad
		}
		if pool != pin.Pool {
			if !stockID(pool) && provider == pin.Provider {
				return nil, bad
			}
			continue
		}
		if provider != pin.Provider {
			return nil, bad
		}
		var id, name, status, runner string
		if json.Unmarshal(m["id"], &id) != nil || !stockID(id) || json.Unmarshal(m["name"], &name) != nil || !guardianName.MatchString(name) ||
			json.Unmarshal(m["status"], &status) != nil || !guardianState.MatchString(status) || json.Unmarshal(m["runner_status"], &runner) != nil || !guardianState.MatchString(runner) {
			return nil, bad
		}
		if ids[id] || names[name] {
			return nil, bad
		}
		ids[id], names[name] = true, true
		v := map[string]any{"id": id, "name": name, "status": status, "runner_status": runner, "pool_id": pool, "provider_name": provider}
		if p, ok := m["provider_id"]; ok {
			var s string
			if json.Unmarshal(p, &s) != nil {
				return nil, bad
			}
			if s != "" {
				v["provider_id"] = "assigned"
			}
		}
		for _, k := range []string{"agent_id", "scale_set_id"} {
			if field, ok := m[k]; ok {
				var n uint64
				if json.Unmarshal(field, &n) != nil {
					return nil, bad
				}
				if k == "agent_id" {
					// The pinned stock version uses omitempty for an unassigned agent:
					// no ID is not positive proof and must remain absent on the wire.
					if n == 0 || n > (1<<63)-1 || agents[n] {
						return nil, bad
					}
					agents[n] = true
				}
				v[k] = n
			}
		}
		out = append(out, v)
	}
	return json.Marshal(out)
}
