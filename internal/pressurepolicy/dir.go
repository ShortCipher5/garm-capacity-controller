package pressurepolicy

import (
	"encoding/json"
	"regexp"
	"slices"
)

// DIRSlice binds a durable host boundary, never a reusable transient scope.
type DIRSlice struct {
	Name  string   `json:"name"`
	Inode uint64   `json:"inode"`
	Pools []string `json:"pools"`
}

var dirName = regexp.MustCompile(`^garm[a-z0-9]{1,48}\.slice$`)
var poolID = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

func ValidDIR(pins []DIRSlice, first uint64) bool {
	if len(pins) == 0 || len(pins) > 64 || first != pins[0].Inode {
		return false
	}
	seen := map[uint64]bool{}
	count := 0
	for i, s := range pins {
		if !dirName.MatchString(s.Name) || s.Name == "garmrunners.slice" || s.Inode == 0 || seen[s.Inode] || i > 0 && s.Name <= pins[i-1].Name || len(s.Pools) == 0 {
			return false
		}
		seen[s.Inode] = true
		for j, p := range s.Pools {
			count++
			if count > 128 || !poolID.MatchString(p) || p == "00000000-0000-0000-0000-000000000000" || j > 0 && p <= s.Pools[j-1] {
				return false
			}
		}
	}
	// Reserve space for counters, identity and signature in the existing
	// 4096-byte signed metrics envelope. Never truncate an enrollment.
	raw, err := json.Marshal(pins)
	return err == nil && len(raw) <= 1536
}

func (r *RuntimeReport) CoversDIR(pool, name string) bool {
	if r == nil || !ValidDIR(r.DIR, r.Boundary) || r.Applied < 10*int64(len(r.DIR)) {
		return false
	}
	for _, s := range r.DIR {
		if (name == "" || s.Name == name) && slices.Contains(s.Pools, pool) {
			return true
		}
	}
	return false
}

// AllowsPool applies a signed DIR allowlist to each new charge independently,
// including a second grant on the same server. Non-DIR service boundaries
// have no pool list. Guarded DIR additionally requires positive CoversDIR.
func (p *FairUse) AllowsPool(status FairStatus, pool string) bool {
	if status.Held {
		return false
	}
	if p == nil || p.Mode != "enforce" {
		return true
	}
	r := status.Runtime
	return r != nil && r.Policy == p.Digest() && !r.Limited && (len(r.DIR) == 0 || r.CoversDIR(pool, ""))
}
