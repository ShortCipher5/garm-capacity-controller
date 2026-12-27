package pressurepolicy

import (
	"encoding/json"
	"regexp"
	"slices"
)

// DIRSlice binds a durable host boundary, never a reusable transient scope.
type DIRSlice struct {
	Weight int64    `json:"weight,omitempty"`
	Name   string   `json:"name"`
	Inode  uint64   `json:"inode"`
	Pools  []string `json:"pools"`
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
		if s.Weight < 0 || s.Weight > 1000 || (s.Weight == 0) != (pins[0].Weight == 0) || !dirName.MatchString(s.Name) || s.Name == "garmrunners.slice" || s.Inode == 0 || seen[s.Inode] || i > 0 && s.Name <= pins[i-1].Name || len(s.Pools) == 0 {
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
	if r == nil || !r.ValidShares() {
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

// ValidShares also accepts legacy equal-split reports, never an absent
// vector for an approved demand-aware layout.
func (r *RuntimeReport) ValidShares() bool {
	if !ValidDIR(r.DIR, r.Boundary) || r.Applied < 10*int64(len(r.DIR)) || r.Applied > r.Ceiling || r.Ceiling > 4096000 {
		return false
	}
	if r.DIR[0].Weight == 0 {
		return len(r.Shares) == 0 && len(r.Usage) == 0 && len(r.Prior) == 0 && r.Floor == 0
	}
	if r.Floor < 10*int64(len(r.DIR)) || r.Floor > r.Applied || len(r.Prior) != len(r.Usage) || len(r.Shares) != len(r.DIR) || len(r.Usage) != 0 && len(r.Usage) != len(r.DIR) {
		return false
	}
	var sum, prior int64
	for i, v := range r.Shares {
		floor := (r.Floor + int64(len(r.DIR)-i-1)) / int64(len(r.DIR))
		if len(r.Prior) > 0 {
			if r.Prior[i] < 10 || r.Prior[i] > r.Ceiling {
				return false
			}
			prior += r.Prior[i]
		}
		if v < floor || v > r.Applied {
			return false
		}
		sum += v
	}
	for _, v := range r.Usage {
		if v < 0 || v > 4096100 {
			return false
		}
	}
	return sum == r.Applied && prior <= r.Ceiling
}
