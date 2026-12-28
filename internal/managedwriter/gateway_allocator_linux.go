//go:build linux

package managedwriter

import (
	"encoding/hex"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
)

// One separately enrolled allocator reader. Its route surface is exactly the
// existing positively projected pair read, not the primary writer surface.
type gatewayAllocatorPin struct{ leaf, spki [32]byte }

func gatewayAllocatorRole(o Options, guardians map[[32]byte]GuardianStockReader, planners map[[32]byte]bool, primary [32]byte) (*gatewayAllocatorPin, error) {
	if o.GatewayAllocatorLeaf == "" && o.GatewayAllocatorSPKI == "" {
		return nil, nil
	}
	if !o.ReadOnly || o.DormantStock022SHA256 != managedgarm.StockGARM022AMD64SHA256 || o.SiteAssignments || o.AdditionalScopesFile != "" || o.SiteCollectorLeaf != "" || len(guardians) != 2 || len(planners) != 2 {
		return nil, managedgarm.ErrBoundary
	}
	parse := func(s string) ([32]byte, bool) {
		b, e := hex.DecodeString(s)
		if e != nil || len(b) != 32 || hex.EncodeToString(b) != s {
			return [32]byte{}, false
		}
		p := [32]byte(b)
		return p, p != ([32]byte{})
	}
	l, ok := parse(o.GatewayAllocatorLeaf)
	k, kok := parse(o.GatewayAllocatorSPKI)
	if !ok || !kok || l == primary || planners[l] || guardians[l].Leaf != "" || l == k {
		return nil, managedgarm.ErrBoundary
	}
	return &gatewayAllocatorPin{leaf: l, spki: k}, nil
}
