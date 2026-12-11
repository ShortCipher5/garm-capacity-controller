//go:build linux

package admission

import (
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
)

func TestLanePeersAreScopedToOriginalPoolOnSharedHost(t *testing.T) {
	const host = "shared-host"
	const poolA, poolB = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	birthA, birthB := strings.Repeat("1", 64), strings.Repeat("2", 64)
	ownerA, ownerB := strings.Repeat("3", 64), strings.Repeat("4", 64)
	spec := Tier1ActivationSpec{BirthScopes: []Tier1BirthScope{
		{Scope: dircommission.Scope{Host: host, PoolID: poolA}, BirthClientLeaf: birthA},
		{Scope: dircommission.Scope{Host: host, PoolID: poolB}, BirthClientLeaf: birthB},
	}}
	check := func(promoted bool) {
		t.Helper()
		for _, c := range []struct {
			pool, peer string
			allowed    bool
		}{
			{poolA, birthA, true}, {poolB, birthB, true}, {poolB, birthA, false}, {poolA, birthB, false},
			{poolA, ownerA, promoted}, {poolB, ownerB, promoted}, {poolA, ownerB, false}, {poolB, ownerA, false},
		} {
			if spec.AuthorizesLanePeer(host, c.pool, c.peer) != c.allowed || spec.AuthorizesLanePeer("elsewhere", c.pool, c.peer) {
				t.Fatalf("wrong lane authorization for %s/%s after promotion=%t", c.pool, c.peer, promoted)
			}
		}
	}
	check(false)
	spec.Scopes = []Tier1ScopePin{{Host: host, PoolID: poolA}, {Host: host, PoolID: poolB}}
	spec.Owners = []Tier1OwnerIdentityPin{{Host: host, PoolID: poolB, OwnerClientLeaf: ownerB}, {Host: host, PoolID: poolA, OwnerClientLeaf: ownerA}}
	check(true)
}
