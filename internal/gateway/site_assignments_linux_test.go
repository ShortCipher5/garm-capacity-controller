//go:build linux

package gateway

import (
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestInstalledSiteAssignmentJoinRequiresWholeManagedRoster(t *testing.T) {
	owner := admission.Tier1OwnerIdentityPin{Host: "site", DomainID: "domain", PolicyDigest: "policy", DomainBindingSequence: 3}
	domain := admission.BrokerProfileDomain{Host: "site", DomainID: "domain", PolicyDigest: "policy", Sequence: 3}
	scopes := []admission.Tier1ScopePin{
		{RepositoryID: "repo-b", PoolID: "pool-b", Host: "site", GroupID: "group", Authority: admission.StockProviderAuthority{ProviderName: "provider", PoolID: "pool-b"}},
		{RepositoryID: "repo-a", PoolID: "pool-a", Host: "site", GroupID: "group", Authority: admission.StockProviderAuthority{ProviderName: "provider", PoolID: "pool-a"}},
	}
	profiles := map[string]admission.BrokerPoolProfile{}
	for n, scope := range scopes {
		profiles[scope.PoolID] = admission.BrokerPoolProfile{
			Sequence: int64(n + 1), Repository: scope.RepositoryID, SourceIdentity: "source",
			PoolFingerprint: scope.PoolID + "-identity", Authority: scope.Authority,
			Domains: []admission.BrokerProfileDomain{domain},
		}
	}
	valid := []ManagedAssignment{
		{Pool: "pool-b", Provider: "provider", OwnerKind: "repository", Owner: "repo-b", OwnershipFingerprint: "pool-b-identity"},
		{Pool: "pool-a", Provider: "provider", OwnerKind: "repository", Owner: "repo-a", OwnershipFingerprint: "pool-a-identity"},
	}
	rows, err := matchSiteAssignments(owner, scopes, profiles, ManagedAssignments{Source: "source", Pools: valid})
	if err != nil || len(rows) != 2 || rows[0].Pool != "pool-a" || rows[1].Repository != "repo-b" {
		t.Fatalf("complete roster not returned in canonical order: %v %v", rows, err)
	}
	changes := map[string]func(*ManagedAssignments){
		"partial":      func(o *ManagedAssignments) { o.Pools = o.Pools[:1] },
		"extra":        func(o *ManagedAssignments) { o.Pools = append(o.Pools, ManagedAssignment{Pool: "foreign"}) },
		"duplicate":    func(o *ManagedAssignments) { o.Pools[1] = o.Pools[0] },
		"wrong owner":  func(o *ManagedAssignments) { o.Pools[0].Owner = "foreign" },
		"wrong route":  func(o *ManagedAssignments) { o.Pools[0].Provider = "different" },
		"changed pool": func(o *ManagedAssignments) { o.Pools[0].OwnershipFingerprint = "new" },
		"wrong source": func(o *ManagedAssignments) { o.Source = "foreign" },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			input := ManagedAssignments{Source: "source", Pools: append([]ManagedAssignment(nil), valid...)}
			change(&input)
			if rows, err := matchSiteAssignments(owner, scopes, profiles, input); err == nil || rows != nil {
				t.Fatalf("incomplete or mismatched roster returned evidence: %v %v", rows, err)
			}
		})
	}
}
