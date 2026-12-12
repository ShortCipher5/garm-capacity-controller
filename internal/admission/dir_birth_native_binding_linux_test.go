//go:build linux

package admission

import (
	"fmt"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
)

func TestProspectiveSiblingRootsRequireUniqueNativeAndSamePhysicalSite(t *testing.T) {
	hash := func(label string) string { return evidenceDigest([]byte(label)) }
	id := func(i int) string { return fmt.Sprintf("%08x-1111-4111-8111-111111111111", i) }
	lineage := hash("ledger")
	makeRoute := func(n int) Tier1BirthScope {
		salt := fmt.Sprint(n)
		sc := dircommission.Scope{Controller: "controller", Host: "one", GroupID: id(1), RepositoryID: id(n + 10), RepositoryNumericID: int64(n), PoolID: id(n + 20), HostIdentitySHA256: hash("same-site"), OnboardingSHA256: hash("same-onboarding"), DomainID: hash("domain" + salt), PolicyDigest: hash("policy" + salt), NativeServerKey: hash("native-key" + salt), OwnerIncarnation: hash("owner-epoch" + salt), OwnerScopeSHA256: hash("owner-scope" + salt), OwnerClientLeaf: hash("owner-client" + salt), OwnerServerLeaf: hash("owner-server" + salt), RequestKey: hash("original" + salt), BirthClientLeaf: hash("birth" + salt)}
		b := Tier1BirthScope{Scope: sc, Authority: StockProviderAuthority{Controller: sc.Controller, PoolID: sc.PoolID, ProviderName: "stock", ClientFingerprint: hash("stock" + salt)}, Execution: ExecutionImage{Controller: sc.Controller}, Resources: Resources{CPU: 1000, RAM: 1024, Disk: 1024, Runners: 1}, SizeProfile: "small", BirthClientLeaf: sc.BirthClientLeaf, CommissionerSPKI: hash("commissioner" + salt), BootID: id(30), PoolFingerprint: hash("pool" + salt), SourceIdentity: hash("source")}
		b.ReceiptSHA256 = b.digest(lineage)
		return b
	}
	a, b := makeRoute(1), makeRoute(2)
	check := func(copy Tier1BirthScope) error {
		copy.ReceiptSHA256 = copy.digest(lineage)
		return validateBirthRoles(Tier1ActivationSpec{LineageID: lineage, ControllerID: a.Scope.Controller, BirthScopes: []Tier1BirthScope{a, copy}}, map[string]string{}, map[string]bool{}, map[string]bool{})
	}
	if err := check(b); err != nil {
		t.Fatal(err)
	}
	for name, substitute := range map[string]func(*Tier1BirthScope){
		"physical alias": func(x *Tier1BirthScope) { x.Scope.HostIdentitySHA256 = hash("another machine") },
		"onboarding":     func(x *Tier1BirthScope) { x.Scope.OnboardingSHA256 = hash("unreviewed") },
		"boot":           func(x *Tier1BirthScope) { x.BootID = id(31) },
		"private daemon": func(x *Tier1BirthScope) { x.Scope.NativeServerKey = a.Scope.NativeServerKey },
		"domain":         func(x *Tier1BirthScope) { x.Scope.DomainID = a.Scope.DomainID },
		"owner epoch":    func(x *Tier1BirthScope) { x.Scope.OwnerIncarnation = a.Scope.OwnerIncarnation },
		"owner scope":    func(x *Tier1BirthScope) { x.Scope.OwnerScopeSHA256 = a.Scope.OwnerScopeSHA256 },
		"owner leaf":     func(x *Tier1BirthScope) { x.Scope.OwnerClientLeaf = a.Scope.OwnerClientLeaf },
		"cross purpose":  func(x *Tier1BirthScope) { x.Scope.OwnerServerLeaf = a.BirthClientLeaf },
		"stock leaf":     func(x *Tier1BirthScope) { x.Authority.ClientFingerprint = a.Authority.ClientFingerprint },
		"original":       func(x *Tier1BirthScope) { x.Scope.RequestKey = a.Scope.RequestKey },
	} {
		t.Run(name, func(t *testing.T) {
			copy := b
			substitute(&copy)
			if check(copy) == nil {
				t.Fatal("substituted sibling authority accepted")
			}
		})
	}
}
