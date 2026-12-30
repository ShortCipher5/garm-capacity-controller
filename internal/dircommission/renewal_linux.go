package dircommission

import "encoding/json"

type InitialHostCommission struct {
	Scope        Scope  `json:"scope"`
	BootID       string `json:"boot_id"`
	ServerSPKI   string `json:"commission_server_spki"`
	ObserverLeaf string `json:"observer_leaf"`
}

// HostCommissionRenewal is a single, independently approved successor of the
// first commissioning record. Generation refers to the writer, never a birth.
type HostCommissionRenewal struct {
	PlanSHA256 string                `json:"plan_sha256"`
	Lineage    string                `json:"lineage_id"`
	Generation uint64                `json:"writer_generation"`
	WriterLeaf string                `json:"writer_leaf"`
	Previous   InitialHostCommission `json:"previous"`
	Next       InitialHostCommission `json:"next"`
}

func (r HostCommissionRenewal) Digest() string       { return r.review(false) }
func (r HostCommissionRenewal) RebootDigest() string { return r.review(true) }
func (r HostCommissionRenewal) review(reboot bool) string {
	if !digest(r.PlanSHA256) || !digest(r.Lineage) || r.Generation != 2 || !digest(r.WriterLeaf) {
		return ""
	}
	roles := map[string]int{r.WriterLeaf: 4}
	for _, c := range []InitialHostCommission{r.Previous, r.Next} {
		if !c.Scope.Valid() || !digest(c.ServerSPKI) || c.ServerSPKI == c.Scope.NativeServerKey || !uuid(c.BootID) {
			return ""
		}
		for i, leaf := range []string{c.Scope.BirthClientLeaf, c.Scope.OwnerClientLeaf, c.Scope.OwnerServerLeaf, c.ObserverLeaf} {
			if other, exists := roles[leaf]; !digest(leaf) || exists && other != i {
				return ""
			}
			roles[leaf] = i
		}
	}
	domain := "dir-host-commission-renewal/v1\x00"
	allowed := r.Previous
	if reboot {
		// Match the paired writer's reboot requirement even when a host
		// independently validates the review before ledger application.
		if allowed.BootID == r.Next.BootID || allowed.ObserverLeaf == r.Next.ObserverLeaf ||
			allowed.Scope.BirthClientLeaf == r.Next.Scope.BirthClientLeaf ||
			allowed.Scope.OwnerClientLeaf == r.Next.Scope.OwnerClientLeaf ||
			allowed.Scope.OwnerServerLeaf == r.Next.Scope.OwnerServerLeaf {
			return ""
		}
		domain = "dir-host-commission-reboot/v1\x00"
		allowed.BootID = r.Next.BootID
	}
	allowed.ObserverLeaf = r.Next.ObserverLeaf
	allowed.Scope.BirthClientLeaf = r.Next.Scope.BirthClientLeaf
	allowed.Scope.OwnerClientLeaf = r.Next.Scope.OwnerClientLeaf
	allowed.Scope.OwnerServerLeaf = r.Next.Scope.OwnerServerLeaf
	if allowed != r.Next {
		return ""
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	return hash(append([]byte(domain), raw...))
}
