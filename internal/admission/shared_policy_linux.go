package admission

import (
	"database/sql"
	"reflect"
)

// PendingBirthPool is accounting evidence from a commissioned first-birth
// recipe. It deliberately carries no native domain, grant authority or execution.
type PendingBirthPool struct {
	Host, Repository, Controller, SourceIdentity, PoolFingerprint, SizeProfile string
	Resources                                                                  Resources
}

func (store *SQLiteStore) pendingBirthPools(tx *sql.Tx) (map[string]PendingBirthPool, error) {
	return store.birthPoolsForState(tx, nil)
}

func (store *SQLiteStore) birthPoolsForState(tx *sql.Tx, state *BrokerGrantState) (map[string]PendingBirthPool, error) {
	if !store.ActiveTier1WriterBound() {
		return nil, nil
	}
	if store.writerAuthorityID == "" {
		var exists bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM tier1_active_activations WHERE id=1)").Scan(&exists); err != nil || !exists {
			return nil, err
		}
	}
	act, _, err := store.loadActiveTier1ActivationAndAuthorityTx(tx, false)
	if err != nil {
		return nil, err
	}
	var pending map[string]PendingBirthPool
	for _, b := range act.Spec.BirthScopes {
		sc := b.Scope
		// Detachment retains historical receipts. An unpromoted scope
		// has no native binding and a promoted one must not be routable.
		if act.Spec.IsPoolDetached(sc.PoolID) {
			continue
		}
		if _, ok := act.Spec.PendingBirthScope(sc.PoolID); !ok {
			if state != nil {
				binding, err := birthRouteHostBindingTx(tx, sc.PoolID, sc.Host)
				if err != nil {
					return nil, err
				}
				profile := state.PoolProfiles[sc.PoolID]
				if len(profile.Domains) != 1 {
					return nil, ErrBrokerGrant
				}
				d, found := state.NativeDomains[profile.Domains[0].Sequence]
				if !found || d.Spec.Host != sc.Host || d.Spec.HostBindingSequence != binding.Sequence || d.Spec.DomainID != sc.DomainID {
					return nil, ErrBrokerGrant
				}
				if state.PoolHostBindings == nil {
					state.PoolHostBindings = make(map[string]HostBinding)
					state.PoolNativeDomains = make(map[string]NativeDomainBinding)
				}
				state.PoolHostBindings[sc.PoolID] = binding
				state.PoolNativeDomains[sc.PoolID] = d
			}
			continue
		}
		if pending == nil {
			pending = make(map[string]PendingBirthPool)
		}
		pending[sc.PoolID] = PendingBirthPool{Host: sc.Host, Repository: sc.RepositoryID, Controller: sc.Controller, SourceIdentity: b.SourceIdentity, PoolFingerprint: b.PoolFingerprint, SizeProfile: b.SizeProfile, Resources: b.Resources}
	}
	return pending, nil
}

// A saved policy restricts new ledger commitments. Its repository IDs are never
// ownership evidence: resolve each candidate and every retained pool charge via
// the observed, immutable profile history in the same write transaction.
type sharedAdmission struct {
	hard           map[string]int64
	groups         *groupIndex
	pending        map[string]PendingBirthPool
	profiles       map[string]BrokerPoolProfile
	repoLimits     map[string]int64
	poolLimits     map[string]int64
	runners        map[string]int64
	profileRunners map[string]map[string]int64
}

func (s *sharedAdmission) matchesTier1Scope(scope Tier1ScopePin) bool {
	if s == nil || s.groups == nil || scope.GroupID == "" ||
		!s.groups.hasHost(scope.GroupID, scope.Host) || s.groups.byPool[scope.PoolID] != scope.GroupID {
		return false
	}
	profile, ok := s.profiles[scope.PoolID]
	return ok && profile.Authority == scope.Authority && profile.Repository == scope.RepositoryID &&
		s.groups.groups[scope.GroupID].includesPool(scope.RepositoryID, scope.PoolID)
}

func (store *SQLiteStore) readSharedAdmission(tx *sql.Tx, policy BrokerPolicy, allocated Allocations) (*sharedAdmission, error) {
	// Revision zero predates the first operator policy. Replacing policy with
	// an empty document advances the revision and therefore denies all growth.
	if policy.Revision == 0 && len(policy.Repositories) == 0 {
		return nil, nil
	}
	policy, e := store.effectiveRequestPolicy(tx, policy)
	if e != nil {
		return nil, e
	}
	ambiguous := map[string]bool{}
	profiles, err := readBrokerPoolProfiles(tx, ambiguous)
	if err != nil {
		return nil, err
	}
	s := &sharedAdmission{hard: map[string]int64{}, profiles: profiles, repoLimits: map[string]int64{}, poolLimits: map[string]int64{}, runners: map[string]int64{}}
	s.pending, err = store.pendingBirthPools(tx)
	if err != nil {
		return nil, err
	}
	s.profileRunners = make(map[string]map[string]int64)
	s.groups, err = indexGroups(policy)
	if err != nil {
		return nil, err
	}
	for _, repo := range policy.Repositories {
		s.repoLimits[repo.ID] = repo.MaxRunners
		s.hard[repo.ID] = repo.MaxRunners
		if c := policy.Sharing; c != nil {
			if x, ok := c.Shares[repo.ID]; ok {
				s.repoLimits[repo.ID] = min(x.Normal, repo.MaxRunners)
			}
		}
		for _, pool := range repo.Pools {
			if s.accounting(pool.ID).Repository != repo.ID || ambiguous[pool.ID] {
				return nil, ErrBrokerGrant
			}
			s.poolLimits[pool.ID] = pool.MaxRunners
		}
	}
	// A repository UUID observed at different stock authorities is ambiguous.
	// Its saved ceiling cannot safely combine those namespaces.
	type sourceNamespace struct{ source, controller string }
	owners := map[string]sourceNamespace{}
	for id := range profiles {
		p := s.accounting(id)
		if _, applies := s.repoLimits[p.Repository]; !applies {
			continue
		}
		key := sourceNamespace{p.SourceIdentity, p.Controller}
		if prev, ok := owners[p.Repository]; ok && prev != key {
			return nil, ErrBrokerGrant
		}
		owners[p.Repository] = key
	}
	for id, p := range s.pending {
		if _, overlap := profiles[id]; overlap {
			return nil, ErrBrokerGrant
		}
		key := sourceNamespace{p.SourceIdentity, p.Controller}
		if prev, ok := owners[p.Repository]; ok && prev != key {
			return nil, ErrBrokerGrant
		}
		owners[p.Repository] = key
	}
	for id, charge := range allocated.Pools {
		if charge.Runners == 0 {
			continue
		}
		if s.accounting(id).Repository == "" || ambiguous[id] {
			return nil, ErrBrokerGrant
		}
		// These nonnegative pool subtotals are disjoint parts of the already
		// overflow-checked global runner count, including unlisted siblings.
		s.recordRunners(id, charge.Runners)
	}
	return s, nil
}

func (s *sharedAdmission) accounting(pool string) PendingBirthPool {
	if p, ok := s.profiles[pool]; ok {
		return PendingBirthPool{Repository: p.Repository, SizeProfile: p.SizeProfile, Resources: p.Resources, SourceIdentity: p.SourceIdentity, Controller: p.Authority.Controller}
	}
	return s.pending[pool]
}

func (s *sharedAdmission) recordRunners(pool string, runners int64) {
	p := s.accounting(pool)
	s.runners[p.Repository] += runners
	for _, group := range [2]string{s.groups.byPool[pool], s.groups.subdivision[pool]} {
		if _, limited := s.groups.groups[group].ProfileLimits[p.SizeProfile]; limited {
			if s.profileRunners[group] == nil {
				s.profileRunners[group] = map[string]int64{}
			}
			s.profileRunners[group][p.SizeProfile] += runners
		}
	}
}

func (s *sharedAdmission) permitsCharge(pool string, size Resources, additional, poolRunners int64) bool {
	if s == nil {
		return true
	}
	p := s.accounting(pool)
	for _, group := range [2]string{s.groups.byPool[pool], s.groups.subdivision[pool]} {
		if limit, limited := s.groups.groups[group].ProfileLimits[p.SizeProfile]; limited &&
			!fitsBounded(s.profileRunners[group][p.SizeProfile], additional, limit) {
			return false
		}
	}
	repoLimit := s.repoLimits[p.Repository]
	if additional == 0 && s.hard != nil {
		repoLimit = s.hard[p.Repository]
	}
	limit, enrolled := s.poolLimits[pool]
	return enrolled && p.Resources == size &&
		fitsBounded(poolRunners, additional, limit) &&
		fitsBounded(s.runners[p.Repository], additional, repoLimit)
}

func (s *sharedAdmission) permitsExecution(pool string, execution ExecutionImage, authority *StockProviderAuthority) bool {
	if s == nil {
		return true
	}
	p, ok := s.profiles[pool]
	if !ok {
		return false
	}
	execution.Name = ""
	return reflect.DeepEqual(p.Execution, execution) && (authority == nil || p.Authority == *authority)
}

func (s *sharedAdmission) permitsGroup(pool, host string, a Allocations, delta Resources) bool {
	return s == nil || s.groups.allows(host, pool, a, delta)
}
func (s *sharedAdmission) permitsHost(pool, host string, sequence int64, c Config) bool {
	if s == nil {
		return true
	}
	// The historical ledger permits a zero (unbudgeted) disk limit. An
	// enrolled shared claim needs an explicit bound at every resource edge.
	if c.Global.Disk == 0 || c.Pools[pool].Budget.Disk == 0 || c.Hosts[host].Budget.Disk == 0 {
		return false
	}
	for _, d := range s.profiles[pool].Domains {
		if d.Host == host && d.HostBindingSequence == sequence {
			return true
		}
	}
	return false
}
