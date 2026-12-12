//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"
	"time"
)

type FleetScopeIdentity struct {
	Host         string `json:"host"`
	GroupID      string `json:"group_id"`
	RepositoryID string `json:"repository_id"`
	PoolID       string `json:"pool_id"`
}
type FleetScopeChange struct {
	Host         string `json:"host"`
	GroupID      string `json:"group_id"`
	RepositoryID string `json:"repository_id"`
	PoolID       string `json:"pool_id"`
	Revision     int64  `json:"revision"`
	MaxRunners   int64  `json:"max_runners"`
	Review       string `json:"review_sha256"`
	Reason       string `json:"reason"`
}
type FleetScopeRow struct {
	FleetScopeIdentity
	BirthReceipt       string `json:"birth_receipt_sha256,omitempty"`
	SizeProfile        string `json:"size_profile"`
	HostMode           string `json:"host_mode"`
	RepositoryLimit    int64  `json:"repository_limit"`
	PoolLimit          int64  `json:"pool_limit"`
	MaxRunners         int64  `json:"max_runners"`
	Status             string `json:"status"`
	ActivationSequence string `json:"activation_sequence"`
	HostSequence       string `json:"host_binding_sequence"`
	OwnerSequence      string `json:"owner_binding_sequence"`
	ProfileSequence    string `json:"profile_sequence"`
	Review             string `json:"review_sha256"`
}
type FleetScopes struct {
	Generation uint64          `json:"generation"`
	Revision   int64           `json:"revision"`
	Scopes     []FleetScopeRow `json:"scopes"`
}

// A reviewed ceiling is a policy ceiling. The allocator still charges current
// work and rechecks stock, workflow, custody and physical headroom at placement.
func scopeSlots(profile Resources, budgets ...Resources) int64 {
	if profile.CPU <= 0 || profile.RAM <= 0 || profile.Runners != 1 || profile.Disk < 0 {
		return 0
	}
	ceiling := int64(1000000)
	for _, b := range budgets {
		ceiling = min(ceiling, b.Runners, b.CPU/profile.CPU, b.RAM/profile.RAM)
		if b.Disk > 0 && profile.Disk > 0 {
			ceiling = min(ceiling, b.Disk/profile.Disk)
		}
	}
	return ceiling
}
func fleetScopesTx(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState, policy BrokerPolicy, now time.Time) (FleetScopes, error) {
	var out FleetScopes
	if auth.Generation > 9007199254740991 {
		return out, ErrDenied
	}
	config, ready, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return out, err
	}
	profiles, err := sqliteBrokerPoolProfiles(tx)
	if err != nil {
		return out, err
	}
	groups, err := indexGroups(policy)
	if err != nil {
		return out, err
	}
	out = FleetScopes{Generation: auth.Generation, Revision: policy.Revision, Scopes: []FleetScopeRow{}}
	repos := map[string]BrokerRepositoryPolicy{}
	pools := map[string]BrokerPoolPolicy{}
	paused := map[string]bool{}
	for _, r := range policy.Repositories {
		repos[r.ID] = r
		for _, p := range r.Pools {
			pools[p.ID] = p
		}
		saved, err := savedRepositoryLimits(tx, r.ID)
		if err != nil {
			return out, err
		}
		paused[r.ID] = saved != nil
	}
	// Physical owner rows and prospective birth receipts are rendered differently.
	// They share only the policy ceiling calculation for a fixed host/pool.
	type capacityScope struct {
		id                                      FleetScopeIdentity
		size, source, fingerprint, birthReceipt string
		resources                               Resources
		domain, host, profile                   int64
	}
	var capacity []capacityScope
	for _, sc := range act.Spec.Scopes {
		if act.Spec.IsPoolDetached(sc.PoolID) {
			continue
		}
		profile := profiles[sc.PoolID]
		host, err := birthRouteHostBindingTx(tx, sc.PoolID, sc.Host)
		if err != nil {
			return out, err
		}
		owner, ok := act.Spec.OwnerForPool(sc.Host, sc.PoolID)
		if !ok {
			return out, ErrDenied
		}
		dom, err := nativeDomainRecord(tx, owner.DomainBindingSequence)
		if err != nil || dom.Spec.Controller != act.Spec.ControllerID || dom.Spec.Host != sc.Host || dom.Spec.HostBindingSequence != host.Sequence || dom.Spec.DomainID != owner.DomainID || dom.Spec.PolicyDigest != owner.PolicyDigest || dom.Spec.OwnerClientLeaf != owner.OwnerClientLeaf || dom.Spec.OwnerServerLeaf != owner.OwnerServerLeaf {
			return out, ErrDenied
		}
		if profile.Authority != sc.Authority || profile.Repository != sc.RepositoryID || !slices.ContainsFunc(profile.Domains, func(d BrokerProfileDomain) bool {
			return d.Host == sc.Host && d.Sequence == owner.DomainBindingSequence && d.HostBindingSequence == host.Sequence && d.DomainID == owner.DomainID && d.PolicyDigest == owner.PolicyDigest
		}) {
			return out, ErrDenied
		}
		capacity = append(capacity, capacityScope{id: FleetScopeIdentity{sc.Host, sc.GroupID, sc.RepositoryID, sc.PoolID}, size: profile.SizeProfile, resources: profile.Resources, source: profile.SourceIdentity, fingerprint: profile.PoolFingerprint, domain: owner.DomainBindingSequence, host: host.Sequence, profile: profile.Sequence})
	}
	for _, b := range act.Spec.BirthScopes {
		sc := b.Scope
		if _, pending := act.Spec.PendingBirthScope(sc.PoolID); !pending {
			continue
		}
		capacity = append(capacity, capacityScope{id: FleetScopeIdentity{sc.Host, sc.GroupID, sc.RepositoryID, sc.PoolID}, size: b.SizeProfile, resources: b.Resources, source: b.SourceIdentity, fingerprint: b.PoolFingerprint, birthReceipt: b.ReceiptSHA256})
	}
	for _, c := range capacity {
		sc := c.id
		group, repo, pool, host := groups.groups[sc.GroupID], repos[sc.RepositoryID], pools[sc.PoolID], config.Hosts[sc.Host]
		if group.ID == "" || repo.ID == "" || pool.ID == "" || !group.includesPool(sc.RepositoryID, sc.PoolID) || !slices.Contains(group.Hosts, sc.Host) || !slices.Contains(config.Pools[sc.PoolID].Hosts, sc.Host) {
			return out, ErrDenied
		}
		ceiling := scopeSlots(c.resources, config.Global, config.Pools[sc.PoolID].Budget, host.Budget, group.Limit)
		if q, ok := group.ProfileLimits[c.size]; ok {
			ceiling = min(ceiling, q)
		}
		if sub := groups.subdivision[sc.PoolID]; sub != "" {
			g := groups.groups[sub]
			ceiling = min(ceiling, scopeSlots(c.resources, g.Limit))
			if q, ok := g.ProfileLimits[c.size]; ok {
				ceiling = min(ceiling, q)
			}
		}
		if repo.MaxRunners > 0 {
			ceiling = min(ceiling, repo.MaxRunners)
		}
		row := FleetScopeRow{FleetScopeIdentity: sc, HostMode: host.Mode, SizeProfile: c.size, MaxRunners: ceiling, RepositoryLimit: repo.MaxRunners, PoolLimit: pool.MaxRunners, BirthReceipt: c.birthReceipt, ActivationSequence: strconv.FormatInt(act.RecordSequence, 10)}
		if c.birthReceipt == "" {
			row.HostSequence = strconv.FormatInt(c.host, 10)
			row.OwnerSequence = strconv.FormatInt(c.domain, 10)
			row.ProfileSequence = strconv.FormatInt(c.profile, 10)
		}
		switch {
		case auth.GrantsPaused:
			row.Status = "grants_paused"
		case paused[sc.RepositoryID]:
			row.Status = "repository_paused"
		case host.Mode != "enabled":
			row.Status = "host_disabled"
		case !ready || !host.Healthy || host.ObservedAt.After(now) || now.Sub(host.ObservedAt) > config.MaxObservationAge:
			row.Status = "inventory_unavailable"
		case ceiling < 1:
			row.Status = "capacity_unavailable"
		case c.birthReceipt != "" && pool.MaxRunners > 0 && repo.MaxRunners > 0:
			row.Status = "first_birth_enabled"
		case c.birthReceipt != "":
			row.Status = "ready_to_enable_first_birth"
		case pool.MaxRunners > 0:
			row.Status = "placements_enabled"
		default:
			row.Status = "ready_to_enable"
		}
		raw, _ := json.Marshal(struct {
			Row                             FleetScopeRow
			Activation, Source, Fingerprint string
			Generation                      uint64
			Revision                        int64
		}{row, act.PayloadHash, c.source, c.fingerprint, auth.Generation, policy.Revision})
		row.Review = evidenceDigest(raw)
		out.Scopes = append(out.Scopes, row)
	}
	return out, nil
}
func (s *SQLiteStore) ReadFleetScopes(ctx context.Context) (FleetScopes, error) {
	var out FleetScopes
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil {
			return e
		}
		p, e := sqliteBrokerPolicy(tx)
		if e != nil {
			return e
		}
		out, e = fleetScopesTx(tx, act, auth, p, s.now())
		return e
	})
	return out, err
}
func (s *SQLiteStore) EnableCommissionedPool(ctx context.Context, env Tier1WriterEnvelope, change FleetScopeChange) (int64, bool, error) {
	if env.Role != Tier1RoleOperator || change.MaxRunners < 1 || change.MaxRunners > 1000000 || !validAdminText(change.Reason, 256) || !nonZeroDigest(change.Review) {
		return 0, false, ErrDenied
	}
	raw, _ := json.Marshal(change)
	env.OpKind = "enable_commissioned_pool"
	env.RequestDigest = evidenceDigest(raw)
	_, replayed, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		p, e := sqliteBrokerPolicy(tx)
		if e != nil {
			return nil, e
		}
		if p.Revision != change.Revision {
			return nil, ErrBrokerConflict
		}
		view, e := fleetScopesTx(tx, act, auth, p, s.now())
		if e != nil {
			return nil, e
		}
		i := slices.IndexFunc(view.Scopes, func(row FleetScopeRow) bool {
			return row.Host == change.Host && row.GroupID == change.GroupID && row.RepositoryID == change.RepositoryID && row.PoolID == change.PoolID
		})
		if i < 0 {
			return nil, ErrDenied
		}
		row := view.Scopes[i]
		if row.Review != change.Review {
			return nil, ErrBrokerConflict
		}
		if (row.Status != "ready_to_enable" && row.Status != "ready_to_enable_first_birth") || change.MaxRunners > row.MaxRunners {
			return nil, ErrDenied
		}
		for n := range p.Repositories {
			repo := &p.Repositories[n]
			if repo.ID != row.RepositoryID {
				continue
			}
			if repo.MaxRunners == 0 {
				repo.MaxRunners = change.MaxRunners
			}
			for k := range repo.Pools {
				if repo.Pools[k].ID == row.PoolID {
					repo.Pools[k].MaxRunners = change.MaxRunners
				}
			}
		}
		if e := s.replaceBrokerPolicyTx(ctx, tx, p, nil, true, &act.Spec); e != nil {
			return nil, e
		}
		if e := sqliteAudit(tx, "commissioned_pool_enabled", row.PoolID+" "+change.Reason, s.now()); e != nil {
			return nil, e
		}
		return raw, nil
	})
	return seq, replayed, err
}
