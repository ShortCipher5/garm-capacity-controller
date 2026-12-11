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
	bindings, err := sqliteHostBindings(tx, config)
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
	owners := map[string]Tier1OwnerIdentityPin{}
	for _, o := range act.Spec.Owners {
		b := bindings[o.Host]
		d, err := nativeDomainRecord(tx, o.DomainBindingSequence)
		if err != nil || b.Sequence == 0 || d.Spec.HostBindingSequence != b.Sequence || d.Spec.Host != o.Host || d.Spec.Controller != act.Spec.ControllerID || d.Spec.DomainID != o.DomainID || d.Spec.PolicyDigest != o.PolicyDigest || d.Spec.OwnerClientLeaf != o.OwnerClientLeaf || d.Spec.OwnerServerLeaf != o.OwnerServerLeaf {
			return out, ErrDenied
		}
		owners[o.Host] = o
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
	for _, sc := range act.Spec.Scopes {
		group := groups.groups[sc.GroupID]
		repo := repos[sc.RepositoryID]
		pool := pools[sc.PoolID]
		profile := profiles[sc.PoolID]
		host := config.Hosts[sc.Host]
		binding := bindings[sc.Host]
		owner := owners[sc.Host]
		if group.ID == "" || repo.ID == "" || pool.ID == "" || !group.includesPool(sc.RepositoryID, sc.PoolID) || !slices.Contains(group.Hosts, sc.Host) || profile.Authority != sc.Authority || profile.Repository != sc.RepositoryID || !slices.Contains(config.Pools[sc.PoolID].Hosts, sc.Host) || !slices.ContainsFunc(profile.Domains, func(d BrokerProfileDomain) bool {
			return d.Host == sc.Host && d.Sequence == owner.DomainBindingSequence && d.HostBindingSequence == binding.Sequence && d.DomainID == owner.DomainID && d.PolicyDigest == owner.PolicyDigest
		}) {
			return out, ErrDenied
		}
		ceiling := scopeSlots(profile.Resources, config.Global, config.Pools[sc.PoolID].Budget, host.Budget, group.Limit)
		if q, ok := group.ProfileLimits[profile.SizeProfile]; ok {
			ceiling = min(ceiling, q)
		}
		if sub := groups.subdivision[sc.PoolID]; sub != "" {
			g := groups.groups[sub]
			ceiling = min(ceiling, scopeSlots(profile.Resources, g.Limit))
			if q, ok := g.ProfileLimits[profile.SizeProfile]; ok {
				ceiling = min(ceiling, q)
			}
		}
		if repo.MaxRunners > 0 {
			ceiling = min(ceiling, repo.MaxRunners)
		}
		row := FleetScopeRow{FleetScopeIdentity: FleetScopeIdentity{sc.Host, sc.GroupID, sc.RepositoryID, sc.PoolID}, HostMode: host.Mode, SizeProfile: profile.SizeProfile, MaxRunners: ceiling, RepositoryLimit: repo.MaxRunners, PoolLimit: pool.MaxRunners,
			ActivationSequence: strconv.FormatInt(act.RecordSequence, 10), HostSequence: strconv.FormatInt(binding.Sequence, 10), OwnerSequence: strconv.FormatInt(owner.DomainBindingSequence, 10), ProfileSequence: strconv.FormatInt(profile.Sequence, 10)}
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
		}{row, act.PayloadHash, profile.SourceIdentity, profile.PoolFingerprint, auth.Generation, policy.Revision})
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
		if row.Status != "ready_to_enable" || change.MaxRunners > row.MaxRunners {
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
