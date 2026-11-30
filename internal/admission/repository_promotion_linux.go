package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

var ErrRepositoryFence = errors.New("qualified shared admission handoff unavailable")

// RepositoryPoolTarget is reconstructed on the server from a fresh disabled
// pool observation and a confirmed journal stage. Never deserialize from HTTP.
type RepositoryPoolTarget struct {
	Repository, Pool, Group, Stage, Management, Journal, Recipe, Provider, WorkflowLabelsDigest string
	ExistingPool                                                                                bool `json:"existing_pool,omitempty"`
	GitHubID, StagedRevision, MaxRunners                                                        int64
}

// RepositoryPoolHandoff is only accepted inside the callback of a trusted
// adapter. The adapter holds exclusive authority over all relevant create paths
// and writers until the callback returns (including on context cancellation).
// RouteRevision must never be reused after revocation/change. Its scope binds
// the exact staged target, ledger, immutable profile and provider identity.
// A caller-supplied receipt, stock readback or disabled/inactive route alone
// cannot establish this contract.
type RepositoryPoolHandoff struct {
	Target                                                  RepositoryPoolTarget
	Ledger, Source, Controller, ProviderLeaf, RouteRevision string
	ProfileSequence                                         int64
	Expires                                                 time.Time
}
type RepositoryPoolFence interface {
	WithQualifiedPool(context.Context, RepositoryPoolTarget, func(RepositoryPoolHandoff) error) error
}
type RepositoryPoolPromotion struct {
	Revision       string `json:"promotion_revision"`
	PolicyRevision int64  `json:"budget_policy_revision"`
	MaxRunners     int64  `json:"max_runners"`
	Recovered      bool   `json:"recovered_membership,omitempty"`
}

// RepositoryMembership independently recomputes the review on confirmation.
// Review does not mutate. Commit requires the matching opaque review revision;
// a lost success cannot be replayed to create a second policy change.
func (s *SQLiteStore) RepositoryMembership(ctx context.Context, t RepositoryPoolTarget, fence RepositoryPoolFence, expected string, commit bool) (RepositoryPoolPromotion, error) {
	return s.repositoryMembership(ctx, t, fence, expected, commit, !commit)
}

// ConfirmRepositoryMembership resumes the gap between the ledger commit and
// the separate management-journal write. An exact retry returns the original
// promotion receipt without adding a member, changing policy or issuing a
// grant. A fresh fenced re-observation is required even when a receipt exists.
func (s *SQLiteStore) ConfirmRepositoryMembership(ctx context.Context, t RepositoryPoolTarget, fence RepositoryPoolFence, expected string) (RepositoryPoolPromotion, error) {
	return s.repositoryMembership(ctx, t, fence, expected, true, true)
}

func (s *SQLiteStore) repositoryMembership(ctx context.Context, t RepositoryPoolTarget, fence RepositoryPoolFence, expected string, commit, resume bool) (RepositoryPoolPromotion, error) {
	var out RepositoryPoolPromotion
	if fence == nil || !routeUUID(t.Repository) || !routeUUID(t.Pool) || !routeUUID(t.Group) || !routeUUID(t.Stage) || !bindingFingerprint(t.Management) || !bindingFingerprint(t.Journal) || !bindingFingerprint(t.Recipe) || !bindingFingerprint(t.WorkflowLabelsDigest) || t.Provider == "" || t.GitHubID <= 0 || t.StagedRevision < 0 || t.MaxRunners <= 0 || t.MaxRunners > 1000000 || (commit && !bindingFingerprint(expected)) || (!commit && expected != "") {
		return out, ErrRepositoryFence
	}
	err := fence.WithQualifiedPool(ctx, t, func(q RepositoryPoolHandoff) error {
		if q.Target != t || !bindingFingerprint(q.RouteRevision) || !bindingFingerprint(q.Ledger) || !bindingFingerprint(q.Source) || !bindingFingerprint(q.ProviderLeaf) || q.ProfileSequence <= 0 {
			return ErrRepositoryFence
		}
		transact := s.readTransaction
		if commit {
			transact = s.transaction
		}
		return transact(ctx, func(tx *sql.Tx) error {
			now := s.now()
			if !now.Before(q.Expires) || ctx.Err() != nil {
				return ErrRepositoryFence
			}
			var lineage string
			if tx.QueryRow("SELECT lineage_id FROM ledger_lineage WHERE id=1").Scan(&lineage) != nil || lineage != q.Ledger {
				return ErrRepositoryFence
			}
			// Installed writes are not qualified on this release, even if an adapter
			// is accidentally installed in a production handler.
			if e := requireOfflineBroker(tx); e != nil {
				return e
			}
			p, e := sqliteBrokerPolicy(tx)
			if e != nil {
				return e
			}
			if p.Revision < t.StagedRevision || p.Revision >= 9007199254740990 {
				return ErrBrokerConflict
			}
			cfg, ready, _, _, e := sqliteMetadata(tx)
			if e != nil {
				return e
			}
			if !ready || !sqliteObservationsFresh(cfg, now) {
				return ErrGroupMembership
			}
			profiles, e := sqliteBrokerPoolProfiles(tx)
			if e != nil {
				return e
			}
			prof := profiles[t.Pool]
			if prof.Sequence != q.ProfileSequence || prof.Repository != t.Repository || prof.Authority.Controller != q.Controller || prof.SourceIdentity != q.Source || prof.Authority.ProviderName != t.Provider || prof.Authority.ClientFingerprint != q.ProviderLeaf {
				return ErrBrokerProfile
			}
			ix := slices.IndexFunc(p.Groups, func(g ServerGroup) bool { return g.ID == t.Group })
			if ix < 0 {
				return ErrGroupMembership
			}
			group := p.Groups[ix]
			pool, ok := cfg.Pools[t.Pool]
			if !ok || len(pool.Hosts) == 0 || len(pool.Hosts) != len(prof.Domains) || pool.Budget.Disk <= 0 || cfg.Global.Disk <= 0 {
				return ErrBrokerProfile
			}
			hosts, e := sqliteHostBindings(tx, cfg)
			if e != nil {
				return e
			}
			for _, d := range prof.Domains {
				if !slices.Contains(group.Hosts, d.Host) || !slices.Contains(pool.Hosts, d.Host) || hosts[d.Host].Sequence != d.HostBindingSequence || cfg.Hosts[d.Host].Budget.Disk <= 0 {
					return ErrGroupMembership
				}
			}
			// Never raise an existing group cap or a physical pool ceiling on enrollment.
			limit := min(t.MaxRunners, group.Limit.Runners, pool.Budget.Runners)
			if limit < 1 || !fits(Resources{}, prof.Resources, group.Limit) || !fits(Resources{}, prof.Resources, pool.Budget) || !fits(Resources{}, prof.Resources, cfg.Global) {
				return ErrGroupMembership
			}
			member := BrokerRepositoryPolicy{ID: t.Repository, Weight: 1, MaxRunners: limit, Pools: []BrokerPoolPolicy{{ID: t.Pool, MaxRunners: limit}}}
			alreadyCommitted := false
			for _, r := range p.Repositories {
				if r.ID == t.Repository {
					if !resume || r.Weight != member.Weight || r.MaxRunners != limit || !slices.Equal(r.Pools, member.Pools) || !slices.Contains(group.Repositories, t.Repository) || p.Revision <= t.StagedRevision {
						return ErrGroupMembership
					}
					alreadyCommitted = true
					continue
				}
				for _, v := range r.Pools {
					if v.ID == t.Pool {
						return ErrGroupMembership
					}
				}
			}
			if !alreadyCommitted {
				p.Groups[ix].Repositories = append(p.Groups[ix].Repositories, t.Repository)
				p.Repositories = append(p.Repositories, member)
			}
			if e = ValidateBrokerPolicy(p); e != nil {
				return e
			}
			rs, e := sqliteReservations(tx)
			if e != nil {
				return e
			}
			inv, e := sqliteInventory(tx)
			if e != nil {
				return e
			}
			released, e := sqliteReleasedKeys(tx)
			if e != nil {
				return e
			}
			alloc, e := sqliteAllocationsWithGrants(tx, cfg, rs, inv, released)
			if e != nil {
				return e
			}
			if alloc.Pools[t.Pool] != (Resources{}) {
				return ErrGroupMembership
			}
			if _, e = readSharedAdmission(tx, p, alloc); e != nil {
				return e
			}
			// Never digest expiry: a renewed lease on an unchanged route can confirm a
			// review, but any new fence epoch, profile, policy or ledger invalidates it.
			expires := q.Expires
			q.Expires = time.Time{}
			// The original review hashed the proposed document at its parent
			// revision. Do not decrement the actual saved policy or accept
			// intervening edits, even a change reverted to the same document.
			reviewPolicy := p
			if alreadyCommitted {
				reviewPolicy.Revision--
			}
			_, rev, e := grantHash(struct {
				Handoff RepositoryPoolHandoff
				Policy  BrokerPolicy
				Config  string
			}{q, reviewPolicy, PolicyRevision(cfg)})
			if e != nil {
				return e
			}
			if commit || alreadyCommitted {
				if commit && expected != rev {
					return ErrBrokerConflict
				}
				key, err := json.Marshal(struct{ Pool, Stage, Review string }{t.Pool, t.Stage, rev})
				if err != nil {
					return err
				}
				if alreadyCommitted {
					// Presence in policy alone is not an authenticated promotion.
					// The exact receipt was committed atomically with that policy.
					var found bool
					if e := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM audit WHERE kind='repository_pool_membership_promoted' AND request_key=?)", string(key)).Scan(&found); e != nil {
						return e
					}
					if !found {
						return ErrBrokerConflict
					}
				} else {
					if e = s.replaceBrokerPolicyTx(tx, p); e != nil {
						return e
					}
					if e = sqliteAudit(tx, "repository_pool_membership_promoted", string(key), now); e != nil {
						return e
					}
				}
			}
			if !s.now().Before(expires) || ctx.Err() != nil {
				return ErrRepositoryFence
			}
			out = RepositoryPoolPromotion{rev, p.Revision, limit, alreadyCommitted}
			if commit && !alreadyCommitted {
				out.PolicyRevision++
			}
			return nil
		})
	})
	if err != nil {
		return RepositoryPoolPromotion{}, err
	}
	if out.Revision == "" {
		return RepositoryPoolPromotion{}, ErrRepositoryFence
	}
	return out, nil
}
