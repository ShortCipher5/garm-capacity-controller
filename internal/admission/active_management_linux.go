package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// Active management may adjust limits within the commissioned scopes. Adding
// a pool or host to the active writer requires its separately verified enrollment.
func checkActivatedPolicy(tx *sql.Tx, policy BrokerPolicy, activation Tier1ActivationSpec) error {
	groups, err := indexGroups(policy)
	if err != nil {
		return err
	}
	profiles, err := sqliteBrokerPoolProfiles(tx)
	if err != nil {
		return err
	}
	owners := map[string]string{}
	repos := map[string]bool{}
	hosts := map[string]map[string]bool{}
	// Preserve the immutable prospective routes in the operating policy while
	// their captured resources have no live owner/profile mapping.
	for _, b := range activation.BirthScopes {
		sc := b.Scope
		if _, pending := activation.PendingBirthScope(sc.PoolID); !pending || activation.IsPoolDetached(sc.PoolID) {
			continue
		}
		if groups.byPool[sc.PoolID] != sc.GroupID || !groups.hasHost(sc.GroupID, sc.Host) {
			return ErrDenied
		}
		if id := groups.subdivision[sc.PoolID]; id != "" && !slices.Contains(groups.groups[id].Hosts, sc.Host) {
			return ErrDenied
		}
		owners[sc.PoolID], repos[sc.RepositoryID] = sc.RepositoryID, true
		if hosts[sc.GroupID] == nil {
			hosts[sc.GroupID] = map[string]bool{}
		}
		hosts[sc.GroupID][sc.Host] = true
	}
	for _, sc := range activation.Scopes {
		if activation.IsPoolDetached(sc.PoolID) {
			continue
		}
		p := profiles[sc.PoolID]
		if p.Authority != sc.Authority || p.Repository != sc.RepositoryID || groups.byPool[sc.PoolID] != sc.GroupID || !groups.hasHost(sc.GroupID, sc.Host) {
			return ErrDenied
		}
		owners[sc.PoolID] = sc.RepositoryID
		repos[sc.RepositoryID] = true
		if hosts[sc.GroupID] == nil {
			hosts[sc.GroupID] = map[string]bool{}
		}
		hosts[sc.GroupID][sc.Host] = true
	}
	for _, r := range policy.Repositories {
		if !repos[r.ID] {
			return ErrDenied
		}
		for _, p := range r.Pools {
			if owners[p.ID] != r.ID {
				return ErrDenied
			}
		}
	}
	for _, g := range policy.Groups {
		parent := g.ID
		if g.ParentID != "" {
			parent = g.ParentID
		}
		for _, h := range g.Hosts {
			if !hosts[parent][h] {
				return ErrDenied
			}
		}
	}
	for _, scope := range activation.Scopes {
		if activation.IsPoolDetached(scope.PoolID) {
			continue
		}
		if id := groups.subdivision[scope.PoolID]; id != "" && !slices.Contains(groups.groups[id].Hosts, scope.Host) {
			return ErrDenied
		}
	}
	for _, d := range activation.Detached {
		if groups.byPool[d.PoolID] != "" || groups.subdivision[d.PoolID] != "" {
			return ErrDenied
		}
	}
	return nil
}

// ReplaceActiveBrokerPolicy binds the operator's exact draft and policy CAS
// to one durable writer operation. Omitted groups preserve the current groups.
// An explicit empty list has a distinct digest even though both omit on legacy reads.
func (s *SQLiteStore) ReplaceActiveBrokerPolicy(ctx context.Context, env Tier1WriterEnvelope, p BrokerPolicy) (int64, bool, error) {
	if env.Role != Tier1RoleOperator {
		return 0, false, ErrTier1WriterAuthority
	}
	if err := ValidateBrokerPolicy(p); err != nil {
		return 0, false, err
	}
	payload, err := json.Marshal(struct {
		BrokerPolicy
		Groups []ServerGroup `json:"groups"`
	}{p, p.Groups})
	if err != nil || len(payload) > 262144 {
		return 0, false, ErrDenied
	}
	var frozen BrokerPolicy
	if err := json.Unmarshal(payload, &frozen); err != nil {
		return 0, false, ErrDenied
	}
	env.OpKind = "replace_broker_policy"
	env.RequestDigest = evidenceDigest(payload)
	_, replayed, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, _ Tier1WriterAuthorityState) ([]byte, error) {
		return nil, s.replaceBrokerPolicyTx(ctx, tx, frozen, nil, true, &act.Spec)
	})
	return seq, replayed, err
}

type ActiveSizeProfileChange struct {
	Action            string    `json:"action"`
	Name              string    `json:"name"`
	CPUMillis         int64     `json:"cpu_millis"`
	RAMMiB            int64     `json:"ram_mib"`
	DiskMiB           int64     `json:"disk_mib"`
	Reason            string    `json:"reason"`
	ExpectedUpdatedAt time.Time `json:"expected_updated_at"`
}

// MutateActiveSizeProfile is a catalog mutation only. The pool's immutable
// execution recipe retains its captured dimensions until separately enrolled.
func (s *SQLiteStore) MutateActiveSizeProfile(ctx context.Context, env Tier1WriterEnvelope, c ActiveSizeProfileChange) (int64, bool, error) {
	if env.Role != Tier1RoleOperator {
		return 0, false, ErrTier1WriterAuthority
	}
	if !profileName(c.Name) {
		return 0, false, ErrDenied
	}
	c.ExpectedUpdatedAt = c.ExpectedUpdatedAt.UTC()
	payload, err := json.Marshal(c)
	if err != nil || len(payload) > 4096 {
		return 0, false, ErrDenied
	}
	env.OpKind = "mutate_size_profile"
	env.RequestDigest = evidenceDigest(payload)
	_, replayed, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, _ Tier1ActivationRecord, _ Tier1WriterAuthorityState) ([]byte, error) {
		var prev string
		err := tx.QueryRow("SELECT updated_at FROM profiles WHERE name=?", c.Name).Scan(&prev)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if errors.Is(err, sql.ErrNoRows) {
			if !c.ExpectedUpdatedAt.IsZero() || c.Action != "upsert" {
				return nil, ErrBrokerConflict
			}
		} else if c.ExpectedUpdatedAt.IsZero() || prev != c.ExpectedUpdatedAt.Format(time.RFC3339Nano) {
			return nil, ErrBrokerConflict
		}
		switch c.Action {
		case "upsert":
			if c.Reason != "" {
				return nil, ErrDenied
			}
			// A repeated wall-clock timestamp must never make an old edit token valid again.
			now := s.now().UTC()
			if prev != "" && !now.After(c.ExpectedUpdatedAt) {
				return nil, ErrBrokerConflict
			}
			return nil, s.profileUpsertTx(tx, c.Name, c.CPUMillis, c.RAMMiB, c.DiskMiB, now)
		case "retire", "delete":
			if c.CPUMillis != 0 || c.RAMMiB != 0 || c.DiskMiB != 0 {
				return nil, ErrDenied
			}
			if c.Action == "retire" {
				retired, err := profileRetiredTx(tx, c.Name)
				if err != nil {
					return nil, err
				}
				if retired {
					return nil, ErrProfileRetired
				}
				return nil, s.profileRetireTx(ctx, tx, c.Name, c.Reason)
			}
			if c.Reason != "" {
				return nil, ErrDenied
			}
			return nil, s.profileDeleteTx(ctx, tx, c.Name)
		default:
			return nil, ErrDenied
		}
	})
	return seq, replayed, err
}
