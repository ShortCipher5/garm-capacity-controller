//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
)

type ActiveRepositoryChange struct {
	Action       string `json:"action"`
	Revision     int64  `json:"revision"`
	RepositoryID string `json:"repository_id"`
	Reason       string `json:"reason"`
}

// MutateActiveRepository changes admission only on an existing commissioned
// registration. The writer envelope journals replay and serializes with grants.
func (s *SQLiteStore) MutateActiveRepository(ctx context.Context, env Tier1WriterEnvelope, c ActiveRepositoryChange) (int64, bool, error) {
	if env.Role != Tier1RoleOperator {
		return 0, false, ErrTier1WriterAuthority
	}
	if (c.Action != "pause" && c.Action != "resume") || !routeUUID(c.RepositoryID) || !validAdminText(c.Reason, 256) || c.Revision < 0 || c.Revision >= 9007199254740990 {
		return 0, false, ErrDenied
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return 0, false, err
	}
	env.OpKind = "mutate_repository_claims"
	env.RequestDigest = evidenceDigest(raw)
	_, replayed, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, _ Tier1WriterAuthorityState) ([]byte, error) {
		if !slices.ContainsFunc(act.Spec.Scopes, func(sc Tier1ScopePin) bool {
			return sc.RepositoryID == c.RepositoryID && !act.Spec.IsPoolDetached(sc.PoolID)
		}) &&
			!slices.ContainsFunc(act.Spec.BirthScopes, func(b Tier1BirthScope) bool {
				return b.Scope.RepositoryID == c.RepositoryID && !act.Spec.IsPoolDetached(b.Scope.PoolID)
			}) {
			return nil, ErrDenied
		}
		return nil, s.changeRepositoryClaimsTx(ctx, tx, c.Revision, c.RepositoryID, c.Reason, c.Action == "resume")
	})
	return seq, replayed, err
}

func (spec *Tier1ActivationSpec) canEditHost(id string) bool {
	matches := func(sc Tier1ScopePin) bool { return sc.Host == id && !spec.IsPoolDetached(sc.PoolID) }
	return slices.ContainsFunc(spec.Scopes, matches) || slices.ContainsFunc(spec.BirthScopes, func(b Tier1BirthScope) bool { return b.Scope.Host == id && !spec.IsPoolDetached(b.Scope.PoolID) })
}

func (s *SQLiteStore) MutateActiveHost(ctx context.Context, env Tier1WriterEnvelope, c PolicyChange) (int64, bool, error) {
	if env.Role != Tier1RoleOperator {
		return 0, false, ErrTier1WriterAuthority
	}
	if c.RequestID != "" || (c.Action != "host_mode" && c.Action != "host_metadata" && c.Action != "host_budget" && c.Action != "host_fair_use" && c.Action != "host_fair_use_parent" && c.Action != "fair_use_template") {
		return 0, false, ErrDenied
	}
	raw, err := json.Marshal(c)
	if err != nil || len(raw) > 8192 {
		return 0, false, ErrDenied
	}
	var frozen PolicyChange
	if err := json.Unmarshal(raw, &frozen); err != nil {
		return 0, false, ErrDenied
	}
	env.OpKind = "mutate_host_policy"
	env.RequestDigest = evidenceDigest(raw)
	_, replayed, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, _ Tier1WriterAuthorityState) ([]byte, error) {
		if !act.Spec.canEditHost(frozen.Target) {
			return nil, ErrDenied
		}
		if frozen.Action == "host_budget" {
			if err := checkFleetBudget(tx, frozen); err != nil {
				return nil, err
			}
		}
		return nil, s.applyPolicyChangeTx(ctx, tx, frozen, true, true, &act.Spec)
	})
	return seq, replayed, err
}

func fleetHostBudget(tx *sql.Tx, host string, initial Resources) (Resources, error) {
	var exists bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='fleet_commissioned_host_budgets')").Scan(&exists); err != nil {
		return Resources{}, err
	}
	if !exists {
		return initial, nil
	}
	var raw []byte
	err := tx.QueryRow("SELECT budget FROM fleet_commissioned_host_budgets WHERE host=?", host).Scan(&raw)
	if err == sql.ErrNoRows {
		return initial, nil
	}
	if err != nil {
		return Resources{}, err
	}
	var ceiling Resources
	err = json.Unmarshal(raw, &ceiling)
	return ceiling, err
}

// An enrolled budget can be subdivided or restored. Editing headroom does
// not commission more physical capacity or clear a bounded disk ceiling.
func checkFleetBudget(tx *sql.Tx, c PolicyChange) error {
	if c.Budget == nil {
		return ErrDenied
	}
	config, _, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return err
	}
	host, ok := config.Hosts[c.Target]
	if !ok {
		return ErrDenied
	}
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS fleet_commissioned_host_budgets (
		host TEXT PRIMARY KEY NOT NULL, budget BLOB NOT NULL) STRICT`); err != nil {
		return err
	}
	raw, err := json.Marshal(host.Budget)
	if err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT OR IGNORE INTO fleet_commissioned_host_budgets VALUES(?,?)", c.Target, raw); err != nil {
		return err
	}
	if err := tx.QueryRow("SELECT budget FROM fleet_commissioned_host_budgets WHERE host=?", c.Target).Scan(&raw); err != nil {
		return err
	}
	var max Resources
	if err := json.Unmarshal(raw, &max); err != nil {
		return err
	}
	b := c.Budget
	if b.CPU > max.CPU || b.RAM > max.RAM || b.Runners > max.Runners || (max.Disk > 0 && (b.Disk == 0 || b.Disk > max.Disk)) {
		return ErrDenied
	}
	return nil
}
