//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

const stockRepositoryPolicySchema = `
CREATE TABLE IF NOT EXISTS stock_repository_policy_links (
	repository_id TEXT PRIMARY KEY NOT NULL,
	pool_id TEXT NOT NULL UNIQUE,
	provider TEXT NOT NULL
) STRICT;
`

func stockRepositoryPolicyAssignment(ctx context.Context, tx *sql.Tx, pin Tier2StockStageTargetPin, repoID, poolID, provider string) error {
	config, _, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return err
	}
	if pool, ok := config.Pools[poolID]; !ok || !slices.Contains(pool.Hosts, pin.HostID) {
		return ErrDenied
	}
	if _, err := tier2StockStageEnrollmentTx(ctx, tx, pin); err != nil {
		return ErrDenied
	}
	profiles, err := sqliteBrokerPoolProfiles(tx)
	if err != nil {
		return err
	}
	p, ok := profiles[poolID]
	if !ok || p.Repository != repoID || p.Authority.ProviderName != provider {
		return ErrDenied
	}
	return nil
}

func (s *SQLiteStore) StockRepositoryPolicyLinkReady(ctx context.Context, pin Tier2StockStageTargetPin, repoID, poolID, provider string) bool {
	return s.readTransaction(ctx, func(tx *sql.Tx) error {
		return stockRepositoryPolicyAssignment(ctx, tx, pin, repoID, poolID, provider)
	}) == nil
}

// LinkStockRepositoryPolicy publishes an exact verified disabled association
// with both caps at zero. The caller is the admin handler that re-proved the
// manual registration and original disabled pool immediately before this call.
func (s *SQLiteStore) LinkStockRepositoryPolicy(ctx context.Context, pin Tier2StockStageTargetPin, expected Tier2LinkEnrollmentRef, revision, dormantRevision int64, repoID, poolID, provider, reason string, observedAt time.Time) (int64, error) {
	if !pin.Valid() || !routeUUID(repoID) || !routeUUID(poolID) || revision < 0 || revision >= 9007199254740990 ||
		!validAdminText(reason, 256) || !validAdminText(provider, 128) {
		return 0, ErrDenied
	}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		age := s.now().Sub(observedAt)
		if observedAt.IsZero() || age < 0 || age > 5*time.Second {
			return ErrDenied
		}
		policy, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		if policy.Revision != revision {
			return ErrBrokerConflict
		}
		current, err := tier2StockStageEnrollmentTx(ctx, tx, pin)
		if err != nil || current != expected {
			return ErrDenied
		}
		if err := stockRepositoryPolicyAssignment(ctx, tx, pin, repoID, poolID, provider); err != nil {
			return err
		}
		dormant, err := readStockRepositoryDormantLink(tx, repoID)
		if err != nil {
			return err
		}
		if dormant.Revision != 0 && (dormant.EnrollmentID != current.ID || dormant.HostID != current.HostID || dormant.PoolID != poolID || dormant.Provider != provider) {
			return ErrBrokerConflict
		}
		if dormant.State == "linked" {
			if dormant.Revision != dormantRevision {
				return ErrBrokerConflict
			}
			if _, err := tx.Exec("UPDATE stock_repository_dormant_links SET state='published' WHERE repository_id=? AND revision=?", repoID, dormantRevision); err != nil {
				return err
			}
		} else if dormantRevision != 0 {
			return ErrBrokerConflict
		}
		for _, repo := range policy.Repositories {
			if repo.ID == repoID {
				return ErrBrokerConflict
			}
		}
		policy.Repositories = append(policy.Repositories, BrokerRepositoryPolicy{
			ID: repoID, Weight: 1, Pools: []BrokerPoolPolicy{{ID: poolID}},
		})
		if err := ValidateBrokerPolicy(policy); err != nil {
			return err
		}
		body, err := json.Marshal(policy.Repositories)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, stockRepositoryPolicySchema); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO stock_repository_policy_links VALUES (?,?,?)", repoID, poolID, provider); err != nil {
			return err
		}
		var exact bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM stock_repository_policy_links WHERE repository_id=? AND pool_id=? AND provider=?)",
			repoID, poolID, provider).Scan(&exact); err != nil || !exact {
			return ErrBrokerConflict
		}
		res, err := tx.ExecContext(ctx, "UPDATE broker_policy SET revision=revision+1,document=? WHERE id=1 AND revision=?", body, revision)
		if err != nil {
			return err
		}
		if count, err := res.RowsAffected(); err != nil || count != 1 {
			return ErrBrokerConflict
		}
		return sqliteAudit(tx, "stock_repository_policy_linked", fmt.Sprintf("repository=%s pool=%s reason=%s", repoID, poolID, reason), s.now())
	})
	if err != nil {
		return 0, err
	}
	return revision + 1, nil
}

func checkStockRepositoryPolicyEdit(ctx context.Context, tx *sql.Tx, old, next BrokerPolicy, commissionedRepos []string) error {
	find := func(policy BrokerPolicy, id string) ([]BrokerPoolPolicy, bool) {
		for _, repo := range policy.Repositories {
			if repo.ID == id {
				return repo.Pools, true
			}
		}
		return nil, false
	}
	for _, commissionedRepo := range commissionedRepos {
		before, wasLinked := find(old, commissionedRepo)
		after, willLink := find(next, commissionedRepo)
		if wasLinked != willLink || len(before) != len(after) {
			return ErrDenied
		}
		for _, pool := range before {
			if !slices.ContainsFunc(after, func(p BrokerPoolPolicy) bool { return p.ID == pool.ID }) {
				return ErrDenied
			}
		}
	}
	if err := checkStockDormantPolicyEdit(tx, next); err != nil {
		return err
	}
	var legacy bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='stock_repository_policy_links' AND type='table')").Scan(&legacy); err != nil {
		return err
	}
	scoped, err := stockRouteCatalogFor(tx, false, true)
	if err != nil {
		return err
	}
	queries := []string{}
	if legacy {
		queries = append(queries, "SELECT repository_id,pool_id FROM stock_repository_policy_links")
	}
	if scoped {
		queries = append(queries, "SELECT repository_id,pool_id FROM stock_scoped_prepared_routes")
	}
	locked := map[string]map[string]bool{}
	if len(queries) > 0 {
		rows, err := tx.QueryContext(ctx, strings.Join(queries, " UNION ALL ")+" LIMIT 1001")
		if err != nil {
			return err
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			var repo, pool string
			count++
			if rows.Scan(&repo, &pool) != nil || count > 1000 {
				return ErrDenied
			}
			if locked[repo] == nil {
				locked[repo] = map[string]bool{}
			}
			if locked[repo][pool] {
				return ErrDenied
			}
			locked[repo][pool] = true
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	for repo, authorized := range locked {
		_, wasLinked := find(old, repo)
		pools, willLink := find(next, repo)
		if wasLinked != willLink || willLink && len(pools) != len(authorized) {
			return ErrDenied
		}
		for _, p := range pools {
			if !authorized[p.ID] {
				return ErrDenied
			}
		}
		for _, r := range next.Repositories {
			if r.ID != repo {
				for _, p := range r.Pools {
					if authorized[p.ID] {
						return ErrDenied
					}
				}
			}
		}
	}
	hasHolds, err := stockPoolHolds(tx, false)
	if err != nil || !hasHolds {
		return err
	}
	rows, err := tx.Query("SELECT pool_id FROM stock_pool_holds WHERE pool_id NOT IN (SELECT pool_id FROM stock_pool_hold_outcomes)")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var pool string
		if err := rows.Scan(&pool); err != nil {
			return err
		}
		for _, r := range next.Repositories {
			if includesStockPool(r, pool) {
				return ErrDenied
			}
		}
	}
	return rows.Err()
}

// StockRepositoryPolicyLinked proves the exact durable link and current policy
// membership in one read. Audit history alone cannot authorize settings.
func (s *SQLiteStore) StockRepositoryPolicyLinked(ctx context.Context, repoID, poolID, provider string) bool {
	return s.readTransaction(ctx, func(tx *sql.Tx) error {
		rec, seq, _, _, err := resolvePreparedRoute(tx, poolID)
		if err != nil {
			return err
		}
		if seq != 0 {
			if rec.Source.Stock.RepositoryID != repoID || rec.Source.Stock.ProviderName != provider {
				return ErrDenied
			}
		} else {
			var linked bool
			if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM stock_repository_policy_links WHERE repository_id=? AND pool_id=? AND provider=?)", repoID, poolID, provider).Scan(&linked); err != nil || !linked {
				return ErrDenied
			}
		}
		policy, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		for _, repo := range policy.Repositories {
			if repo.ID == repoID && includesStockPool(repo, poolID) {
				return nil
			}
		}
		return ErrDenied
	}) == nil
}
