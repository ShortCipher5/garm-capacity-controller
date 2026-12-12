package admission

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"
)

const stockRepositoryDormantSchema = `
CREATE TABLE IF NOT EXISTS stock_repository_dormant_links (
 repository_id TEXT PRIMARY KEY NOT NULL,
 pool_id TEXT NOT NULL UNIQUE,
 provider TEXT NOT NULL,
 host_id TEXT NOT NULL,
 enrollment_id TEXT NOT NULL,
 revision INTEGER NOT NULL REFERENCES audit(sequence),
 state TEXT NOT NULL CHECK(state IN ('linked','withdrawn','published'))
) STRICT;
`

type StockRepositoryDormantLink struct {
	RepositoryID string `json:"repository_id"`
	PoolID       string `json:"pool_id"`
	Provider     string `json:"provider"`
	HostID       string `json:"host_id"`
	EnrollmentID string `json:"-"`
	Revision     int64  `json:"revision"`
	State        string `json:"state"`
}

func readStockRepositoryDormantLink(tx *sql.Tx, repoID string) (StockRepositoryDormantLink, error) {
	var out StockRepositoryDormantLink
	var installed bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='stock_repository_dormant_links')").Scan(&installed); err != nil || !installed {
		return out, err
	}
	row := tx.QueryRow(`SELECT repository_id,pool_id,provider,host_id,enrollment_id,revision,state FROM stock_repository_dormant_links WHERE repository_id=?`, repoID)
	err := row.Scan(&out.RepositoryID, &out.PoolID, &out.Provider, &out.HostID, &out.EnrollmentID, &out.Revision, &out.State)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	return out, err
}

func (s *SQLiteStore) StockRepositoryDormantLink(ctx context.Context, repoID string) (StockRepositoryDormantLink, error) {
	var out StockRepositoryDormantLink
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		out, err = readStockRepositoryDormantLink(tx, repoID)
		return err
	})
	return out, err
}

// StageStockRepositoryLink records the exact host association before a runtime
// profile is installed. It leaves admission policy and topology untouched.
func (s *SQLiteStore) StageStockRepositoryLink(ctx context.Context, pin Tier2StockStageTargetPin, expected Tier2LinkEnrollmentRef, repoID, poolID, provider, reason string, observedAt time.Time) (StockRepositoryDormantLink, error) {
	var out StockRepositoryDormantLink
	if !pin.Valid() || !routeUUID(repoID) || !routeUUID(poolID) || !validAdminText(provider, 128) || !validAdminText(reason, 256) {
		return out, ErrDenied
	}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		now := s.now()
		if observedAt.IsZero() || now.Before(observedAt) || now.Sub(observedAt) > 5*time.Second {
			return ErrDenied
		}
		current, err := tier2StockStageEnrollmentTx(ctx, tx, pin)
		if err != nil || current != expected {
			return ErrDenied
		}
		config, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		if pool, exists := config.Pools[poolID]; exists && !slices.Contains(pool.Hosts, pin.HostID) {
			return ErrBrokerConflict
		}
		policy, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		for _, repo := range policy.Repositories {
			if repo.ID == repoID && !allPreparedSiblingPools(tx, repo) {
				return ErrBrokerConflict
			}
			for _, pool := range repo.Pools {
				if pool.ID == poolID {
					return ErrBrokerConflict
				}
			}
		}
		if exists, err := stockPoolHolds(tx, false); err != nil {
			return err
		} else if exists {
			var occupied bool
			if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM stock_pool_holds WHERE pool_id=?)", poolID).Scan(&occupied); err != nil || occupied {
				return ErrBrokerConflict
			}
		}
		if _, err := tx.Exec(stockRepositoryDormantSchema); err != nil {
			return err
		}
		old, err := readStockRepositoryDormantLink(tx, repoID)
		if err != nil {
			return err
		}
		if old.Revision != 0 && (old.PoolID != poolID || old.Provider != provider || old.HostID != current.HostID || old.EnrollmentID != current.ID || old.State != "linked") {
			return ErrBrokerConflict
		}
		if old.State == "linked" {
			out = old
			return nil
		}
		if err := sqliteAudit(tx, "stock_repository_dormant_linked", fmt.Sprintf("repository=%s pool=%s host=%s reason=%s", repoID, poolID, current.HostID, reason), now); err != nil {
			return err
		}
		out = StockRepositoryDormantLink{RepositoryID: repoID, PoolID: poolID, Provider: provider, HostID: current.HostID, EnrollmentID: current.ID, State: "linked"}
		if err := tx.QueryRow("SELECT last_insert_rowid()").Scan(&out.Revision); err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO stock_repository_dormant_links VALUES (?,?,?,?,?,?,'linked')`,
			repoID, poolID, provider, current.HostID, current.ID, out.Revision)
		return err
	})
	if err != nil {
		return StockRepositoryDormantLink{}, err
	}
	return out, nil
}

func (s *SQLiteStore) WithdrawStockRepositoryDormantLink(ctx context.Context, repoID string, revision int64, reason string) error {
	if !routeUUID(repoID) || revision <= 0 || !validAdminText(reason, 256) {
		return ErrDenied
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		old, err := readStockRepositoryDormantLink(tx, repoID)
		if err != nil {
			return err
		}
		if old.State != "linked" || old.Revision != revision {
			return ErrBrokerConflict
		}
		if err := sqliteAudit(tx, "stock_repository_dormant_withdrawn", fmt.Sprintf("repository=%s pool=%s reason=%s", repoID, old.PoolID, reason), s.now()); err != nil {
			return err
		}
		_, err = tx.Exec("UPDATE stock_repository_dormant_links SET state='withdrawn' WHERE repository_id=? AND revision=?", repoID, revision)
		return err
	})
}

func checkStockDormantPolicyEdit(tx *sql.Tx, next BrokerPolicy) error {
	var installed bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='stock_repository_dormant_links')").Scan(&installed); err != nil || !installed {
		return err
	}
	rows, err := tx.Query("SELECT repository_id,pool_id FROM stock_repository_dormant_links WHERE state='linked'")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var repoID, poolID string
		if err := rows.Scan(&repoID, &poolID); err != nil {
			return err
		}
		for _, repo := range next.Repositories {
			if repo.ID == repoID && !allPreparedSiblingPools(tx, repo) {
				return ErrDenied
			}
			for _, pool := range repo.Pools {
				if pool.ID == poolID {
					return ErrDenied
				}
			}
		}
	}
	return rows.Err()
}
