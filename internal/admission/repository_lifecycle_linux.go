//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"
)

var (
	ErrRepositoryNotLinked     = errors.New("repository is not linked in controller broker policy")
	ErrRepositoryUnlinkBlocked = errors.New("repository controller unlink blocked by active charges, inventory, groups, or non-zero caps")
)

const repositoryUnlinkSchemaSQL = `
CREATE TABLE IF NOT EXISTS repository_unlinks (
	repository_id TEXT NOT NULL,
	unlinked_at TEXT NOT NULL,
	reason TEXT NOT NULL,
	removed_pools TEXT NOT NULL,
	PRIMARY KEY (repository_id, unlinked_at)
) STRICT;
`

// RepositoryLifecycleSummary summarizes a repository's controller-side policy
// state, linked pools, active/unknown runner charges, group references, and
// safe controller-unlink readiness.
type RepositoryLifecycleSummary struct {
	RepositoryID        string   `json:"repository_id"`
	PolicyRevision      int64    `json:"policy_revision"`
	InBrokerPolicy      bool     `json:"in_broker_policy"`
	Weight              uint32   `json:"weight,omitempty"`
	MaxRunners          int64    `json:"max_runners"`
	ClaimsPaused        bool     `json:"claims_paused"`
	Pools               []string `json:"pools"`
	Groups              []string `json:"groups"`
	ActiveReservations  int      `json:"active_reservations"`
	UnknownReservations int      `json:"unknown_reservations"`
	InventoryCount      int      `json:"inventory_count"`
	UnusedGrants        int      `json:"unused_grants"`
	UnlinkRecorded      bool     `json:"unlink_recorded"`
	UnlinkBlockers      []string `json:"unlink_blockers"`
	UnlinkReady         bool     `json:"unlink_ready"`
	UnlinkNotice        string   `json:"unlink_notice"`
}

// ReadRepositoryLifecycle returns a read-only summary of a repository's
// controller-side links, active charges, and unlink blockers.
func (s *SQLiteStore) ReadRepositoryLifecycle(ctx context.Context, repoID string) (RepositoryLifecycleSummary, error) {
	var out RepositoryLifecycleSummary
	if !routeUUID(repoID) {
		return out, ErrDenied
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		bp, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		out = RepositoryLifecycleSummary{
			RepositoryID:   repoID,
			PolicyRevision: bp.Revision,
			Pools:          []string{},
			Groups:         []string{},
			UnlinkBlockers: []string{},
			UnlinkNotice: "Controller unlink removes this repository and its pool caps from controller policy while " +
				"preserving audit history. It does not remove the GARM registration and never deletes the GitHub repository.",
		}
		var matched *BrokerRepositoryPolicy
		for i := range bp.Repositories {
			if bp.Repositories[i].ID == repoID {
				matched = &bp.Repositories[i]
				break
			}
		}
		if matched == nil {
			var installed bool
			if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='repository_unlinks')").Scan(&installed); err != nil {
				return err
			}
			if installed {
				if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM repository_unlinks WHERE repository_id=?)", repoID).Scan(&out.UnlinkRecorded); err != nil {
					return err
				}
			}
			out.UnlinkBlockers = append(out.UnlinkBlockers, "Repository is not currently linked in controller broker policy.")
			return nil
		}
		out.InBrokerPolicy = true
		out.Weight = matched.Weight
		out.MaxRunners = matched.MaxRunners
		allZero := matched.MaxRunners == 0
		poolSet := make(map[string]bool, len(matched.Pools))
		for _, p := range matched.Pools {
			out.Pools = append(out.Pools, p.ID)
			poolSet[p.ID] = true
			if p.MaxRunners > 0 || p.WarmIdle > 0 {
				allZero = false
			}
		}
		sort.Strings(out.Pools)
		out.ClaimsPaused = allZero

		for _, g := range bp.Groups {
			if slices.Contains(g.Repositories, repoID) {
				out.Groups = append(out.Groups, g.ID)
				continue
			}
			for _, pid := range g.Pools {
				if poolSet[pid] {
					out.Groups = append(out.Groups, g.ID)
					break
				}
			}
		}
		sort.Strings(out.Groups)

		for _, pid := range out.Pools {
			rows, err := tx.QueryContext(ctx, "SELECT r.state FROM reservations r LEFT JOIN releases x USING(request_key) WHERE r.pool=? AND x.request_key IS NULL", pid)
			if err != nil {
				return err
			}
			for rows.Next() {
				var state string
				if err := rows.Scan(&state); err != nil {
					rows.Close()
					return err
				}
				if state == "unknown" || state == "failed" {
					out.UnknownReservations++
				} else {
					out.ActiveReservations++
				}
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			var inv int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM inventory WHERE pool=?", pid).Scan(&inv); err != nil {
				return err
			}
			out.InventoryCount += inv
		}

		out.UnusedGrants, err = repositoryUnusedGrants(tx, poolSet)
		if err != nil {
			return err
		}
		out.UnlinkBlockers = computeRepositoryUnlinkBlockers(out)
		out.UnlinkReady = len(out.UnlinkBlockers) == 0
		return nil
	})
	return out, err
}

func computeRepositoryUnlinkBlockers(s RepositoryLifecycleSummary) []string {
	if !s.InBrokerPolicy {
		return []string{"Repository is not currently linked in controller broker policy."}
	}
	blockers := []string{}
	if !s.ClaimsPaused {
		blockers = append(blockers, "Pause/drain repository claims first (set repository and pool caps and warm-idle targets to 0).")
	}
	if s.ActiveReservations > 0 {
		blockers = append(blockers, fmt.Sprintf("%d active runner reservation(s) remain charged on linked pool(s).", s.ActiveReservations))
	}
	if s.UnknownReservations > 0 {
		blockers = append(blockers, fmt.Sprintf("%d unknown/failed reservation(s) remain charged pending authoritative reconciliation.", s.UnknownReservations))
	}
	if s.InventoryCount > 0 {
		blockers = append(blockers, fmt.Sprintf("%d live inventory resource(s) are still observed on linked pool(s).", s.InventoryCount))
	}
	if s.UnusedGrants > 0 {
		blockers = append(blockers, fmt.Sprintf("%d unused broker grant(s) remain charged until durable settlement.", s.UnusedGrants))
	}
	if len(s.Groups) > 0 {
		blockers = append(blockers, fmt.Sprintf("Linked pool(s) are still assigned to %d server group(s): %s.", len(s.Groups), joinSorted(s.Groups)))
	}
	return blockers
}

func joinSorted(items []string) string {
	cp := slices.Clone(items)
	sort.Strings(cp)
	out := ""
	for i, v := range cp {
		if i > 0 {
			out += ", "
		}
		out += v
	}
	return out
}

// PauseRepositoryClaims atomically sets a repository's max_runners and all its
// linked pools' max_runners and warm_idle targets to 0 inside a single
// BEGIN IMMEDIATE transaction with optimistic revision check. Existing runners
// remain charged until authoritative reconciliation proves absence.
func (s *SQLiteStore) PauseRepositoryClaims(ctx context.Context, revision int64, repoID, reason string) (int64, error) {
	if !routeUUID(repoID) || !validAdminText(reason, 256) || revision < 0 || revision >= 9007199254740990 {
		return 0, ErrDenied
	}
	var nextRev int64
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		old, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		if old.Revision != revision {
			return ErrBrokerConflict
		}
		found := false
		for i := range old.Repositories {
			if old.Repositories[i].ID == repoID {
				found = true
				old.Repositories[i].MaxRunners = 0
				for j := range old.Repositories[i].Pools {
					old.Repositories[i].Pools[j].MaxRunners = 0
					old.Repositories[i].Pools[j].WarmIdle = 0
				}
				break
			}
		}
		if !found {
			return ErrRepositoryNotLinked
		}
		if err := ValidateBrokerPolicy(old); err != nil {
			return err
		}
		body, err := json.Marshal(old.Repositories)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, "UPDATE broker_policy SET revision=revision+1,document=? WHERE id=1 AND revision=?", body, revision)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrBrokerConflict
		}
		nextRev = revision + 1
		return sqliteAudit(tx, "repository_claims_paused", fmt.Sprintf("repository=%s reason=%s", repoID, reason), s.now())
	})
	return nextRev, err
}

// UnlinkRepository explicitly removes a paused, zero-charge, ungrouped
// repository from controller broker_policy in one BEGIN IMMEDIATE transaction.
// It preserves full audit history, records a durable repository_unlinks row,
// does NOT contact GARM, and NEVER deletes the GitHub repository.
func (s *SQLiteStore) UnlinkRepository(ctx context.Context, revision int64, repoID, reason string) (int64, error) {
	if !routeUUID(repoID) || !validAdminText(reason, 256) || revision < 0 || revision >= 9007199254740990 {
		return 0, ErrDenied
	}
	var nextRev int64
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		old, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		if old.Revision != revision {
			return ErrBrokerConflict
		}
		idx := -1
		for i := range old.Repositories {
			if old.Repositories[i].ID == repoID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return ErrRepositoryNotLinked
		}
		target := old.Repositories[idx]
		if target.MaxRunners > 0 {
			return ErrRepositoryUnlinkBlocked
		}
		poolIDs := make([]string, 0, len(target.Pools))
		poolSet := make(map[string]bool, len(target.Pools))
		for _, p := range target.Pools {
			if p.MaxRunners > 0 || p.WarmIdle > 0 {
				return ErrRepositoryUnlinkBlocked
			}
			poolIDs = append(poolIDs, p.ID)
			poolSet[p.ID] = true
		}
		sort.Strings(poolIDs)
		for _, g := range old.Groups {
			if slices.Contains(g.Repositories, repoID) {
				return ErrRepositoryUnlinkBlocked
			}
			for _, pid := range g.Pools {
				if poolSet[pid] {
					return ErrRepositoryUnlinkBlocked
				}
			}
		}
		for _, pid := range poolIDs {
			var active int
			if err := tx.QueryRowContext(ctx, `SELECT
				(SELECT count(*) FROM reservations r LEFT JOIN releases x USING(request_key) WHERE r.pool=? AND x.request_key IS NULL) +
				(SELECT count(*) FROM inventory WHERE pool=?)`, pid, pid).Scan(&active); err != nil {
				return err
			}
			if active > 0 {
				return ErrRepositoryUnlinkBlocked
			}
		}

		grants, err := repositoryUnusedGrants(tx, poolSet)
		if err != nil {
			return err
		}
		if grants != 0 {
			return ErrRepositoryUnlinkBlocked
		}

		updatedRepos := make([]BrokerRepositoryPolicy, 0, len(old.Repositories)-1)
		updatedRepos = append(updatedRepos, old.Repositories[:idx]...)
		updatedRepos = append(updatedRepos, old.Repositories[idx+1:]...)
		old.Repositories = updatedRepos
		if err := ValidateBrokerPolicy(old); err != nil {
			return err
		}
		body, err := json.Marshal(old.Repositories)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, "UPDATE broker_policy SET revision=revision+1,document=? WHERE id=1 AND revision=?", body, revision)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrBrokerConflict
		}
		if _, err := tx.ExecContext(ctx, repositoryUnlinkSchemaSQL); err != nil {
			return err
		}
		now := s.now().UTC()
		poolsJSON, _ := json.Marshal(poolIDs)
		if _, err := tx.ExecContext(ctx, `INSERT INTO repository_unlinks(repository_id,unlinked_at,reason,removed_pools) VALUES(?,?,?,?)`,
			repoID, now.Format(time.RFC3339Nano), reason, string(poolsJSON)); err != nil {
			return err
		}
		nextRev = revision + 1
		return sqliteAudit(tx, "repository_unlinked", repoID, now)
	})
	return nextRev, err
}

func repositoryUnusedGrants(tx *sql.Tx, pools map[string]bool) (int, error) {
	grants, err := sqliteBrokerGrants(tx)
	if err != nil {
		return 0, err
	}
	var count int
	for _, grant := range grants {
		if grant.State == "unused" && pools[grant.Spec.Authority.PoolID] {
			count++
		}
	}
	return count, nil
}
