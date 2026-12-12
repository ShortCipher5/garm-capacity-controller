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
	ErrRepositoryResumeUnavailable = errors.New("no saved limits for the current repository pause")
	ErrRepositoryNotLinked         = errors.New("repository is not linked in controller broker policy")
	ErrRepositoryUnlinkBlocked     = errors.New("repository controller unlink blocked by active charges, inventory, groups, or non-zero caps")
)

const repositoryPauseSchemaSQL = `
CREATE TABLE IF NOT EXISTS repository_pause_limits (
	repository_id TEXT PRIMARY KEY NOT NULL,
	document BLOB NOT NULL
) STRICT;`

func hasRepositoryPauseLimits(tx *sql.Tx) (bool, error) {
	var exists bool
	err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='repository_pause_limits')").Scan(&exists)
	return exists, err
}

func savedRepositoryLimits(tx *sql.Tx, repoID string) (*BrokerRepositoryPolicy, error) {
	exists, err := hasRepositoryPauseLimits(tx)
	if err != nil || !exists {
		return nil, err
	}
	var body []byte
	err = tx.QueryRow("SELECT document FROM repository_pause_limits WHERE repository_id=?", repoID).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var saved BrokerRepositoryPolicy
	if err := json.Unmarshal(body, &saved); err != nil || saved.ID != repoID || saved.MaxRunners < 1 ||
		ValidateBrokerPolicy(BrokerPolicy{Repositories: []BrokerRepositoryPolicy{saved}}) != nil {
		return nil, ErrDenied
	}
	return &saved, nil
}

func sameRepositoryPolicy(a, b BrokerRepositoryPolicy) bool {
	return a.ID == b.ID && a.Weight == b.Weight && a.Priority == b.Priority && a.MaxRunners == b.MaxRunners && slices.Equal(a.Pools, b.Pools)
}

// The general settings editor may remove a paused, uncharged pool assignment.
// Persisted repositories use the dedicated unlink action so its preconditions
// and audit record cannot be bypassed by replacing the policy document.
func checkManagedPoolDetachment(ctx context.Context, tx *sql.Tx, old, next BrokerPolicy) error {
	owners := map[string]string{}
	repos := map[string]bool{}
	for _, repo := range next.Repositories {
		repos[repo.ID] = true
		for _, pool := range repo.Pools {
			owners[pool.ID] = repo.ID
		}
	}
	removed := map[string]bool{}
	for _, repo := range old.Repositories {
		if !repos[repo.ID] {
			return ErrRepositoryUnlinkBlocked
		}
		for _, pool := range repo.Pools {
			if owners[pool.ID] == repo.ID {
				continue
			}
			if pool.MaxRunners != 0 || pool.WarmIdle != 0 || owners[pool.ID] != "" {
				return ErrRepositoryUnlinkBlocked
			}
			var held bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
				SELECT 1 FROM reservations r LEFT JOIN releases x USING(request_key)
				WHERE r.pool=? AND x.request_key IS NULL UNION ALL SELECT 1 FROM inventory WHERE pool=?)`, pool.ID, pool.ID).Scan(&held); err != nil {
				return err
			}
			if held {
				return ErrRepositoryUnlinkBlocked
			}
			removed[pool.ID] = true
		}
	}
	if len(removed) > 0 {
		grants, preparations, err := repositoryOutstandingCharges(tx, removed)
		if err != nil {
			return err
		}
		if grants > 0 || preparations > 0 {
			return ErrRepositoryUnlinkBlocked
		}
	}
	return nil
}

// Discard saved limits after an explicit edit/removal of that repository. An
// unrelated edit can advance the policy revision without losing another pause.
func invalidateEditedRepositoryPauses(tx *sql.Tx, before, after BrokerPolicy) error {
	exists, err := hasRepositoryPauseLimits(tx)
	if err != nil || !exists {
		return err
	}
	current := make(map[string]BrokerRepositoryPolicy, len(after.Repositories))
	for _, repo := range after.Repositories {
		current[repo.ID] = repo
	}
	for _, repo := range before.Repositories {
		if !sameRepositoryPolicy(repo, current[repo.ID]) {
			if _, err := tx.Exec("DELETE FROM repository_pause_limits WHERE repository_id=?", repo.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func pausedRepositoryPolicy(repo BrokerRepositoryPolicy) BrokerRepositoryPolicy {
	repo.MaxRunners = 0
	repo.Pools = slices.Clone(repo.Pools)
	for i := range repo.Pools {
		repo.Pools[i].MaxRunners = 0
		repo.Pools[i].WarmIdle = 0
		repo.Pools[i].MinPrepared = 0
	}
	return repo
}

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
	RepositoryID        string                  `json:"repository_id"`
	PolicyRevision      int64                   `json:"policy_revision"`
	InBrokerPolicy      bool                    `json:"in_broker_policy"`
	Weight              uint32                  `json:"weight,omitempty"`
	MaxRunners          int64                   `json:"max_runners"`
	ResumeLimits        *BrokerRepositoryPolicy `json:"resume_limits,omitempty"`
	ClaimsPaused        bool                    `json:"claims_paused"`
	Pools               []string                `json:"pools"`
	Groups              []string                `json:"groups"`
	ActiveReservations  int                     `json:"active_reservations"`
	UnknownReservations int                     `json:"unknown_reservations"`
	InventoryCount      int                     `json:"inventory_count"`
	UnusedGrants        int                     `json:"unused_grants"`
	Preparations        int                     `json:"preparations,omitempty"`
	UnlinkRecorded      bool                    `json:"unlink_recorded"`
	UnlinkBlockers      []string                `json:"unlink_blockers"`
	UnlinkReady         bool                    `json:"unlink_ready"`
	UnlinkNotice        string                  `json:"unlink_notice"`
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
		if allZero {
			saved, err := savedRepositoryLimits(tx, repoID)
			if err != nil {
				return err
			}
			if saved != nil && sameRepositoryPolicy(*matched, pausedRepositoryPolicy(*saved)) {
				out.ResumeLimits = saved
			}
		}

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

		out.UnusedGrants, out.Preparations, err = repositoryOutstandingCharges(tx, poolSet)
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
	if s.Preparations > 0 {
		blockers = append(blockers, fmt.Sprintf("%d unregistered preparation(s) remain charged pending verified withdrawal.", s.Preparations))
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
	return s.changeRepositoryClaims(ctx, revision, repoID, reason, false)
}

// ResumeRepositoryClaims restores exactly the limits saved by the pause
// operation and never enables a native pool or releases an existing charge.
func (s *SQLiteStore) ResumeRepositoryClaims(ctx context.Context, revision int64, repoID, reason string) (int64, error) {
	return s.changeRepositoryClaims(ctx, revision, repoID, reason, true)
}

func (s *SQLiteStore) changeRepositoryClaims(ctx context.Context, revision int64, repoID, reason string, resume bool) (int64, error) {
	if !routeUUID(repoID) || !validAdminText(reason, 256) || revision < 0 || revision >= 9007199254740990 {
		return 0, ErrDenied
	}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		return s.changeRepositoryClaimsTx(ctx, tx, revision, repoID, reason, resume)
	})
	if err != nil {
		return 0, err
	}
	return revision + 1, nil
}

func (s *SQLiteStore) changeRepositoryClaimsTx(ctx context.Context, tx *sql.Tx, revision int64, repoID, reason string, resume bool) error {
	old, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return err
	}
	if old.Revision != revision {
		return ErrBrokerConflict
	}
	i := slices.IndexFunc(old.Repositories, func(repo BrokerRepositoryPolicy) bool { return repo.ID == repoID })
	if i < 0 {
		return ErrRepositoryNotLinked
	}
	current := old.Repositories[i]
	action := "repository_claims_paused"
	if resume {
		saved, err := savedRepositoryLimits(tx, repoID)
		if err != nil {
			return err
		}
		if saved == nil || !sameRepositoryPolicy(current, pausedRepositoryPolicy(*saved)) {
			return ErrRepositoryResumeUnavailable
		}
		var activation *Tier1ActivationSpec
		for _, pool := range saved.Pools {
			if pool.MinPrepared == 0 {
				continue
			}
			if !s.ActiveTier1WriterBound() {
				return ErrDenied
			}
			if activation == nil {
				act, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
				if err != nil {
					return err
				}
				activation = &act.Spec
			}
			birth, ok := activation.CommissionedBirthScope(pool.ID)
			if !ok || birth.Scope.RepositoryID != repoID || !activation.CanPrepareDirPool(pool.ID) {
				return ErrDenied
			}
		}
		old.Repositories[i] = *saved
		action = "repository_claims_resumed"
		if _, err := tx.Exec("DELETE FROM repository_pause_limits WHERE repository_id=?", repoID); err != nil {
			return err
		}
	} else {
		if current.MaxRunners == 0 {
			return ErrBrokerConflict
		}
		if _, err := tx.Exec(repositoryPauseSchemaSQL); err != nil {
			return err
		}
		body, err := json.Marshal(current)
		if err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT OR REPLACE INTO repository_pause_limits(repository_id,document) VALUES(?,?)", repoID, body); err != nil {
			return err
		}
		old.Repositories[i] = pausedRepositoryPolicy(current)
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
	return sqliteAudit(tx, action, fmt.Sprintf("repository=%s reason=%s", repoID, reason), s.now())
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

		grants, preparations, err := repositoryOutstandingCharges(tx, poolSet)
		if err != nil {
			return err
		}
		if grants != 0 || preparations != 0 {
			return ErrRepositoryUnlinkBlocked
		}

		updatedRepos := make([]BrokerRepositoryPolicy, 0, len(old.Repositories)-1)
		updatedRepos = append(updatedRepos, old.Repositories[:idx]...)
		updatedRepos = append(updatedRepos, old.Repositories[idx+1:]...)
		if exists, err := hasRepositoryPauseLimits(tx); err != nil {
			return err
		} else if exists {
			if _, err := tx.Exec("DELETE FROM repository_pause_limits WHERE repository_id=?", repoID); err != nil {
				return err
			}
		}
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

func repositoryOutstandingCharges(tx *sql.Tx, pools map[string]bool) (unused, preparations int, err error) {
	grants, err := sqliteBrokerGrants(tx)
	if err != nil {
		return 0, 0, err
	}
	rows, err := readDirPreparations(tx)
	if err != nil {
		return 0, 0, err
	}
	for _, row := range rows {
		if pools[row.Pool] {
			preparations++
		}
	}
	for _, grant := range grants {
		if grant.State == "unused" && pools[grant.Spec.Authority.PoolID] {
			unused++
		}
	}
	return unused, preparations, nil
}
