package garmmanagement

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

const stockPoolEnableReason = "enable promoted stock repository pool when a qualified activation adapter exists"

// stagedStockPoolEnable is the durable, unresolved intent to enable one
// promoted pool. It captures the exact pool scope and the committed membership
// digest, and never carries an upstream dispatch on this release: the record
// stays pending and holds the journal's single unresolved-write slot until a
// future qualified activation adapter resolves it.
type stagedStockPoolEnable struct {
	Protocol           string                   `json:"protocol"`
	Proof              StockRepositoryPoolProof `json:"pool"`
	Membership         string                   `json:"membership_digest"`
	PolicyRevision     int64                    `json:"policy_revision"`
	ManagementIdentity string                   `json:"management_identity"`
	JournalLineage     string                   `json:"journal_lineage"`
}

func stockRepositoryPoolEnableKey(stage string) string {
	h := sha256.Sum256([]byte("stock-repository-pool-enable-v1\x00" + stage))
	h[6] = (h[6] & 0x0f) | 0x80
	h[8] = (h[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

// RecordStockRepositoryPoolEnable journals one unresolved enable intent after
// a successful membership commit, without dispatching anything upstream. The
// identical record returns the prior durable intent (no double-entry, across
// restarts); a changed record for the same stage conflicts. While the intent
// is pending it occupies the journal's single unresolved-write slot, so a
// promoted-but-not-yet-enabled pool stops further journaled writes until a
// qualified adapter settles it.
func (m *Manager) RecordStockRepositoryPoolEnable(ctx context.Context, pool StockRepositoryPoolProof, membership string, policyRevision int64) (Intent, error) {
	w, ok := m.remote.(*StockRepositoryWriter)
	if !ok || !w.RepositoryEnrollmentEnabled() || w.pool == nil || pool.GroupID != w.pool.GroupID ||
		!stockExactUUID(pool.RepositoryID) || !stockExactUUID(pool.PoolID) || !stockExactUUID(pool.StageRequestID) ||
		!validJournalLineage(membership) || policyRevision < 0 || policyRevision >= 1<<53 {
		return Intent{}, garmapi.ErrManagementUnsafe
	}
	if e := m.enter(ctx); e != nil {
		return Intent{}, e
	}
	defer m.leave()
	want := stagedStockPoolEnable{"stock-repository-pool-enable-v1", pool, membership, policyRevision, m.remote.ManagementIdentity(), m.journal.Lineage()}
	id := stockRepositoryPoolEnableKey(pool.StageRequestID)
	hash, e := requestHash(id, pool.PoolID, membership, "pool", stockPoolEnableReason, want)
	if e != nil {
		return Intent{}, e
	}
	record := encoded(want)
	var out Intent
	e = m.journal.transaction(ctx, func(tx *sql.Tx) error {
		var existingHash, state string
		err := tx.QueryRow("SELECT request_hash,state FROM intents WHERE request_id=?", id).Scan(&existingHash, &state)
		if err == nil {
			if existingHash != hash {
				return ErrRequestConflict
			}
			out, err = scanIntent(tx.QueryRow("SELECT "+intentColumns+" FROM intents WHERE request_id=?", id))
			return err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return ErrJournal
		}
		var pending int
		if tx.QueryRow("SELECT count(*) FROM intents WHERE state IN ('pending','unknown')").Scan(&pending) != nil {
			return ErrJournal
		}
		if pending != 0 {
			return ErrBlocked
		}
		stage, e := m.confirmedStockBudget(tx, pool)
		if e != nil || policyRevision <= stage.ReviewedPolicyRevision {
			return ErrStagedPoolObservation
		}
		// There is no upstream dispatch to bracket; publish the pending intent
		// and its audit in one transaction so an interruption never leaves a
		// half-recorded activation todo.
		t := timestamp()
		if _, e := tx.Exec("INSERT INTO intents(request_id,request_hash,kind,target,expected,reason,role,before_json,desired_json,state,created_at,updated_at) VALUES(?,?,?,?,?,?,'management',?,?,'pending',?,?)",
			id, hash, "pool", pool.PoolID, membership, stockPoolEnableReason, encoded(struct{}{}), record, t, t); e != nil {
			return ErrJournal
		}
		if e := audit(tx, id, "repository_pool_enable_intended", record); e != nil {
			return ErrJournal
		}
		out, e = scanIntent(tx.QueryRow("SELECT "+intentColumns+" FROM intents WHERE request_id=?", id))
		return e
	})
	if e != nil {
		return Intent{}, e
	}
	return out, nil
}
