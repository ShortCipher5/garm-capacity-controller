package garmmanagement

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

const stageBudgetReason = "record staged group membership for disabled stock pool"

type stagedStockBudget struct {
	Protocol               string                   `json:"protocol"`
	Proof                  StockRepositoryPoolProof `json:"pool"`
	ReviewedPolicyRevision int64                    `json:"reviewed_policy_revision"`
	ManagementIdentity     string                   `json:"management_identity"`
	JournalLineage         string                   `json:"journal_lineage"`
}

func stagedStockBudgetKey(stage string) string {
	h := sha256.Sum256([]byte("stock-repository-disabled-budget-v1\x00" + stage))
	h[6] = (h[6] & 0x0f) | 0x80
	h[8] = (h[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

// RecordStockRepositoryBudget writes one durable staged membership. It never
// mutates the broker policy, installs routes, or contributes capacity. The
// live policy can change independently; future promotion must requalify.
func (m *Manager) RecordStockRepositoryBudget(ctx context.Context, pool StockRepositoryPoolProof, revision int64) error {
	w, ok := m.remote.(*StockRepositoryWriter)
	if !ok || !w.RepositoryEnrollmentEnabled() || w.pool == nil || pool.GroupID != w.pool.GroupID || revision < 0 || revision >= 1<<53 {
		return garmapi.ErrManagementUnsafe
	}
	if e := m.enter(ctx); e != nil {
		return e
	}
	defer m.leave()
	if pool.Existing {
		if e := m.validateStockExistingPoolBudget(ctx, w, pool); e != nil {
			return e
		}
	} else {
		stage, e := m.confirmedStage(ctx, pool.StageRequestID)
		if e != nil {
			return e
		}
		if stage.stage.Protocol != garmapi.StockDisabledPoolProtocol || stage.stage.PoolID != pool.PoolID || stage.stage.RepositoryID != pool.RepositoryID ||
			stage.stage.SpecFingerprint != garmapi.DisabledPoolSpecFingerprint(w.pool.Spec) {
			return ErrStagedPoolObservation
		}
	}
	want := stagedStockBudget{"stock-disabled-budget-stage-v1", pool, revision, m.remote.ManagementIdentity(), m.journal.Lineage()}
	id := stagedStockBudgetKey(pool.StageRequestID)
	expected := repositoryDigest(struct{ Pool StockRepositoryPoolProof }{pool})
	hash, e := requestHash(id, pool.RepositoryID, expected, "repository", stageBudgetReason, want)
	if e != nil {
		return e
	}
	record := encoded(want)
	return m.journal.transaction(ctx, func(tx *sql.Tx) error {
		var h, state string
		var raw []byte
		e := tx.QueryRow("SELECT request_hash,state,result_json FROM intents WHERE request_id=?", id).Scan(&h, &state, &raw)
		if e == nil {
			if h != hash || state != "confirmed" || !bytes.Equal(raw, record) {
				return ErrRequestConflict
			}
			return nil
		}
		if !errors.Is(e, sql.ErrNoRows) {
			return ErrJournal
		}
		var pending int
		if tx.QueryRow("SELECT count(*) FROM intents WHERE state IN ('pending','unknown')").Scan(&pending) != nil {
			return ErrJournal
		}
		if pending != 0 {
			return ErrBlocked
		}
		// There is no upstream dispatch. Publish the durable record and audit
		// together, avoiding a misleading pending hold if interrupted.
		t := timestamp()
		_, e = tx.Exec("INSERT INTO intents(request_id,request_hash,kind,target,expected,reason,role,before_json,desired_json,state,result_json,created_at,updated_at) VALUES(?,?,?,?,?,?,'management',?,?,'confirmed',?,?,?)",
			id, hash, "repository", pool.RepositoryID, expected, stageBudgetReason, encoded(struct{}{}), record, record, t, t)
		if e != nil {
			return ErrJournal
		}
		return audit(tx, id, "stock_repository_budget_staged", record)
	})
}

// WithReviewedStockBudget reacquires the stock/GitHub observations, then holds
// the management gate and a journal transaction through the separate ledger
// callback. The historical stage is a prerequisite, not the policy to apply.
func (m *Manager) WithReviewedStockBudget(ctx context.Context, id int64, revision string, fn func(admission.RepositoryPoolTarget) error) error {
	pool, e := m.StageStockRepositoryPool(ctx, id, revision, true)
	if e != nil {
		return e
	}
	if e = m.enter(ctx); e != nil {
		return e
	}
	defer m.leave()
	w, ok := m.remote.(*StockRepositoryWriter)
	if !ok || w.pool == nil || fn == nil {
		return ErrBlocked
	}
	return m.journal.transaction(ctx, func(tx *sql.Tx) error {
		var pending int
		if e := tx.QueryRow("SELECT count(*) FROM intents WHERE state IN ('pending','unknown')").Scan(&pending); e != nil || pending != 0 {
			return ErrBlocked
		}
		rec, e := m.confirmedStockBudget(tx, pool)
		if e != nil {
			return e
		}
		labels := ""
		if len(w.pool.WorkflowLabels) > 0 {
			labels = repositoryDigest(w.pool.WorkflowLabels)
		}
		return fn(admission.RepositoryPoolTarget{ExistingPool: pool.Existing, WorkflowLabelsDigest: labels, Repository: pool.RepositoryID, Pool: pool.PoolID, Group: pool.GroupID, Stage: pool.StageRequestID, Management: rec.ManagementIdentity, Journal: rec.JournalLineage, Recipe: revision, Provider: w.pool.Spec.ProviderName, GitHubID: id, StagedRevision: rec.ReviewedPolicyRevision, MaxRunners: int64(w.pool.Spec.MaxRunners)})
	})
}

// confirmedStockBudget authenticates the same retained enrollment proof on both sides
// of the independent ledger commit. Its record is not authority to enable a pool.
func (m *Manager) confirmedStockBudget(tx *sql.Tx, pool StockRepositoryPoolProof) (stagedStockBudget, error) {
	var hash, state string
	var raw []byte
	key := stagedStockBudgetKey(pool.StageRequestID)
	if e := tx.QueryRow("SELECT request_hash,state,result_json FROM intents WHERE request_id=? AND reason=?", key, stageBudgetReason).Scan(&hash, &state, &raw); e != nil {
		return stagedStockBudget{}, ErrStagedPoolObservation
	}
	var rec stagedStockBudget
	if state != "confirmed" || json.Unmarshal(raw, &rec) != nil || rec.Protocol != "stock-disabled-budget-stage-v1" || rec.Proof != pool || rec.ReviewedPolicyRevision < 0 || rec.ReviewedPolicyRevision >= 1<<53 || rec.ManagementIdentity != m.remote.ManagementIdentity() || rec.JournalLineage != m.journal.Lineage() || !bytes.Equal(encoded(rec), raw) {
		return stagedStockBudget{}, ErrStagedPoolObservation
	}
	want, e := requestHash(key, pool.RepositoryID, repositoryDigest(struct{ Pool StockRepositoryPoolProof }{pool}), "repository", stageBudgetReason, rec)
	if e != nil || want != hash {
		return stagedStockBudget{}, ErrStagedPoolObservation
	}
	return rec, nil
}
