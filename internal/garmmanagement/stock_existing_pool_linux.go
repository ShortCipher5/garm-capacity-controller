package garmmanagement

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

const stockExistingPoolStageReason = "stage exact existing disabled stock repository pool"

type stockExistingPoolStage struct {
	Proof               StockRepositoryPoolProof `json:"proof"`
	GitHubRepositoryID  int64                    `json:"github_repository_id"`
	EnrollmentRequestID string                   `json:"enrollment_request_id"`
	ManagementIdentity  string                   `json:"management_identity"`
	JournalLineage      string                   `json:"journal_lineage"`
	SpecFingerprint     string                   `json:"spec_fingerprint"`
	PoolFingerprint     string                   `json:"pool_fingerprint"`
	Generation          uint64                   `json:"generation"`
}

func (m *Manager) stageExistingStockPool(ctx context.Context, w *StockRepositoryWriter, enrolled RepositoryEnrollment, selection StockExistingPoolSelection, key string, observeOnly bool) (StockRepositoryPoolProof, error) {
	proof := StockRepositoryPoolProof{RepositoryID: selection.RepositoryID, PoolID: selection.PoolID, GroupID: w.pool.GroupID, StageRequestID: key, Existing: true}
	if enrolled.RepositoryID != selection.RepositoryID || enrolled.Plan.GitHubRepositoryID != selection.GitHubRepositoryID || !enrolled.StockBindingObserved {
		return StockRepositoryPoolProof{}, ErrStagedPoolObservation
	}
	st, e := m.Status(ctx)
	if e != nil || st.WriteBlocked {
		return StockRepositoryPoolProof{}, ErrBlocked
	}
	observer, ok := m.remote.(disabledPoolObserver)
	if !ok {
		return StockRepositoryPoolProof{}, ErrStagedPoolObservation
	}
	got, e := observer.ObserveDisabledRepoPool(ctx, selection.RepositoryID, selection.PoolID, w.pool.Spec)
	if e != nil || got.ForgeEndpointName != w.recipe.EndpointName || got.Pool.Enabled || got.Pool.MinIdleRunners != 0 ||
		got.Pool.RepositoryID != selection.RepositoryID || got.Pool.ID != selection.PoolID || !validJournalLineage(got.Pool.Fingerprint) {
		return StockRepositoryPoolProof{}, ErrStagedPoolObservation
	}
	if e = w.check(ctx, enrolled.Plan); e != nil {
		return StockRepositoryPoolProof{}, e
	}
	rec := stockExistingPoolStage{proof, selection.GitHubRepositoryID, enrolled.RequestID, enrolled.ManagementIdentity, enrolled.JournalLineage,
		garmapi.DisabledPoolSpecFingerprint(w.pool.Spec), got.Pool.Fingerprint, got.Pool.Generation}
	hash, e := requestHash(key, proof.RepositoryID, rec.SpecFingerprint, "repository", stockExistingPoolStageReason, rec)
	if e != nil {
		return StockRepositoryPoolProof{}, e
	}
	payload := encoded(rec)
	e = m.journal.transaction(ctx, func(tx *sql.Tx) error {
		var pending int
		if tx.QueryRow("SELECT count(*) FROM intents WHERE state IN ('pending','unknown')").Scan(&pending) != nil {
			return ErrJournal
		}
		if pending != 0 {
			return ErrBlocked
		}
		var h, state string
		var raw []byte
		x := tx.QueryRow("SELECT request_hash,state,result_json FROM intents WHERE request_id=?", key).Scan(&h, &state, &raw)
		if x == nil {
			// The create and observe-existing paths share this slot. An old
			// creation outcome or changed observed identity cannot become an
			// adoption, even if the UUID appears in upstream reads.
			if h != hash || state != "confirmed" || !bytes.Equal(raw, payload) {
				return ErrRequestConflict
			}
			return nil
		}
		if !errors.Is(x, sql.ErrNoRows) {
			return ErrJournal
		}
		if observeOnly {
			return ErrStagedPoolObservation
		}
		t := timestamp()
		_, x = tx.Exec("INSERT INTO intents(request_id,request_hash,kind,target,expected,reason,role,before_json,desired_json,state,result_json,created_at,updated_at) VALUES(?,?,?,?,?,?,'management',?,?,'confirmed',?,?,?)",
			key, hash, "repository", proof.RepositoryID, rec.SpecFingerprint, stockExistingPoolStageReason, encoded(struct{}{}), payload, payload, t, t)
		if x != nil {
			return ErrJournal
		}
		return audit(tx, key, "stock_existing_disabled_pool_staged", payload)
	})
	if e != nil {
		return StockRepositoryPoolProof{}, e
	}
	return proof, nil
}

// Observe-only group intent must be anchored in the exact recorded existing
// pool, not a raw preceding browser payload or a matching upstream list.
func (m *Manager) validateStockExistingPoolBudget(ctx context.Context, w *StockRepositoryWriter, proof StockRepositoryPoolProof) error {
	var h, reason, state string
	var raw []byte
	if !stockExactUUID(proof.StageRequestID) || m.journal.db.QueryRowContext(ctx,
		"SELECT request_hash,reason,state,result_json FROM intents WHERE request_id=?", proof.StageRequestID).Scan(&h, &reason, &state, &raw) != nil {
		return ErrStagedPoolObservation
	}
	var r stockExistingPoolStage
	if state != "confirmed" || reason != stockExistingPoolStageReason || json.Unmarshal(raw, &r) != nil || !bytes.Equal(encoded(r), raw) || r.Proof != proof ||
		r.JournalLineage != m.journal.Lineage() || r.ManagementIdentity != m.remote.ManagementIdentity() || r.SpecFingerprint != garmapi.DisabledPoolSpecFingerprint(w.pool.Spec) ||
		!validJournalLineage(r.PoolFingerprint) {
		return ErrStagedPoolObservation
	}
	s := w.existingSelection(r.GitHubRepositoryID)
	key, e := requestHash(proof.StageRequestID, proof.RepositoryID, r.SpecFingerprint, "repository", reason, r)
	if s == nil || s.RepositoryID != proof.RepositoryID || s.PoolID != proof.PoolID || e != nil || key != h {
		return ErrStagedPoolObservation
	}
	return nil
}
