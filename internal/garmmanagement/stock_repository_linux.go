package garmmanagement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

type GitHubRepositoryReviewer interface {
	Review(context.Context, int64) (demandrepair.RepositoryReview, error)
}
type WebhookSecretResolver func(context.Context) (string, error)

type StockRepositoryWriter struct {
	*garmapi.ManagementClient
	reviewer       GitHubRepositoryReviewer
	recipe         garmapi.StockRepositoryRecipe
	revision       string
	budgetRevision string
	secret         WebhookSecretResolver
	pool           *StockRepositoryPoolRecipe
}

func repositoryDigest(v any) string {
	raw, _ := json.Marshal(v)
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func NewStockRepositoryWriter(client *garmapi.ManagementClient, reader GitHubRepositoryReviewer, recipe garmapi.StockRepositoryRecipe, budgetRevision, revision string, secret WebhookSecretResolver) (*StockRepositoryWriter, error) {
	if !client.StockRepositoryEnrollmentEnabled() || reader == nil || !recipe.Valid() || secret == nil || !validJournalLineage(budgetRevision) || !validJournalLineage(revision) {
		return nil, garmapi.ErrManagementUnsafe
	}
	return &StockRepositoryWriter{ManagementClient: client, reviewer: reader, recipe: recipe, revision: repositoryDigest(struct {
		Recipe   garmapi.StockRepositoryRecipe
		Revision string
	}{recipe, revision}), budgetRevision: budgetRevision, secret: secret}, nil
}

func (s *StockRepositoryWriter) plan(ctx context.Context, id int64) (RepositoryLinkPlan, error) {
	r, e := s.reviewer.Review(ctx, id)
	if e != nil || ctx.Err() != nil || r.Archived || r.Disabled || r.Repository.ID != id || r.Repository.OwnerID <= 0 {
		return RepositoryLinkPlan{}, garmapi.ErrManagementConflict
	}
	p := RepositoryLinkPlan{ForgeIdentity: repositoryDigest("https://github.com"), GitHubRepositoryID: id, RecipeRevision: s.revision, BudgetRevision: s.budgetRevision, StockOwnerID: r.Repository.OwnerID, StockOwner: r.Repository.Owner, StockName: r.Repository.Name}
	if !p.valid() {
		return RepositoryLinkPlan{}, garmapi.ErrManagementUnsafe
	}
	return p, nil
}

func (s *StockRepositoryWriter) repositoryIdentity(p RepositoryLinkPlan) garmapi.StockRepositoryIdentity {
	return garmapi.StockRepositoryIdentity{Owner: p.StockOwner, Name: p.StockName}
}

func (s *StockRepositoryWriter) check(ctx context.Context, p RepositoryLinkPlan) error {
	got, e := s.plan(ctx, p.GitHubRepositoryID)
	if e != nil || got != p {
		return garmapi.ErrManagementConflict
	}
	return nil
}

func (s *StockRepositoryWriter) RepositoryEnrollmentEnabled() bool {
	return s != nil && s.StockRepositoryEnrollmentEnabled()
}
func (s *StockRepositoryWriter) ReviewRepositoryLink(ctx context.Context, p RepositoryLinkPlan) error {
	if e := s.check(ctx, p); e != nil {
		return e
	}
	return s.ReviewStockRepositoryCreate(ctx, s.repositoryIdentity(p), s.recipe)
}
func (s *StockRepositoryWriter) PostReviewedRepository(ctx context.Context, key string, p RepositoryLinkPlan) (string, error) {
	if key != p.operationKey(s.ManagementIdentity()) || s.check(ctx, p) != nil {
		return "", garmapi.ErrManagementNotDispatched
	}
	secret, e := s.secret(ctx)
	if e != nil || ctx.Err() != nil {
		return "", garmapi.ErrManagementNotDispatched
	}
	return s.PostStockRepository(ctx, s.repositoryIdentity(p), s.recipe, secret)
}

// Verify accessible stock observations without claiming that GARM persisted
// an immutable forge ID or a caller operation key. The existing single-writer
// contract and an acknowledged, stable slug are necessary prerequisites.
func (s *StockRepositoryWriter) verifyAcknowledgedStockRepository(ctx context.Context, r RepositoryEnrollment) error {
	p := r.Plan
	if r.RequestID != p.operationKey(s.ManagementIdentity()) || r.ManagementIdentity != s.ManagementIdentity() {
		return garmapi.ErrManagementUnsafe
	}
	if _, e := s.ReadStockRepository(ctx, r.RepositoryID, s.repositoryIdentity(p), s.recipe); e != nil {
		return e
	}
	return s.check(ctx, p)
}

type StockRepositoryReview struct {
	GitHubRepositoryID   string `json:"github_id"`
	GitHubOwnerID        string `json:"github_owner_id"`
	Owner                string `json:"owner"`
	Name                 string `json:"name"`
	Revision             string `json:"revision"`
	PoolStagingAvailable bool   `json:"pool_staging_available"`
	GroupID              string `json:"group_id,omitempty"`
	ExistingPoolID       string `json:"existing_pool_id,omitempty"`
	Readiness            string `json:"registration_readiness"`
}

const (
	stockReviewReady               = "ready"
	stockReviewAcknowledged        = "recorded"
	stockReviewReconcile           = "reconcile"
	stockReviewExistingUnconfirmed = "existing_unconfirmed"
	stockReviewDuplicate           = "duplicate"
	stockReviewGarmUnavailable     = "garm_unavailable"
	stockReviewSecretUnavailable   = "webhook_secret_unavailable"
)

func (m *Manager) ReviewStockRepository(ctx context.Context, id int64) (StockRepositoryReview, error) {
	with, ok := m.remote.(*StockRepositoryWriter)
	if !ok || !with.RepositoryEnrollmentEnabled() {
		return StockRepositoryReview{}, garmapi.ErrManagementDisabled
	}
	p, e := with.plan(ctx, id)
	if e != nil {
		return StockRepositoryReview{}, e
	}
	// A confirmed operation is reviewable without a duplicate scan. Unknown
	// outcomes stay distinct from an existing row or an incomplete preflight.
	v := StockRepositoryReview{GitHubRepositoryID: strconv.FormatInt(id, 10), GitHubOwnerID: strconv.FormatInt(p.StockOwnerID, 10), Owner: p.StockOwner, Name: p.StockName, Revision: with.reviewRevision(p)}
	if with.pool != nil {
		v.PoolStagingAvailable = true
		v.GroupID = with.pool.GroupID
		if x := with.existingSelection(id); x != nil {
			v.ExistingPoolID = x.PoolID
		}
	}
	if err := m.enter(ctx); err != nil {
		return StockRepositoryReview{}, err
	}
	defer m.leave()
	r, _, hash, err := m.linkIntent(p)
	if err != nil {
		return StockRepositoryReview{}, err
	}
	raw, seen, err := m.journal.replayWithRejectedRetry(ctx, r.RequestID, hash, r.stockRejectedRetry())
	switch {
	case err != nil && !errors.Is(err, ErrBlocked) && !errors.Is(err, ErrRequestConflict):
		return StockRepositoryReview{}, err
	case err != nil:
		v.Readiness = stockReviewReconcile
	case seen:
		existing, e := decodeEnrollment(raw, r, true)
		if e != nil || !existing.StockBindingObserved || with.verifyAcknowledgedStockRepository(ctx, existing) != nil || (v.ExistingPoolID != "" && with.existingSelection(id).RepositoryID != existing.RepositoryID) {
			v.Readiness = stockReviewReconcile
		} else {
			v.Readiness = stockReviewAcknowledged
		}
	case v.ExistingPoolID != "":
		v.Readiness = stockReviewExistingUnconfirmed
	default:
		state, e := m.Status(ctx)
		if e != nil {
			return StockRepositoryReview{}, e
		}
		if state.WriteBlocked {
			v.Readiness = stockReviewReconcile
			break
		}
		_, e = with.secret(ctx)
		if e != nil {
			v.Readiness = stockReviewSecretUnavailable
			break
		}
		// A changed GitHub identity must not be mislabeled as a stock
		// duplicate because both checks can return ErrManagementConflict.
		if e = with.check(ctx, p); e != nil {
			return StockRepositoryReview{}, e
		}
		e = with.ReviewStockRepositoryCreate(ctx, with.repositoryIdentity(p), with.recipe)
		switch {
		case errors.Is(e, garmapi.ErrManagementConflict):
			v.Readiness = stockReviewDuplicate
		case e != nil:
			v.Readiness = stockReviewGarmUnavailable
		default:
			v.Readiness = stockReviewReady
		}
	}
	if ctx.Err() != nil {
		return StockRepositoryReview{}, ctx.Err()
	}
	return v, nil
}

func (m *Manager) ConfirmStockRepository(ctx context.Context, id int64, revision string, recover bool) (RepositoryEnrollment, error) {
	with, ok := m.remote.(*StockRepositoryWriter)
	if !ok || !with.RepositoryEnrollmentEnabled() {
		return RepositoryEnrollment{}, garmapi.ErrManagementDisabled
	}
	p, e := with.plan(ctx, id)
	if e != nil || with.reviewRevision(p) != revision {
		return RepositoryEnrollment{}, garmapi.ErrManagementConflict
	}
	if selection := with.existingSelection(id); selection != nil {
		// A configured existing pool does not create a stock repository.
		found, e := m.RecoverReviewedRepository(ctx, p)
		if e != nil {
			return RepositoryEnrollment{}, e
		}
		// RecoverReviewedRepository already verified this exact stock observation.
		if found.RepositoryID != selection.RepositoryID || !found.StockBindingObserved {
			return RepositoryEnrollment{}, ErrStagedPoolObservation
		}
		return found, nil
	}
	if recover {
		return m.RecoverReviewedRepository(ctx, p)
	}

	return m.EnrollReviewedRepository(ctx, p)
}

func (m *Manager) StockRepositoryEnrollmentEnabled() bool {
	w, ok := m.remote.(*StockRepositoryWriter)
	return ok && w.RepositoryEnrollmentEnabled()
}

const stockPoolStageReason = "stage enrolled stock GitHub repository pool"

// Explicitly pin both stock UUIDs and the immutable GitHub repository ID.
// Selection never substitutes for the controller's original registration ACK.
type StockExistingPoolSelection struct {
	GitHubRepositoryID int64  `json:"github_repository_id"`
	RepositoryID       string `json:"repository_id"`
	PoolID             string `json:"pool_id"`
}

type StockRepositoryPoolRecipe struct {
	Spec           garmapi.DisabledPoolSpec    `json:"spec"`
	GroupID        string                      `json:"group_id"`
	WorkflowLabels []string                    `json:"reviewed_workflow_labels,omitempty"`
	Existing       *StockExistingPoolSelection `json:"existing_disabled_pool,omitempty"`
}

func (r StockRepositoryPoolRecipe) Canonical() (StockRepositoryPoolRecipe, error) {
	s, e := garmapi.CanonicalDisabledPoolSpec(r.Spec)
	if e != nil || s.TemplateID == 0 || !validUUID(r.GroupID) || r.GroupID == "00000000-0000-0000-0000-000000000000" {
		return StockRepositoryPoolRecipe{}, garmapi.ErrManagementUnsafe
	}
	labels, e := garmapi.ReviewStockWorkflowLabelCoverage(s, r.WorkflowLabels)
	if e != nil {
		return StockRepositoryPoolRecipe{}, e
	}
	r.Spec, r.WorkflowLabels = s, labels
	if r.Existing != nil {
		x := *r.Existing
		if x.GitHubRepositoryID <= 0 || !stockExactUUID(x.RepositoryID) || !stockExactUUID(x.PoolID) {
			return StockRepositoryPoolRecipe{}, garmapi.ErrManagementUnsafe
		}
		r.Existing = &x
	}
	return r, nil
}

func (s *StockRepositoryWriter) SetPoolRecipe(r StockRepositoryPoolRecipe) error {
	p, e := r.Canonical()
	if e != nil || !s.DisabledPoolCreationEnabled() || s.pool != nil {
		return garmapi.ErrManagementUnsafe
	}
	s.pool = &p
	// Keep the original registration receipt readable if an operator adds
	// a label check or exact existing-pool selection. The pool spec remains
	// bound to registration, and current review separately pins selection.
	registrationRecipe := p
	registrationRecipe.WorkflowLabels = nil
	registrationRecipe.Existing = nil
	s.budgetRevision = repositoryDigest(struct {
		Revision string
		Pool     StockRepositoryPoolRecipe
	}{s.budgetRevision, registrationRecipe})
	return nil
}

func stockExactUUID(id string) bool {
	return validUUID(id) && id != "00000000-0000-0000-0000-000000000000"
}
func (s *StockRepositoryWriter) existingSelection(id int64) *StockExistingPoolSelection {
	if s.pool != nil && s.pool.Existing != nil && s.pool.Existing.GitHubRepositoryID == id {
		return s.pool.Existing
	}
	return nil
}
func (s *StockRepositoryWriter) reviewRevision(p RepositoryLinkPlan) string {
	if selection := s.existingSelection(p.GitHubRepositoryID); selection != nil {
		return repositoryDigest(struct {
			Plan      RepositoryLinkPlan
			Selection StockExistingPoolSelection
		}{p, *selection})
	}
	return repositoryDigest(p)
}
func stagedRepositoryPoolKey(enrolled RepositoryEnrollment) string {
	h := sha256.Sum256([]byte("stock-repository-disabled-pool-v1\x00" + enrolled.RequestID))
	h[6] = (h[6] & 0x0f) | 0x80
	h[8] = (h[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

type StockRepositoryPoolProof struct {
	RepositoryID, PoolID, GroupID, StageRequestID string
	Existing                                      bool `json:"Existing,omitempty"`
}

// StageStockRepositoryPool either creates one fixed disabled pool or re-reads
// its original confirmed receipt. A pending/lost pool ACK never triggers a retry.
func (m *Manager) StageStockRepositoryPool(ctx context.Context, id int64, rev string, observeOnly bool) (StockRepositoryPoolProof, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	w, ok := m.remote.(*StockRepositoryWriter)
	if !ok || !w.RepositoryEnrollmentEnabled() || w.pool == nil {
		return StockRepositoryPoolProof{}, garmapi.ErrManagementDisabled
	}
	p, e := w.plan(ctx, id)
	if e != nil || w.reviewRevision(p) != rev {
		return StockRepositoryPoolProof{}, garmapi.ErrManagementConflict
	}
	if e := m.enter(ctx); e != nil {
		return StockRepositoryPoolProof{}, e
	}
	defer m.leave()
	r, _, hash, e := m.linkIntent(p)
	if e != nil {
		return StockRepositoryPoolProof{}, e
	}
	raw, ok, e := m.journal.replay(ctx, r.RequestID, hash)
	if e != nil {
		return StockRepositoryPoolProof{}, e
	}
	if !ok {
		return StockRepositoryPoolProof{}, ErrBlocked
	}
	enrolled, e := decodeEnrollment(raw, r, true)
	if e != nil {
		return StockRepositoryPoolProof{}, e
	}
	before, e := w.ReadStockRepository(ctx, enrolled.RepositoryID, w.repositoryIdentity(p), w.recipe)
	if e != nil {
		return StockRepositoryPoolProof{}, e
	}
	selection := w.existingSelection(id)
	var scoped *garmapi.ManagementClient
	if selection != nil {
		scoped, e = w.StockExistingRepositoryPoolScope(enrolled.RepositoryID)
	} else {
		scoped, e = w.StockNewRepositoryPoolScope(enrolled.RepositoryID)
	}
	if e != nil {
		return StockRepositoryPoolProof{}, e
	}
	// Reuse the existing #412 transaction, serializer, receipt and verification
	// routines. The parent gate remains held and the journal binding is unchanged.
	child, e := New(scoped, m.journal)
	if e != nil {
		return StockRepositoryPoolProof{}, e
	}
	stageKey := stagedRepositoryPoolKey(enrolled)
	if selection != nil {
		return child.stageExistingStockPool(ctx, w, enrolled, *selection, stageKey, observeOnly)
	}
	_, observeErr := child.confirmedStage(ctx, stageKey)
	if observeErr != nil && !observeOnly {
		// The initial GitHub review preceded the stock repository read.
		// Recheck after that read before starting a new staging write.
		if e = w.check(ctx, enrolled.Plan); e != nil {
			return StockRepositoryPoolProof{}, e
		}
		recovered, e := child.recoverStockOnboardingPool(ctx, scoped, w, enrolled, before.Fingerprint)
		if e != nil {
			return StockRepositoryPoolProof{}, e
		}
		if !recovered {
			_, e = child.createDisabledPool(ctx, stageKey, enrolled.RepositoryID, before.Fingerprint, w.pool.Spec, stockPoolStageReason, true)
			if e != nil {
				return StockRepositoryPoolProof{}, e
			}
		}
	}
	facts, e := child.ConfirmedDisabledPool(ctx, stageKey)
	if e != nil || facts.Protocol != garmapi.StockDisabledPoolProtocol || facts.RepositoryID != enrolled.RepositoryID || facts.ForgeEndpointName != w.recipe.EndpointName || facts.Enabled || facts.SpecFingerprint != garmapi.DisabledPoolSpecFingerprint(w.pool.Spec) {
		return StockRepositoryPoolProof{}, ErrStagedPoolObservation
	}
	// As for the existing-pool path, require the GitHub identity to remain
	// observable across the exact pool read. A lost grant or rename does
	// not erase the historical ACK or authorize another POST.
	if e = w.check(ctx, enrolled.Plan); e != nil {
		return StockRepositoryPoolProof{}, e
	}
	return StockRepositoryPoolProof{RepositoryID: facts.RepositoryID, PoolID: facts.PoolID, GroupID: w.pool.GroupID, StageRequestID: facts.RequestID}, nil
}
