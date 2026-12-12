//go:build linux

package garmmanagement

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

var ErrTier2StockStageUnavailable = errors.New("reviewed stock staging unavailable; no repository was adopted")

// Tier2StockStageScope is startup-owned. A browser may select a configured
// scope, but may not supply these pins, credentials, IDs or the spec.
type Tier2StockStageScope struct {
	OriginRequestID, RepositoryID, ForgeEndpoint string
	// Additional host routes on this repository have a protected recipe UUID.
	// The primary route retains its original unqualified stage identity.
	PoolRecipeID, HostID string
	Spec                 garmapi.DisabledPoolSpec
	ManualHandoff        *StockRepositoryHandoff
}

// ReviewedTier2StockStager holds a dedicated, commissioned manager. It can
// stage one disabled pool on an already acknowledged original repository.
// It does not have a registration, activation, or general settings method.
type ReviewedTier2StockStager struct {
	reader, manager *Manager
	github          *demandobserver.RepositoryIdentityReader
	scope           Tier2StockStageScope
	stageID         string
}

type Tier2StockStageReview struct {
	owner   *ReviewedTier2StockStager
	origin  registrationOriginRecord
	summary Tier2StockStageSummary
}

type Tier2StockStageSummary struct {
	RepositoryID, StageID, ProviderName, ForgeEndpoint string
	RepositoryFingerprint, SpecFingerprint             string
	GitHubID, GitHubOwnerID                            int64
	Owner, Name                                        string
	CredentialName                                     string
	CredentialID                                       uint64
	ExpiresAt                                          time.Time
}

func (r Tier2StockStageReview) Summary() Tier2StockStageSummary { return r.summary }

func NewReviewedTier2StockStager(reader, m *Manager, github *demandobserver.RepositoryIdentityReader, scope Tier2StockStageScope) (*ReviewedTier2StockStager, error) {
	if reader == nil || m == nil || reader == m || m.journal == nil || reader.journal != m.journal || github == nil || !originUUID(scope.OriginRequestID) ||
		!originUUID(scope.RepositoryID) || !originText(scope.ForgeEndpoint, 128) ||
		(scope.PoolRecipeID != "" || scope.HostID != "") && (!originUUID(scope.PoolRecipeID) || !originText(scope.HostID, 256)) ||
		!github.MatchesGARMRepositoryLocator(scope.RepositoryID) {
		return nil, ErrTier2StockStageUnavailable
	}
	remote, ok := m.remote.(*garmapi.ManagementClient)
	if !ok || !remote.DisabledPoolCreationEnabled() || !validJournalLineage(remote.ManagementIdentity()) {
		return nil, ErrTier2StockStageUnavailable
	}
	r, readOK := reader.remote.(*garmapi.ManagementClient)
	if !readOK || r == remote || r.ManagementIdentity() != remote.ManagementIdentity() || !r.PermitsStockRegistrationReadback(scope.RepositoryID) {
		return nil, ErrTier2StockStageUnavailable
	}
	spec, err := garmapi.CanonicalDisabledPoolSpec(scope.Spec)
	if err != nil || garmapi.DisabledPoolProtocol(spec) != garmapi.StockDisabledPoolProtocol {
		return nil, ErrTier2StockStageUnavailable
	}
	scope.Spec = spec
	if h := scope.ManualHandoff; h != nil && (h.manager != reader || h.github != github || h.LinkID() != scope.OriginRequestID ||
		h.plan.RepositoryID != scope.RepositoryID || h.plan.Scope.ForgeEndpoint != scope.ForgeEndpoint) {
		return nil, ErrTier2StockStageUnavailable
	}
	id := stockStageID(remote.ManagementIdentity(), scope.RepositoryID, scope.HostID)
	return &ReviewedTier2StockStager{reader: reader, manager: m, github: github, scope: scope, stageID: id}, nil
}

// The first stage keeps its historical key. A sibling has one operation
// per physical host, regardless of mutable recipe, template or registration.
func stockStageID(management, repository, host string) string {
	subject := management + "\x00" + repository
	key := "garm/guided-tier2-stock-stage/v1\x00" + subject
	if host != "" {
		key = "garm/guided-tier2-stock-host-stage/v1\x00" + subject + "\x00" + host
	}
	sum := sha256.Sum256([]byte(key))
	sum[6], sum[8] = (sum[6]&0xf)|0x80, (sum[8]&0x3f)|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func (s *ReviewedTier2StockStager) PoolRecipeID() string { return s.scope.PoolRecipeID }
func (s *ReviewedTier2StockStager) HostID() string       { return s.scope.HostID }

func (s *ReviewedTier2StockStager) stageReason() string {
	return "stage reviewed disabled stock pool for original " + s.scope.OriginRequestID
}

func (s *ReviewedTier2StockStager) BoundToHandoff(h *StockRepositoryHandoff) bool {
	return h != nil && s.scope.ManualHandoff == h
}

func (s *ReviewedTier2StockStager) manualPlan() *manualRepositoryPlan {
	if s.scope.ManualHandoff == nil {
		return nil
	}
	return &s.scope.ManualHandoff.plan
}

func (s *ReviewedTier2StockStager) exactOrigin(ctx context.Context, newOnly bool) (registrationOriginRecord, error) {
	var none registrationOriginRecord
	if s == nil || ctx == nil || ctx.Err() != nil || !s.manager.journal.overviewReadPathMatches() {
		return none, ErrTier2StockStageUnavailable
	}
	db, err := s.manager.journal.openOverviewRead()
	if err != nil {
		return none, ErrTier2StockStageUnavailable
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return none, ErrTier2StockStageUnavailable
	}
	defer tx.Rollback()
	if newOnly {
		var held bool
		if tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM intents WHERE request_id=? OR state IN ('pending','unknown'))", s.stageID).Scan(&held) != nil || held {
			return none, ErrTier2StockStageUnavailable
		}
	}
	if s.scope.PoolRecipeID != "" {
		// Recheck after taking the journal's dispatch slot as well. Moving a
		// spent recipe to another host must not mint another native POST.
		var moved bool
		if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM intents WHERE kind='repository' AND target=? AND request_id<>?
 AND json_extract(CAST(desired_json AS TEXT),'$.pool_recipe_id')=?)`, s.scope.RepositoryID, s.stageID, s.scope.PoolRecipeID).Scan(&moved) != nil || moved {
			return none, ErrTier2StockStageUnavailable
		}
	}
	o, err := s.reader.readStockStageRegistration(ctx, tx, s.scope.OriginRequestID, s.scope.RepositoryID, s.scope.ForgeEndpoint, s.manualPlan())
	if err != nil || !s.github.MatchesSourcePin(o.Scope.GitHubSource, o.Scope.GitHubHost, o.Scope.Owner, o.Scope.Name, o.Scope.GitHubID) ||
		!s.manager.journal.overviewReadPathMatches() || tx.Commit() != nil {
		return none, ErrTier2StockStageUnavailable
	}
	return o, nil
}

// Review is read-only and gives no ability to adopt a repository by name or
// a pool by GET. The target is the original acknowledged repository UUID.
func (s *ReviewedTier2StockStager) Review(ctx context.Context) (Tier2StockStageReview, error) {
	var none Tier2StockStageReview
	if s == nil || ctx == nil || ctx.Err() != nil {
		return none, ErrTier2StockStageUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	origin, err := s.exactOrigin(ctx, true)
	if err != nil || !reviewRegistrationOrigin(ctx, s.github, origin.Scope) {
		return none, ErrTier2StockStageUnavailable
	}
	if !s.stockOriginal(ctx, origin) {
		return none, ErrTier2StockStageUnavailable
	}
	repo, err := s.reader.remote.Repository(ctx, s.scope.RepositoryID)
	if err != nil || repo.ID != s.scope.RepositoryID || repo.Owner != origin.Scope.Owner || repo.Name != origin.Scope.Name || !validJournalLineage(repo.Fingerprint) ||
		!reviewRegistrationOrigin(ctx, s.github, origin.Scope) {
		return none, ErrTier2StockStageUnavailable
	}
	current, err := s.exactOrigin(ctx, true)
	if err != nil || current != origin {
		return none, ErrTier2StockStageUnavailable
	}
	return Tier2StockStageReview{s, origin, Tier2StockStageSummary{
		RepositoryID: s.scope.RepositoryID, StageID: s.stageID, ProviderName: s.scope.Spec.ProviderName, ForgeEndpoint: s.scope.ForgeEndpoint,
		RepositoryFingerprint: repo.Fingerprint, SpecFingerprint: garmapi.DisabledPoolSpecFingerprint(s.scope.Spec),
		GitHubID: origin.Scope.GitHubID, GitHubOwnerID: origin.Scope.GitHubOwnerID,
		Owner: origin.Scope.Owner, Name: origin.Scope.Name,
		CredentialName: origin.Scope.CredentialName, CredentialID: origin.Scope.CredentialID,
		ExpiresAt: time.Now().Add(2 * time.Minute),
	}}, nil
}

// Stage is the plain staging primitive. Any route that derives its authority
// from live enrollment must instead call StageWithEnrollmentGuard.
func (s *ReviewedTier2StockStager) Stage(ctx context.Context, review Tier2StockStageReview) (StagedPool, error) {
	return s.stage(ctx, review, nil)
}

// StageWithEnrollmentGuard spends the exact server-held review after separate
// explicit operator confirmation. The guard must recheck the exact retained
// enrollment without remote I/O. After reservation, source identity is
// reproved before the writer's final exact repository GET; only the local
// check and deadline enforcement remain between that GET and POST. This
// cannot make the POST atomic with local revocation. Exact historical replay
// returns the retained receipt without calling the guard or sending the POST.
func (s *ReviewedTier2StockStager) StageWithEnrollmentGuard(ctx context.Context, review Tier2StockStageReview, guard func(context.Context) error) (StagedPool, error) {
	if guard == nil {
		return StagedPool{}, ErrTier2StockStageUnavailable
	}
	return s.stage(ctx, review, guard)
}

func (s *ReviewedTier2StockStager) stage(ctx context.Context, review Tier2StockStageReview, guard func(context.Context) error) (StagedPool, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || review.owner != s || !time.Now().Before(review.summary.ExpiresAt) {
		return StagedPool{}, ErrTier2StockStageUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, review.summary.ExpiresAt)
	defer cancel()
	reprove := func(ctx context.Context) error {
		o, err := s.exactOrigin(ctx, false)
		if err != nil || o != review.origin || !reviewRegistrationOrigin(ctx, s.github, o.Scope) || !s.stockOriginal(ctx, o) ||
			!reviewRegistrationOrigin(ctx, s.github, o.Scope) || !s.manager.journal.overviewReadPathMatches() {
			return ErrTier2StockStageUnavailable
		}
		return nil
	}
	local := func(ctx context.Context) error {
		if ctx.Err() != nil || !time.Now().Before(review.summary.ExpiresAt) || !s.manager.journal.overviewReadPathMatches() {
			return ErrTier2StockStageUnavailable
		}
		if guard != nil {
			return guard(ctx)
		}
		return nil
	}
	pool, err := s.manager.createDisabledPool(ctx, s.stageID, s.scope.RepositoryID, review.summary.RepositoryFingerprint, s.scope.Spec,
		s.stageReason(), disabledPoolDispatchChecks{
			reprove: reprove, local: local, poolRecipeID: s.scope.PoolRecipeID, hostID: s.scope.HostID})
	if err != nil {
		return StagedPool{}, err
	}
	verified, err := s.Receipt(ctx)
	if err != nil || verified != pool {
		// Do not send a second request to try to obtain missing receipt evidence.
		return StagedPool{}, ErrOutcomeUnknown
	}
	return verified, nil
}

func (s *ReviewedTier2StockStager) stockOriginal(ctx context.Context, o registrationOriginRecord) bool {
	r := s.reader.remote.(*garmapi.ManagementClient)
	guard := func() bool { return ctx.Err() == nil && s.reader.journal.overviewReadPathMatches() }
	if manual := s.manualPlan(); manual != nil {
		return r.VerifyStockRegistrationHandoff(ctx, manual.readback(), guard, false) == nil
	}
	scope := o.Scope
	return r.VerifyStockRegistrationReadback(ctx, garmapi.StockRegistrationReadbackScope{
		RepositoryID: s.scope.RepositoryID, ControllerID: scope.Controller, Owner: scope.Owner, Name: scope.Name,
		ForgeEndpoint: scope.ForgeEndpoint, CredentialName: scope.CredentialName, CredentialID: scope.CredentialID,
	}, guard) == nil
}

// Receipt looks up only an exact, already-confirmed local journal acknowledgement.
// It makes no stock/GitHub call, grants no retry, and does not claim fresh state.
func (s *ReviewedTier2StockStager) Receipt(ctx context.Context) (StagedPool, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.reader.journal.overviewReadPathMatches() {
		return StagedPool{}, ErrTier2StockStageUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	db, err := s.reader.journal.openOverviewRead()
	if err != nil {
		return StagedPool{}, ErrTier2StockStageUnavailable
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return StagedPool{}, ErrTier2StockStageUnavailable
	}
	defer tx.Rollback()
	stage, err := s.reader.confirmedStageRead(ctx, tx, s.stageID)
	if err != nil || stage.stage.RepositoryID != s.scope.RepositoryID || stage.poolRecipeID != s.scope.PoolRecipeID || stage.hostID != s.scope.HostID || stage.reason != s.stageReason() ||
		stage.stage.SpecFingerprint != garmapi.DisabledPoolSpecFingerprint(s.scope.Spec) || tx.Commit() != nil {
		return StagedPool{}, ErrTier2StockStageUnavailable
	}
	_, verified, err := s.reader.readPreactivationPair(ctx, db, s.scope.OriginRequestID, DisabledPoolStageScope{
		RequestID: s.stageID, RepositoryID: s.scope.RepositoryID, PoolID: stage.stage.PoolID, ForgeEndpoint: s.scope.ForgeEndpoint,
	}, s.manualPlan())
	if err != nil || verified.signature != stage.signature || !s.reader.journal.overviewReadPathMatches() {
		return StagedPool{}, ErrTier2StockStageUnavailable
	}
	return verified.stage, nil
}

// PreactivationForReceipt derives a read-only reviewer from the original,
// locally confirmed creation receipt. The browser cannot choose a pool UUID.
// The returned reviewer must still re-observe exact stock and GitHub state
// before any later linkage review; this constructor does no upstream I/O.
func (s *ReviewedTier2StockStager) PreactivationForReceipt(ctx context.Context) (*RepositoryPreactivationReviewer, DisabledPoolStageScope, error) {
	stage, err := s.Receipt(ctx)
	if err != nil {
		return nil, DisabledPoolStageScope{}, err
	}
	scope := DisabledPoolStageScope{
		RequestID: stage.RequestID, RepositoryID: stage.RepositoryID,
		PoolID: stage.PoolID, ForgeEndpoint: s.scope.ForgeEndpoint,
	}
	reviewer, err := NewRepositoryPreactivationReviewer(s.reader, s.scope.OriginRequestID, scope, s.github)
	if err != nil {
		return nil, DisabledPoolStageScope{}, ErrTier2StockStageUnavailable
	}
	reviewer.manual = s.manualPlan()
	return reviewer, scope, nil
}

// VerifiedPolicyLink describes a freshly observed, exact disabled stage. It
// carries no permission to activate the pool or write to GARM.
type VerifiedPolicyLink struct {
	Route                          admission.StockRouteSource
	RepositoryID, PoolID, Provider string
	ObservedAt                     time.Time
}

func (s *ReviewedTier2StockStager) ReviewVerifiedPolicyLink(ctx context.Context) (VerifiedPolicyLink, error) {
	if s == nil || s.manualPlan() == nil {
		return VerifiedPolicyLink{}, ErrTier2StockStageUnavailable
	}
	reviewer, scope, err := s.PreactivationForReceipt(ctx)
	if err != nil {
		return VerifiedPolicyLink{}, err
	}
	proof, err := reviewer.manager.reviewOriginalRepositoryPreactivation(ctx, reviewer.originRequestID, nil, scope, reviewer.github, reviewer.manual)
	if err != nil || proof.Pool.Enabled || proof.Pool.MinIdleRunners != 0 || proof.Pool.ProviderName != s.scope.Spec.ProviderName {
		return VerifiedPolicyLink{}, ErrTier2StockStageUnavailable
	}
	p := proof.Pool
	if p.Protocol != garmapi.StockDisabledPoolProtocol || p.TemplateID == 0 || p.TemplateID != s.scope.Spec.TemplateID || p.ShellEnabled || !p.ExtraSpecsEmpty {
		return VerifiedPolicyLink{}, ErrTier2StockStageUnavailable
	}
	route := admission.StockRouteSource{Stock: proof.stockPins(), StockRouteScope: s.scope.PoolRecipeID, Controller: reviewer.manual.Scope.Controller,
		Protocol: p.Protocol, TemplateID: p.TemplateID, MaxRunners: int64(p.MaxRunners),
		PoolIdentity: (stockidentity.Facts{Pool: p.PoolID, Repository: p.RepositoryID, Provider: p.ProviderName,
			Flavor: p.Flavor, Image: p.Image, OSType: p.OSType, OSArch: p.OSArch}).Fingerprint()}
	return VerifiedPolicyLink{Route: route, RepositoryID: scope.RepositoryID, PoolID: scope.PoolID, Provider: p.ProviderName, ObservedAt: p.ObservedAt}, nil
}
