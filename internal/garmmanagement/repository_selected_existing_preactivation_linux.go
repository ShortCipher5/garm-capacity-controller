package garmmanagement

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

var errSelectedExistingRepositoryReview = errors.New("selected existing repository and disabled pool review unavailable")

// selectedExistingRepositoryScope contains only independently reviewed fixed
// inputs. The full settings fingerprint is a comparison pin, not an original
// ACK, mutable row revision, or signed durable evidence of pool creation.
type selectedExistingRepositoryScope struct {
	RegistrationID, ForgeEndpoint, SettingsFingerprint string
	GitHubRepositoryID, GitHubOwnerID                  int64
	Selection                                          admission.SelectedExistingPoolPins
	Spec                                               garmapi.DisabledPoolSpec
}

// This output is intentionally different from CREATE-backed DisabledPoolFacts
// and repositoryPreactivationObservation. No pool-creation ticket, admission
// grant, or activation subject can be constructed from the result.
type selectedExistingRepositoryReview struct {
	HistoricalRegistrationAcknowledged bool
	SelectedExistingPoolDisabled       bool
	PoolObservedAt                     time.Time
}

type selectedExistingRepositoryReviewer struct {
	manager  *Manager
	client   *garmapi.ManagementClient
	store    *admission.SQLiteStore
	github   *demandobserver.RepositoryIdentityReader
	scope    selectedExistingRepositoryScope
	inFlight atomic.Bool
}

// No installed caller, routes, credential setup or default behaviour. Accept
// only already pinned read-only stock and admission sources; never discover a
// new source from the browser, GitHub App catalog, slug or pool settings.
func newSelectedExistingRepositoryReviewer(m *Manager, store *admission.SQLiteStore, scope selectedExistingRepositoryScope, github *demandobserver.RepositoryIdentityReader) (*selectedExistingRepositoryReviewer, error) {
	spec, err := garmapi.CanonicalDisabledPoolSpec(scope.Spec)
	p := scope.Selection
	if m == nil || m.journal == nil || store == nil || err != nil || spec.TemplateID == 0 ||
		spec.ProviderName != p.Authority.ProviderName ||
		!ValidOriginalRegistrationRecoveryScope(scope.RegistrationID, p.RepositoryID) ||
		!originUUID(p.Authority.Controller) || !originUUID(p.Authority.PoolID) || p.Authority.PoolID == p.RepositoryID ||
		!originText(scope.ForgeEndpoint, 128) || !validJournalLineage(scope.SettingsFingerprint) ||
		scope.SettingsFingerprint == strings.Repeat("0", 64) || scope.GitHubRepositoryID <= 0 || scope.GitHubOwnerID <= 0 ||
		p.AdmissionLineage == "" || store.RuntimeLineageFingerprint() != p.AdmissionLineage ||
		!github.MatchesGARMRepositoryLocator(p.RepositoryID) {
		return nil, errSelectedExistingRepositoryReview
	}
	client, ok := m.remote.(*garmapi.ManagementClient)
	if !ok || !client.PermitsStockRegistrationReadback(p.RepositoryID) {
		return nil, errSelectedExistingRepositoryReview
	}
	scope.Spec = spec
	return &selectedExistingRepositoryReviewer{manager: m, client: client, store: store, github: github, scope: scope}, nil
}

// review accepts a sealed #565 input already obtained through the approved
// managed-source read. A fresh settings GET cannot manufacture that input or
// substitute for the canonical original REPOSITORY acknowledgement. The join
// is a bounded, point-in-time observation across independent sources, not a
// common transaction, generation lease, or a fence against mutable slugs.
func (r *selectedExistingRepositoryReviewer) review(ctx context.Context, selected stockidentity.Observation) (selectedExistingRepositoryReview, error) {
	refuse := func() (selectedExistingRepositoryReview, error) {
		return selectedExistingRepositoryReview{}, errSelectedExistingRepositoryReview
	}
	if r == nil || !r.inFlight.CompareAndSwap(false, true) {
		return refuse()
	}
	defer r.inFlight.Store(false)
	ctx, cancel, within, ok := repositoryActivationContext(ctx)
	if !ok {
		return refuse()
	}
	defer cancel()
	m, scope := r.manager, r.scope
	pin := scope.Selection
	current := func() bool { return m.journal.overviewReadPathMatches() && within() }
	if !current() {
		return refuse()
	}
	stock := selected.Facts()
	if !selected.Valid() || stock.Flavor != scope.Spec.Flavor || stock.Image != scope.Spec.Image || stock.OSType != "linux" || stock.OSArch != scope.Spec.Arch {
		return refuse()
	}
	db, err := m.journal.openOverviewRead()
	if err != nil {
		return refuse()
	}
	defer db.Close()
	before, err := m.readSelectedExistingOrigin(ctx, db, scope)
	if err != nil {
		return refuse()
	}
	local, err := r.store.ReviewSelectedExistingPool(ctx, pin, selected)
	if err != nil || !local.Matches(pin) || !current() {
		return refuse()
	}
	// Keep the original #565 witness for the whole call. A later local
	// reread cannot renew its time window or substitute a different ledger.
	sourceCurrent := func() bool { return current() && local.OriginalObservationCurrent(ctx) && within() }
	origin := before.Scope
	fixedSources := func() bool {
		return r.github.MatchesGARMRepositoryLocator(pin.RepositoryID) &&
			r.github.MatchesSourcePin(origin.GitHubSource, origin.GitHubHost, origin.Owner, origin.Name, origin.GitHubID)
	}
	if !fixedSources() || !sourceCurrent() {
		return refuse()
	}
	first, err := r.github.ReviewBeforeSource(ctx, sourceCurrent)
	if err != nil || !origin.sameGitHub(first) || first.ObservedAt.Before(local.ObservedAt()) || !sourceCurrent() {
		return refuse()
	}
	stockScope := garmapi.StockRegistrationReadbackScope{RepositoryID: pin.RepositoryID, ControllerID: origin.Controller,
		Owner: origin.Owner, Name: origin.Name, ForgeEndpoint: origin.ForgeEndpoint, CredentialName: origin.CredentialName, CredentialID: origin.CredentialID}
	observed, err := r.client.ObserveRegisteredStockDisabledRepoPool(ctx, stockScope, pin.Authority.PoolID, scope.Spec, sourceCurrent)
	if err != nil || observed.Pool.Fingerprint != scope.SettingsFingerprint || observed.ForgeEndpointName != scope.ForgeEndpoint ||
		observed.ObservedAt.IsZero() || observed.ObservedAt.Before(first.ObservedAt) || !sourceCurrent() {
		return refuse()
	}
	last, err := r.github.ReviewBeforeSource(ctx, sourceCurrent)
	if err != nil || !origin.sameGitHub(last) || last.ObservedAt.Before(observed.ObservedAt) || !sourceCurrent() {
		return refuse()
	}
	after, err := m.readSelectedExistingOrigin(ctx, db, scope)
	if err != nil || after != before || !sourceCurrent() {
		return refuse()
	}
	localAfter, err := r.store.ReviewSelectedExistingPool(ctx, pin, selected)
	if err != nil || !localAfter.Matches(pin) || !origin.sameGitHub(first) || !origin.sameGitHub(last) || !fixedSources() || !sourceCurrent() {
		return refuse()
	}
	return selectedExistingRepositoryReview{HistoricalRegistrationAcknowledged: true, SelectedExistingPoolDisabled: true, PoolObservedAt: observed.ObservedAt}, nil
}

func (m *Manager) readSelectedExistingOrigin(ctx context.Context, db *sql.DB, s selectedExistingRepositoryScope) (registrationOriginRecord, error) {
	var none registrationOriginRecord
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return none, ErrJournal
	}
	defer tx.Rollback()
	var held bool
	if repositoryReviewAuditBound(ctx, tx) != nil ||
		tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM intents WHERE state IN ('pending','unknown'))").Scan(&held) != nil || held {
		return none, ErrJournal
	}
	origin, err := m.readConfirmedPreactivationOrigin(ctx, tx, s.RegistrationID, s.Selection.RepositoryID, s.ForgeEndpoint)
	if err != nil || origin.Scope.Controller != s.Selection.Authority.Controller || origin.Scope.GitHubHost != "github.com" ||
		origin.Scope.GitHubID != s.GitHubRepositoryID || origin.Scope.GitHubOwnerID != s.GitHubOwnerID || tx.Commit() != nil {
		return none, ErrJournal
	}
	return origin, nil
}
