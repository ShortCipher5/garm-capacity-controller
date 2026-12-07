//go:build linux

package garmmanagement

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

// Tier2RepositoryOriginScope is startup-owned configuration pinning the exact
// immutable GitHub repository identity, credential scope, and controller/forge
// binding for new-repository original acknowledgment.
type Tier2RepositoryOriginScope struct {
	Recipe             string
	GitHubSource       string
	Controller         string
	CredentialName     string
	CredentialID       uint64
	CredentialRevision string
	ForgeEndpoint      string
	GitHubHost         string
	GitHubID           int64
	GitHubOwnerID      int64
	Owner              string
	Name               string
}

type Tier2RepositoryOriginSummary struct {
	OriginRequestID    string    `json:"origin_request_id"`
	GitHubHost         string    `json:"github_host"`
	GitHubID           int64     `json:"github_id"`
	GitHubOwnerID      int64     `json:"github_owner_id"`
	Owner              string    `json:"owner"`
	Name               string    `json:"name"`
	CredentialName     string    `json:"credential_name"`
	CredentialID       uint64    `json:"credential_id"`
	CredentialRevision string    `json:"credential_revision"`
	ForgeEndpoint      string    `json:"forge_endpoint"`
	ExpiresAt          time.Time `json:"expires_at"`
}

type Tier2RepositoryOriginReview struct {
	owner   *ReviewedRepositoryOriginRegistrar
	summary Tier2RepositoryOriginSummary
}

func (r Tier2RepositoryOriginReview) Summary() Tier2RepositoryOriginSummary { return r.summary }

type Tier2RepositoryOriginReceipt struct {
	OriginRequestID          string `json:"origin_request_id"`
	RepositoryID             string `json:"repository_id"`
	GitHubID                 int64  `json:"github_id"`
	GitHubOwnerID            int64  `json:"github_owner_id"`
	Owner                    string `json:"owner"`
	Name                     string `json:"name"`
	ForgeEndpoint            string `json:"forge_endpoint"`
	MatchingReadbackObserved bool   `json:"matching_readback_observed"`
}

// ReviewedRepositoryOriginRegistrar binds immutable GitHub repo identity and
// credential scope to the compatible GARM original acknowledgment endpoint
// (garm-repository-origin/v1) inside the controller journal. It fails closed
// with garmapi.ErrOriginCapabilityUnsupported on stock GARM v0.2.2 and never
// invents a receipt or adopts a slug/pasted UUID.
type ReviewedRepositoryOriginRegistrar struct {
	manager  *Manager
	origin   *garmapi.RepositoryOriginClient
	github   *demandobserver.RepositoryIdentityReader
	scope    registrationOriginScope
	credRev  string
	inFlight atomic.Bool
}

func NewReviewedRepositoryOriginRegistrar(m *Manager, origin *garmapi.RepositoryOriginClient, github *demandobserver.RepositoryIdentityReader, in Tier2RepositoryOriginScope) (*ReviewedRepositoryOriginRegistrar, error) {
	if m == nil || m.journal == nil || m.remote == nil || origin == nil || github == nil ||
		!originText(in.CredentialRevision, 128) {
		return nil, errRegistrationOriginUnavailable
	}
	scope := registrationOriginScope{
		Management:     m.remote.ManagementIdentity(),
		Journal:        m.journal.Lineage(),
		Recipe:         in.Recipe,
		GitHubSource:   in.GitHubSource,
		Controller:     in.Controller,
		CredentialName: in.CredentialName,
		CredentialID:   in.CredentialID,
		ForgeEndpoint:  in.ForgeEndpoint,
		GitHubHost:     in.GitHubHost,
		GitHubID:       in.GitHubID,
		GitHubOwnerID:  in.GitHubOwnerID,
		Owner:          in.Owner,
		Name:           in.Name,
	}
	if !scope.valid() || !github.MatchesSourcePin(scope.GitHubSource, scope.GitHubHost, scope.Owner, scope.Name, scope.GitHubID) {
		return nil, errRegistrationOriginUnavailable
	}
	return &ReviewedRepositoryOriginRegistrar{
		manager: m,
		origin:  origin,
		github:  github,
		scope:   scope,
		credRev: in.CredentialRevision,
	}, nil
}

func (r *ReviewedRepositoryOriginRegistrar) originRequest() garmapi.RepositoryOriginRequest {
	return garmapi.RepositoryOriginRequest{
		Protocol:           garmapi.RepositoryOriginProtocol,
		RequestID:          r.scope.key(),
		ControllerID:       r.scope.Controller,
		GitHubHost:         r.scope.GitHubHost,
		GitHubRepositoryID: r.scope.GitHubID,
		GitHubOwnerID:      r.scope.GitHubOwnerID,
		Owner:              r.scope.Owner,
		Name:               r.scope.Name,
		CredentialID:       r.scope.CredentialID,
		CredentialName:     r.scope.CredentialName,
		CredentialRevision: r.credRev,
		ForgeEndpoint:      r.scope.ForgeEndpoint,
		Dormant:            true,
	}
}

// Review performs read-only capability detection against the upstream GARM
// server, re-verifies live numeric GitHub repository identity, and confirms no
// pending/unknown intent blocks origination. Stock GARM v0.2.2 returns
// garmapi.ErrOriginCapabilityUnsupported cleanly.
func (r *ReviewedRepositoryOriginRegistrar) Review(ctx context.Context) (Tier2RepositoryOriginReview, error) {
	var empty Tier2RepositoryOriginReview
	if r == nil || ctx == nil || ctx.Err() != nil {
		return empty, errRegistrationOriginUnavailable
	}
	if err := r.origin.ProbeOriginCapability(ctx); err != nil {
		return empty, err
	}
	if !reviewRegistrationOrigin(ctx, r.github, r.scope) {
		return empty, errRegistrationOriginUnavailable
	}
	return Tier2RepositoryOriginReview{
		owner: r,
		summary: Tier2RepositoryOriginSummary{
			OriginRequestID:    r.scope.key(),
			GitHubHost:         r.scope.GitHubHost,
			GitHubID:           r.scope.GitHubID,
			GitHubOwnerID:      r.scope.GitHubOwnerID,
			Owner:              r.scope.Owner,
			Name:               r.scope.Name,
			CredentialName:     r.scope.CredentialName,
			CredentialID:       r.scope.CredentialID,
			CredentialRevision: r.credRev,
			ForgeEndpoint:      r.scope.ForgeEndpoint,
			ExpiresAt:          time.Now().Add(2 * time.Minute),
		},
	}, nil
}

type compatibleOriginWriter struct {
	registrar *ReviewedRepositoryOriginRegistrar
	lastErr   error
}

func (w *compatibleOriginWriter) qualifiedScope() (registrationOriginScope, bool) {
	return w.registrar.scope, true
}

func (w *compatibleOriginWriter) createOnce(ctx context.Context) (registrationOriginRow, error) {
	req := w.registrar.originRequest()
	ack, err := w.registrar.origin.CreateRepositoryOrigin(ctx, req)
	if err != nil {
		w.lastErr = err
		return registrationOriginRow{}, err
	}
	return registrationOriginRow{
		UUID:           ack.UUID,
		Controller:     ack.ControllerID,
		CredentialName: ack.CredentialName,
		CredentialID:   ack.CredentialID,
		ForgeEndpoint:  ack.ForgeEndpoint,
		Owner:          ack.Owner,
		Name:           ack.Name,
	}, nil
}

func (w *compatibleOriginWriter) readExact(ctx context.Context, uuid string) (registrationOriginRow, error) {
	req := w.registrar.originRequest()
	ack, err := w.registrar.origin.ReadExactRepository(ctx, uuid, req)
	if err != nil {
		w.lastErr = err
		return registrationOriginRow{}, err
	}
	return registrationOriginRow{
		UUID:           ack.UUID,
		Controller:     ack.ControllerID,
		CredentialName: ack.CredentialName,
		CredentialID:   ack.CredentialID,
		ForgeEndpoint:  ack.ForgeEndpoint,
		Owner:          ack.Owner,
		Name:           ack.Name,
	}, nil
}

// Register commits the durable controller journal intent, re-proves GitHub
// numeric identity immediately before dispatch, sends one request-keyed create
// to the compatible origin server, records the original acknowledgment, and
// confirms exact UUID readback.
func (r *ReviewedRepositoryOriginRegistrar) Register(ctx context.Context, review Tier2RepositoryOriginReview) (Tier2RepositoryOriginReceipt, error) {
	var empty Tier2RepositoryOriginReceipt
	if r == nil || ctx == nil || ctx.Err() != nil || review.owner != r || !time.Now().Before(review.summary.ExpiresAt) {
		return empty, errRegistrationOriginUnavailable
	}
	if !r.inFlight.CompareAndSwap(false, true) {
		return empty, errRegistrationOriginUnavailable
	}
	defer r.inFlight.Store(false)

	if err := r.origin.ProbeOriginCapability(ctx); err != nil {
		return empty, err
	}
	writer := &compatibleOriginWriter{registrar: r}
	record, err := r.manager.registerRepositoryOrigin(ctx, r.scope, r.github, writer)
	if err != nil {
		if errors.Is(writer.lastErr, garmapi.ErrOriginCapabilityUnsupported) {
			return empty, garmapi.ErrOriginCapabilityUnsupported
		}
		if errors.Is(writer.lastErr, garmapi.ErrOriginConflict) {
			return empty, garmapi.ErrOriginConflict
		}
		return empty, err
	}
	return toOriginReceipt(record), nil
}

// Receipt reads an already-confirmed local journal acknowledgment without
// contacting upstream GARM or GitHub.
func (r *ReviewedRepositoryOriginRegistrar) Receipt(ctx context.Context) (Tier2RepositoryOriginReceipt, error) {
	var empty Tier2RepositoryOriginReceipt
	if r == nil || ctx == nil || ctx.Err() != nil || !r.manager.journal.overviewReadPathMatches() {
		return empty, errRegistrationOriginUnavailable
	}
	id := r.scope.key()
	plan := registrationOriginIntent{registrationOriginProtocol, r.scope}
	hash, err := requestHash(id, id, r.scope.Recipe, "repository", registrationOriginReason, plan)
	if err != nil {
		return empty, errRegistrationOriginUnavailable
	}
	raw, exists, err := r.manager.journal.replay(ctx, id, hash)
	if err != nil || !exists {
		return empty, errRegistrationOriginUnavailable
	}
	want := registrationOriginRecord{Protocol: registrationOriginProtocol, RequestID: id, Scope: r.scope}
	record, err := r.manager.historicalRegistrationOrigin(ctx, want, hash, raw)
	if err != nil {
		return empty, err
	}
	return toOriginReceipt(record), nil
}

// RecoverReceipt resolves an already-committed unknown/pending journal intent
// using the compatible server's strictly read-only request-keyed receipt lookup
// plus exact UUID readback and live GitHub numeric identity re-proof. It never
// sends a POST, never creates a missing journal intent, and never adopts a slug.
func (r *ReviewedRepositoryOriginRegistrar) RecoverReceipt(ctx context.Context) (Tier2RepositoryOriginReceipt, error) {
	var empty Tier2RepositoryOriginReceipt
	if r == nil || ctx == nil || ctx.Err() != nil {
		return empty, errRegistrationOriginUnavailable
	}
	if existing, err := r.Receipt(ctx); err == nil {
		return existing, nil
	}
	if err := r.origin.ProbeOriginCapability(ctx); err != nil {
		return empty, err
	}
	id := r.scope.key()
	plan := registrationOriginIntent{registrationOriginProtocol, r.scope}
	hash, err := requestHash(id, id, r.scope.Recipe, "repository", registrationOriginReason, plan)
	if err != nil {
		return empty, errRegistrationOriginUnavailable
	}
	// Confirm an original intent already exists in unknown/pending state in this journal.
	var state string
	var resultRaw []byte
	err = r.manager.journal.db.QueryRowContext(ctx, `SELECT state,result_json FROM intents
WHERE request_id=? AND request_hash=? AND kind='repository' AND role='management' AND target=request_id`,
		id, hash).Scan(&state, &resultRaw)
	if err != nil || (state != "unknown" && state != "pending") {
		return empty, errRegistrationOriginUnavailable
	}
	req := r.originRequest()
	ack, err := r.origin.ReadOriginReceipt(ctx, req)
	if err != nil {
		return empty, err
	}
	exact, err := r.origin.ReadExactRepository(ctx, ack.UUID, req)
	if err != nil || exact != ack || !reviewRegistrationOrigin(ctx, r.github, r.scope) {
		return empty, ErrOutcomeUnknown
	}
	rec := registrationOriginRecord{
		Protocol:                 registrationOriginProtocol,
		RequestID:                id,
		Scope:                    r.scope,
		AcknowledgedGARMUUID:     ack.UUID,
		MatchingReadbackObserved: false,
	}
	ackBytes := encoded(rec)
	confirmed := rec
	confirmed.MatchingReadbackObserved = true
	confirmedBytes := encoded(confirmed)
	if err := r.manager.journal.transaction(ctx, func(tx *sql.Tx) error {
		if !r.manager.registrationOriginJournalIs(ctx, r.scope, tx) {
			return ErrJournal
		}
		var ackCount int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM audit WHERE request_id=? AND kind=?", id, registrationOriginAckEvent).Scan(&ackCount); err != nil {
			return ErrJournal
		}
		if ackCount == 0 {
			if err := audit(tx, id, registrationOriginAckEvent, ackBytes); err != nil {
				return ErrJournal
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE intents SET state='confirmed',result_json=?,updated_at=?
WHERE request_id=? AND request_hash=? AND state IN ('pending','unknown')`,
			confirmedBytes, timestamp(), id, hash)
		if err != nil {
			return ErrJournal
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrJournal
		}
		return audit(tx, id, "confirmed", confirmedBytes)
	}); err != nil {
		return empty, ErrOutcomeUnknown
	}
	return toOriginReceipt(confirmed), nil
}

func toOriginReceipt(r registrationOriginRecord) Tier2RepositoryOriginReceipt {
	return Tier2RepositoryOriginReceipt{
		OriginRequestID:          r.RequestID,
		RepositoryID:             r.AcknowledgedGARMUUID,
		GitHubID:                 r.Scope.GitHubID,
		GitHubOwnerID:            r.Scope.GitHubOwnerID,
		Owner:                    r.Scope.Owner,
		Name:                     r.Scope.Name,
		ForgeEndpoint:            r.Scope.ForgeEndpoint,
		MatchingReadbackObserved: r.MatchingReadbackObserved,
	}
}

func Tier2OriginRecipeDigest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}
