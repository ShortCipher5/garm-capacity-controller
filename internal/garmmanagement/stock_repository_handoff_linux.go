//go:build linux

package garmmanagement

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

const (
	manualRepositoryProtocol = "stock-manual-repository-link/v1"
	manualRepositoryReason   = "link verified manual stock repository"
	manualRepositoryRefresh  = "manual_repository_link_refreshed"
	manualRepositoryRemoved  = "manual_repository_removal_observed"
)

var ErrStockRepositoryHandoff = errors.New("stock repository handoff is unavailable or conflicts with the reviewed identity")

// StockRepositoryHandoffPin is commissioned from the native operator handoff
// and independent GitHub review. Browser requests cannot supply any pin.
type StockRepositoryHandoffPin struct {
	Controller          string    `json:"controller"`
	GitHubSource        string    `json:"github_source"`
	GitHubOwnerID       int64     `json:"github_owner_id"`
	CredentialName      string    `json:"credential_name"`
	CredentialID        uint64    `json:"credential_id"`
	CredentialUpdatedAt time.Time `json:"credential_updated_at"`
}

func (p StockRepositoryHandoffPin) Valid() bool {
	return originUUID(p.Controller) && validJournalLineage(p.GitHubSource) && p.GitHubOwnerID > 0 &&
		originText(p.CredentialName, 128) && p.CredentialID > 0 && p.CredentialID < 1<<53 && !p.CredentialUpdatedAt.IsZero()
}

type manualRepositoryPlan struct {
	Protocol            string                  `json:"protocol"`
	Scope               registrationOriginScope `json:"scope"`
	RepositoryID        string                  `json:"repository_id"`
	CredentialUpdatedAt time.Time               `json:"credential_updated_at"`
}

func (p manualRepositoryPlan) id() string {
	sum := sha256.Sum256([]byte(manualRepositoryProtocol + "\x00" + p.Scope.key() + "\x00" + p.RepositoryID))
	sum[6], sum[8] = (sum[6]&0x0f)|0x80, (sum[8]&0x3f)|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func (p manualRepositoryPlan) hash() (string, error) {
	return requestHash(p.id(), p.id(), p.identityKey(), "repository", manualRepositoryReason, p)
}

func (p manualRepositoryPlan) identityKey() string {
	sum := sha256.Sum256([]byte(p.Scope.key()))
	return hex.EncodeToString(sum[:])
}

func (p manualRepositoryPlan) readback() garmapi.StockRegistrationReadbackScope {
	s := p.Scope
	return garmapi.StockRegistrationReadbackScope{
		RepositoryID: p.RepositoryID, ControllerID: s.Controller, Owner: s.Owner, Name: s.Name,
		ForgeEndpoint: s.ForgeEndpoint, CredentialName: s.CredentialName, CredentialID: s.CredentialID,
		CredentialUpdatedAt: p.CredentialUpdatedAt,
	}
}

type StockRepositoryHandoff struct {
	manager *Manager
	remote  *garmapi.ManagementClient
	github  *demandobserver.RepositoryIdentityReader
	plan    manualRepositoryPlan
}

type StockRepositoryHandoffView struct {
	LinkID              string    `json:"link_id"`
	RepositoryID        string    `json:"repository_id"`
	Owner               string    `json:"owner"`
	Name                string    `json:"name"`
	GitHubID            int64     `json:"github_id,string"`
	GitHubOwnerID       int64     `json:"github_owner_id,string"`
	CredentialName      string    `json:"credential_name"`
	CredentialID        uint64    `json:"credential_id"`
	CredentialUpdatedAt time.Time `json:"credential_updated_at"`
	ForgeEndpoint       string    `json:"forge_endpoint"`
	Status              string    `json:"status"`
	ObservedAt          time.Time `json:"observed_at"`
}

func NewStockRepositoryHandoff(m *Manager, github *demandobserver.RepositoryIdentityReader, locator demandobserver.RepositoryIdentityPin, forge string, pin StockRepositoryHandoffPin) (*StockRepositoryHandoff, error) {
	if m == nil || m.journal == nil || !locator.Valid() || !pin.Valid() || !github.MatchesGARMRepositoryLocator(locator.GarmID) {
		return nil, ErrStockRepositoryHandoff
	}
	remote, ok := m.remote.(*garmapi.ManagementClient)
	if !ok || !remote.PermitsStockRegistrationReadback(locator.GarmID) {
		return nil, ErrStockRepositoryHandoff
	}
	owner, name, _ := strings.Cut(locator.Slug, "/")
	scope := registrationOriginScope{
		Management: remote.ManagementIdentity(), Journal: m.journal.Lineage(), Recipe: Tier2OriginRecipeDigest(manualRepositoryProtocol),
		GitHubSource: pin.GitHubSource, GitHubHost: "github.com", GitHubID: locator.GitHubID, GitHubOwnerID: pin.GitHubOwnerID,
		Controller: pin.Controller, Owner: owner, Name: name, ForgeEndpoint: forge,
		CredentialName: pin.CredentialName, CredentialID: pin.CredentialID,
	}
	if !scope.valid() || !github.MatchesSourcePin(scope.GitHubSource, scope.GitHubHost, scope.Owner, scope.Name, scope.GitHubID) {
		return nil, ErrStockRepositoryHandoff
	}
	plan := manualRepositoryPlan{manualRepositoryProtocol, scope, locator.GarmID, pin.CredentialUpdatedAt.UTC()}
	return &StockRepositoryHandoff{m, remote, github, plan}, nil
}

func (h *StockRepositoryHandoff) LinkID() string { return h.plan.id() }

func (h *StockRepositoryHandoff) RepositoryID() string { return h.plan.RepositoryID }

// Review makes no durable change. Confirm must independently observe again.
// Nothing in either operation calls a GARM or GitHub write endpoint.
func (h *StockRepositoryHandoff) Review(ctx context.Context) (StockRepositoryHandoffView, error) {
	return h.observe(ctx, false)
}

func (h *StockRepositoryHandoff) observe(ctx context.Context, removed bool) (StockRepositoryHandoffView, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	guard := func() bool { return ctx.Err() == nil && h.manager.journal.overviewReadPathMatches() }
	observedAt := time.Now()
	if removed {
		// The durable link already identifies the original registration.
		// The forge can be unavailable after removal or its credential
		// withdrawn. Verify the exact native outcome independently.
		if h.remote.VerifyStockRegistrationHandoff(ctx, h.plan.readback(), guard, true) != nil {
			return StockRepositoryHandoffView{}, ErrStockRepositoryHandoff
		}
	} else {
		first, err := h.github.ReviewBeforeSource(ctx, guard)
		if err != nil || !h.plan.Scope.sameGitHub(first) ||
			h.remote.VerifyStockRegistrationHandoff(ctx, h.plan.readback(), guard, false) != nil {
			return StockRepositoryHandoffView{}, ErrStockRepositoryHandoff
		}
		last, err := h.github.ReviewBeforeSource(ctx, guard)
		if err != nil || !h.plan.Scope.sameGitHub(first) || !h.plan.Scope.sameGitHub(last) ||
			last.ObservedAt.Before(first.ObservedAt) || !guard() {
			return StockRepositoryHandoffView{}, ErrStockRepositoryHandoff
		}
		observedAt = first.ObservedAt
	}
	p, s := h.plan, h.plan.Scope
	status := "verified_native_registration"
	if removed {
		status = "verified_native_removal"
	}
	return StockRepositoryHandoffView{p.id(), p.RepositoryID, s.Owner, s.Name, s.GitHubID, s.GitHubOwnerID,
		s.CredentialName, s.CredentialID, p.CredentialUpdatedAt, s.ForgeEndpoint, status, observedAt.UTC()}, nil
}

func (h *StockRepositoryHandoff) Confirm(ctx context.Context) (StockRepositoryHandoffView, error) {
	return h.record(ctx, false)
}

// Status reads an existing link afresh and performs no local mutation.
func (h *StockRepositoryHandoff) Status(ctx context.Context) (StockRepositoryHandoffView, error) {
	if _, err := h.manager.readManualRepositoryLink(ctx, h.manager.journal.db, h.plan); err != nil {
		return StockRepositoryHandoffView{}, ErrStockRepositoryHandoff
	}
	view, err := h.observe(ctx, false)
	if err != nil {
		return StockRepositoryHandoffView{}, err
	}
	if _, err := h.manager.readManualRepositoryLink(ctx, h.manager.journal.db, h.plan); err != nil {
		return StockRepositoryHandoffView{}, ErrStockRepositoryHandoff
	}
	view.Status = "linked_verified_native_registration"
	return view, nil
}

// VerifyRemoval persists the observation of manual removal of this already
// linked registration. It does not unlink policy or release any charge.
func (h *StockRepositoryHandoff) VerifyRemoval(ctx context.Context) (StockRepositoryHandoffView, error) {
	if _, err := h.manager.readManualRepositoryRecord(ctx, h.manager.journal.db, h.plan, true); err != nil {
		return StockRepositoryHandoffView{}, ErrStockRepositoryHandoff
	}
	return h.record(ctx, true)
}

func (h *StockRepositoryHandoff) record(ctx context.Context, removed bool) (StockRepositoryHandoffView, error) {
	view, err := h.observe(ctx, removed)
	if err != nil {
		return StockRepositoryHandoffView{}, err
	}
	p := h.plan
	id, key := p.id(), p.identityKey()
	hash, err := p.hash()
	if err != nil {
		return StockRepositoryHandoffView{}, err
	}
	m := h.manager
	ctx, cancel := context.WithDeadline(ctx, view.ObservedAt.Add(5*time.Second))
	defer cancel()
	err = m.journal.transaction(ctx, func(tx *sql.Tx) error {
		if !m.registrationOriginJournalIs(ctx, p.Scope, tx) || !m.journal.overviewReadPathMatches() {
			return ErrJournal
		}
		var state string
		err := tx.QueryRowContext(ctx, "SELECT state FROM intents WHERE request_id=?", id).Scan(&state)
		if err == nil {
			if _, err := m.readManualRepositoryRecord(ctx, tx, p, removed); err != nil {
				return err
			}
			event := manualRepositoryRefresh
			if removed {
				var exists, pending bool
				if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit WHERE request_id=? AND kind=?),
					EXISTS(SELECT 1 FROM intents WHERE state IN ('pending','unknown'))`, id, manualRepositoryRemoved).Scan(&exists, &pending) != nil || pending {
					return ErrBlocked
				}
				if exists {
					return nil
				}
				event = manualRepositoryRemoved
			}
			return audit(tx, id, event, encoded(view))
		}
		if removed || !errors.Is(err, sql.ErrNoRows) {
			return ErrJournal
		}
		var conflict bool
		if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM intents i
			WHERE i.state IN ('pending','unknown') OR i.request_id=?
			OR (i.reason=? AND i.target=i.request_id AND (
				json_extract(CAST(i.desired_json AS TEXT),'$.repository_id')=?
				OR (i.expected=? AND NOT EXISTS(SELECT 1 FROM audit a WHERE a.request_id=i.request_id AND a.kind=?)))))`,
			p.Scope.key(), manualRepositoryReason, p.RepositoryID, key, manualRepositoryRemoved).Scan(&conflict) != nil || conflict {
			return ErrBlocked
		}
		out := registrationOriginRecord{Protocol: manualRepositoryProtocol, RequestID: id, Scope: p.Scope,
			VerifiedManualGARMUUID: p.RepositoryID, MatchingReadbackObserved: true}
		now := timestamp()
		if _, err := tx.ExecContext(ctx, `INSERT INTO intents
			(request_id,request_hash,kind,target,expected,reason,role,before_json,desired_json,result_json,state,created_at,updated_at)
			VALUES(?,?,'repository',?,?,?,'management',?,?,?,'confirmed',?,?)`, id, hash, id, key,
			manualRepositoryReason, encoded(struct{}{}), encoded(p), encoded(out), now, now); err != nil {
			return ErrJournal
		}
		return audit(tx, id, "confirmed", encoded(out))
	})
	if err != nil {
		return StockRepositoryHandoffView{}, err
	}
	if !removed {
		view.Status = "linked_verified_native_registration"
	}
	return view, nil
}

// The manual record has its own protocol and audit shape. It never satisfies
// the original create-acknowledgment recovery or activation checks.
func (m *Manager) readManualRepositoryLink(ctx context.Context, q registrationOriginReader, p manualRepositoryPlan) (registrationOriginRecord, error) {
	return m.readManualRepositoryRecord(ctx, q, p, false)
}

func (m *Manager) readManualRepositoryRecord(ctx context.Context, q registrationOriginReader, p manualRepositoryPlan, allowRemoved bool) (registrationOriginRecord, error) {
	id := p.id()
	hash, err := p.hash()
	if err != nil || p.Protocol != manualRepositoryProtocol || !p.Scope.valid() || !originUUID(p.RepositoryID) ||
		p.CredentialUpdatedAt.IsZero() || !m.registrationOriginJournalIs(ctx, p.Scope, q) {
		return registrationOriginRecord{}, ErrJournal
	}
	want := registrationOriginRecord{Protocol: p.Protocol, RequestID: id, Scope: p.Scope,
		VerifiedManualGARMUUID: p.RepositoryID, MatchingReadbackObserved: true}
	var desired, result []byte
	err = q.QueryRowContext(ctx, `SELECT i.desired_json,i.result_json FROM intents i
		WHERE i.request_id=? AND i.target=i.request_id AND i.kind='repository' AND i.role='management'
		  AND i.state='confirmed' AND i.expected=? AND i.reason=? AND i.request_hash=? AND i.before_json=? AND i.dispatch_json IS NULL
		  AND length(i.desired_json)<=4096 AND length(i.result_json)<=4096
		  AND (SELECT count(*) FROM audit a WHERE a.request_id=i.request_id AND a.kind='confirmed' AND a.observation_json=i.result_json)=1
		  AND (? OR NOT EXISTS(SELECT 1 FROM audit a WHERE a.request_id=i.request_id AND a.kind=?))`,
		id, p.identityKey(), manualRepositoryReason, hash, encoded(struct{}{}), allowRemoved, manualRepositoryRemoved).Scan(&desired, &result)
	if err != nil || !bytes.Equal(desired, encoded(p)) || !bytes.Equal(result, encoded(want)) {
		return registrationOriginRecord{}, ErrJournal
	}
	return want, nil
}

// RecordedRemoval returns the first verified native removal observation. It is
// historical and makes no statement about registrations created afterward.
func (h *StockRepositoryHandoff) RecordedRemoval(ctx context.Context) (StockRepositoryHandoffView, error) {
	var view StockRepositoryHandoffView
	p := h.plan
	db, err := h.manager.journal.openOverviewRead()
	if err != nil {
		return view, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return view, err
	}
	defer tx.Rollback()
	if _, err := h.manager.readManualRepositoryRecord(ctx, tx, p, true); err != nil {
		return view, err
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT observation_json FROM audit
		WHERE request_id=? AND kind=? AND length(observation_json)<=4096 ORDER BY sequence LIMIT 1`, p.id(), manualRepositoryRemoved).Scan(&raw)
	if err != nil || json.Unmarshal(raw, &view) != nil || !bytes.Equal(encoded(view), raw) ||
		view.Status != "verified_native_removal" || view.LinkID != p.id() || view.RepositoryID != p.RepositoryID ||
		view.Owner != p.Scope.Owner || view.Name != p.Scope.Name || view.GitHubID != p.Scope.GitHubID ||
		view.GitHubOwnerID != p.Scope.GitHubOwnerID || view.ForgeEndpoint != p.Scope.ForgeEndpoint ||
		view.CredentialID != p.Scope.CredentialID || view.CredentialName != p.Scope.CredentialName ||
		!view.CredentialUpdatedAt.Equal(p.CredentialUpdatedAt) || view.ObservedAt.IsZero() ||
		tx.Commit() != nil || !h.manager.journal.overviewReadPathMatches() {
		return StockRepositoryHandoffView{}, ErrStockRepositoryHandoff
	}
	return view, nil
}
