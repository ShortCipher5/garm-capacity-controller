// Repository enrollment shares the management journal and its single unresolved
// write slot with pool staging. Stock lost acknowledgements stay blocked.
package garmmanagement

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

const repoEnrollmentOp = "enroll_github_repository_v1"
const repoEnrollmentReason = "enroll reviewed GitHub repository"

// ErrStockRegistrationUnverified means the local historical acknowledgement is
// intact, but the exact stock row and its GitHub identity could not be verified
// now. It never permits erasing the acknowledgement or repeating a create.
var ErrStockRegistrationUnverified = errors.New("acknowledged stock registration is not currently verified")

// RepositoryLinkPlan contains deployment-owned identifiers, never credentials,
// URLs or a browser-provided policy. ForgeIdentity is the canonical forge's
// SHA-256 identity. RecipeRevision binds the selected credential reference,
// webhook policy and account/installation; BudgetRevision binds the fixed pool
// template and shared-budget target. Human-readable names are not identities.
type RepositoryLinkPlan struct {
	ForgeIdentity      string `json:"forge_identity"`
	GitHubRepositoryID int64  `json:"github_repository_id"`
	RecipeRevision     string `json:"recipe_revision"`
	BudgetRevision     string `json:"budget_revision"`
	StockOwnerID       int64  `json:"stock_owner_id,omitempty"`
	StockOwner         string `json:"stock_owner,omitempty"`
	StockName          string `json:"stock_name,omitempty"`
}

type repositoryLinkIntent struct {
	Operation string             `json:"operation"`
	Plan      RepositoryLinkPlan `json:"plan"`
}

// RepositoryEnrollment is historical receipt evidence, not a budget attachment,
// active pool, or permission to create runners.
type RepositoryEnrollment struct {
	RequestID            string             `json:"request_id"`
	ManagementIdentity   string             `json:"management_identity"`
	JournalLineage       string             `json:"journal_lineage"`
	Plan                 RepositoryLinkPlan `json:"plan"`
	RepositoryID         string             `json:"garm_repository_id"`
	Confirmed            bool               `json:"confirmed"`
	StockBindingObserved bool               `json:"stock_binding_observed,omitempty"`
}

// Implementations must enforce exclusive enrollment and verify the live forge
// identity, installation authorization, fixed credential/webhook policy and
// budget revision immediately before dispatch. Confirm reads the exact GARM
// UUID and verifies its binding to the immutable forge repository, not a name.
// A provider unable to establish this contract must not opt in.
type repositoryEnrollmentRemote interface {
	RepositoryEnrollmentEnabled() bool
	ReviewRepositoryLink(context.Context, RepositoryLinkPlan) error
	PostReviewedRepository(context.Context, string, RepositoryLinkPlan) (string, error)
}
type repositorySettlementReader interface {
	ReadSettledRepository(context.Context, string, string, RepositoryLinkPlan) (RepositoryEnrollmentProof, error)
}

// Stock cannot implement the stronger immutable upstream operation proof.
// Only a validated positive POST ACK captured by this journal is eligible.
type stockAcknowledgedRepositoryVerifier interface {
	verifyAcknowledgedStockRepository(context.Context, RepositoryEnrollment) error
}

// Optional, read-only recovery capability. The lookup must retrieve the durable
// upstream operation by its key (not by repository slug), authenticate its
// writer and verify its independent journal lineage. A missing/in-flight/invalid
// operation is not evidence of absence and must never trigger another POST.
// Stock GARM v0.2.2 does not expose this capability.
type repositorySettlementFinder interface {
	LookupSettledRepository(ctx context.Context, lineage, key string) (RepositorySettlementRecord, error)
}

type RepositorySettlementRecord struct {
	JournalLineage string
	Proof          RepositoryEnrollmentProof
}

// The adapter builds this only from verified upstream evidence, not by
// echoing its arguments. A generic repository GET cannot establish settlement.
type RepositoryEnrollmentProof struct {
	RequestID          string
	ManagementIdentity string
	RepositoryID       string
	Plan               RepositoryLinkPlan
	OperationSettled   bool
}

func verifiedRepositoryLink(ctx context.Context, remote repositoryEnrollmentRemote, r RepositoryEnrollment) bool {
	if stock, ok := remote.(stockAcknowledgedRepositoryVerifier); ok {
		return r.Plan.StockOwnerID > 0 && stock.verifyAcknowledgedStockRepository(ctx, r) == nil
	}
	reader, ok := remote.(repositorySettlementReader)
	if !ok || r.Plan.StockOwnerID > 0 {
		return false
	}
	proof, err := reader.ReadSettledRepository(ctx, r.RequestID, r.RepositoryID, r.Plan)
	return err == nil && proof == (RepositoryEnrollmentProof{r.RequestID, r.ManagementIdentity, r.RepositoryID, r.Plan, true})
}

func (p RepositoryLinkPlan) valid() bool {
	stock := p.StockOwnerID != 0 || p.StockOwner != "" || p.StockName != ""
	if stock && (p.StockOwnerID < 1 || !(garmapi.StockRepositoryIdentity{Owner: p.StockOwner, Name: p.StockName}).Valid()) {
		return false
	}
	return validJournalLineage(p.ForgeIdentity) && p.GitHubRepositoryID > 0 && validJournalLineage(p.RecipeRevision) && validJournalLineage(p.BudgetRevision)
}

// The journal operation key is stable across retries, operator sessions, and
// changed recipe revisions. A changed plan conflicts rather than re-POSTing.
// It is NOT a GARM UUID and must never be queried against GARM.
func (p RepositoryLinkPlan) operationKey(management string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%d", repoEnrollmentOp, management, p.ForgeIdentity, p.GitHubRepositoryID)))
	sum[6] = (sum[6] & 0x0f) | 0x80
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}
func (m *Manager) linkIntent(p RepositoryLinkPlan) (RepositoryEnrollment, repositoryLinkIntent, string, error) {
	identity := m.remote.ManagementIdentity()
	if !p.valid() || !validJournalLineage(identity) {
		return RepositoryEnrollment{}, repositoryLinkIntent{}, "", garmapi.ErrManagementUnsafe
	}
	key := p.operationKey(identity)
	desired := repositoryLinkIntent{repoEnrollmentOp, p}
	hash, e := requestHash(key, key, p.RecipeRevision, "repository", repoEnrollmentReason, desired)
	return RepositoryEnrollment{RequestID: key, ManagementIdentity: identity, JournalLineage: m.journal.Lineage(), Plan: p}, desired, hash, e
}

func decodeEnrollment(raw []byte, want RepositoryEnrollment, confirmed bool) (RepositoryEnrollment, error) {
	var v RepositoryEnrollment
	if json.Unmarshal(raw, &v) != nil || !bytes.Equal(encoded(v), raw) || !validUUID(v.RepositoryID) || v.RepositoryID == "00000000-0000-0000-0000-000000000000" {
		return RepositoryEnrollment{}, ErrJournal
	}
	want.RepositoryID = v.RepositoryID
	want.Confirmed = confirmed
	want.StockBindingObserved = confirmed && want.Plan.StockOwnerID > 0
	if v != want {
		return RepositoryEnrollment{}, ErrJournal
	}
	return v, nil
}

// Only the specific receipt written for a stock attempt conclusively rejected
// before dispatch may be offered for resubmission; stock unknown outcomes can
// contain the same empty UUID, but have a different durable state.
func (r RepositoryEnrollment) stockRejectedRetry() func([]byte) bool {
	if r.Plan.StockOwnerID == 0 {
		return nil
	}
	expected := encoded(r)
	return func(raw []byte) bool { return bytes.Equal(raw, expected) }
}

// EnrollReviewedRepository performs at most one dispatch for a reviewed forge
// repository in this journal. Unknown outcomes never cause an automatic retry.
func (m *Manager) EnrollReviewedRepository(ctx context.Context, p RepositoryLinkPlan) (RepositoryEnrollment, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if e := m.enter(ctx); e != nil {
		return RepositoryEnrollment{}, e
	}
	defer m.leave()
	remote, ok := m.remote.(repositoryEnrollmentRemote)
	if !ok || !remote.RepositoryEnrollmentEnabled() {
		return RepositoryEnrollment{}, garmapi.ErrManagementDisabled
	}
	result, desired, hash, e := m.linkIntent(p)
	if e != nil {
		return RepositoryEnrollment{}, e
	}
	key := result.RequestID
	retry := result.stockRejectedRetry()
	if raw, found, e := m.journal.replayWithRejectedRetry(ctx, key, hash, retry); e != nil {
		return RepositoryEnrollment{}, e
	} else if found {
		return decodeEnrollment(raw, result, true)
	}
	if e := remote.ReviewRepositoryLink(ctx, p); e != nil {
		return RepositoryEnrollment{}, garmapi.ErrManagementConflict
	}
	intent := Intent{RequestID: key, Kind: "repository", Target: key, Reason: repoEnrollmentReason, Before: encoded(struct{}{}), Desired: encoded(desired)}
	if raw, e := m.journal.beginWithRejectedRetry(ctx, intent, hash, p.RecipeRevision, retry); e != nil {
		return RepositoryEnrollment{}, e
	} else if raw != nil {
		return decodeEnrollment(raw, result, true)
	}
	id, postErr := remote.PostReviewedRepository(ctx, key, p)
	// Only typed errors from the no-dispatch path can release the single
	// unresolved write slot. A returned ID contradicts those errors, so such
	// results stay unknown. A crash before recording what happened still holds.
	if id == "" && errors.Is(postErr, garmapi.ErrManagementNotDispatched) && !errors.Is(postErr, garmapi.ErrManagementOutcomeUnknown) {
		persist, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if e := m.journal.finish(persist, key, "rejected", encoded(result)); e != nil {
			return RepositoryEnrollment{}, ErrOutcomeUnknown
		}
		return RepositoryEnrollment{}, postErr
	}

	valid := (p.StockOwnerID == 0 || postErr == nil) && validUUID(id) && id != "00000000-0000-0000-0000-000000000000"
	if valid {
		result.RepositoryID = id
		persist, done := context.WithTimeout(context.Background(), 5*time.Second)
		e = m.journal.transaction(persist, func(tx *sql.Tx) error {
			u, e := tx.Exec("UPDATE intents SET result_json=?,updated_at=? WHERE request_id=? AND request_hash=? AND state='pending' AND result_json IS NULL", encoded(result), timestamp(), key, hash)
			if e != nil {
				return ErrJournal
			}
			n, e := u.RowsAffected()
			if e != nil || n != 1 {
				return ErrJournal
			}
			return audit(tx, key, "repository_uuid_received", encoded(result))
		})
		done()
		if e != nil {
			return RepositoryEnrollment{}, ErrOutcomeUnknown
		}
	}
	if postErr != nil || !valid || !verifiedRepositoryLink(ctx, remote, result) {
		persist, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		_ = m.journal.finish(persist, key, "unknown", encoded(result))
		return RepositoryEnrollment{}, ErrOutcomeUnknown
	}
	result.Confirmed = true
	result.StockBindingObserved = p.StockOwnerID > 0
	persist, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	if e := m.journal.finish(persist, key, "confirmed", encoded(result)); e != nil {
		return RepositoryEnrollment{}, ErrOutcomeUnknown
	}
	return result, nil
}

// RecoverReviewedRepository uses a captured exact UUID, or (after a lost ACK)
// a separately authenticated, settled operation keyed to this exact journal.
// Even the latter requires a second exact-UUID read. No writes to GARM, searches
// by slug, reconstruction of a missing intent or fallback to a listing.
func (m *Manager) RecoverReviewedRepository(ctx context.Context, p RepositoryLinkPlan) (RepositoryEnrollment, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if e := m.enter(ctx); e != nil {
		return RepositoryEnrollment{}, e
	}
	defer m.leave()
	r, ok := m.remote.(repositoryEnrollmentRemote)
	if !ok || !r.RepositoryEnrollmentEnabled() {
		return RepositoryEnrollment{}, garmapi.ErrManagementDisabled
	}
	want, desired, hash, e := m.linkIntent(p)
	if e != nil {
		return RepositoryEnrollment{}, e
	}
	var h, state, kind, target, role, reason, expected string
	var raw, written []byte
	var resultIsNull bool
	if e = m.journal.db.QueryRowContext(ctx, "SELECT request_hash,state,desired_json,result_json,result_json IS NULL,kind,target,role,reason,expected FROM intents WHERE request_id=?", want.RequestID).Scan(&h, &state, &written, &raw, &resultIsNull, &kind, &target, &role, &reason, &expected); e != nil {
		return RepositoryEnrollment{}, ErrJournal
	}
	if h != hash || !bytes.Equal(written, encoded(desired)) {
		return RepositoryEnrollment{}, ErrRequestConflict
	}
	if kind != "repository" || target != want.RequestID || role != "management" || reason != repoEnrollmentReason || expected != p.RecipeRevision {
		return RepositoryEnrollment{}, ErrJournal
	}
	if state == "confirmed" {
		got, err := decodeEnrollment(raw, want, true)
		if err != nil {
			return RepositoryEnrollment{}, err
		}
		// Replaying registration returns its historical receipt; *recovery*
		// asks whether the recorded stock registration can still be observed.
		// Do not downgrade the receipt: even a 404 does not permit another POST.
		if got.StockBindingObserved && !verifiedRepositoryLink(ctx, r, got) {
			return RepositoryEnrollment{}, ErrStockRegistrationUnverified
		}
		return got, nil
	}
	if state != "unknown" && state != "pending" {
		return RepositoryEnrollment{}, ErrBlocked
	}
	got, e := decodeEnrollment(raw, want, false)
	if e != nil {
		// nil is a crash before UUID capture. An exact empty receipt is persisted
		// when the POST may have reached GARM without an acknowledgment. Never
		// replace a corrupt or contradictory captured receipt via lookup.
		finder, ok := m.remote.(repositorySettlementFinder)
		missingBeforeACK := resultIsNull && state == "pending"
		explicitLostACK := !resultIsNull && bytes.Equal(raw, encoded(want))
		if want.Plan.StockOwnerID > 0 || !ok || (!missingBeforeACK && !explicitLostACK) {
			return RepositoryEnrollment{}, ErrBlocked
		}
		rec, err := finder.LookupSettledRepository(ctx, want.JournalLineage, want.RequestID)
		id := rec.Proof.RepositoryID
		if err != nil || ctx.Err() != nil || rec.JournalLineage != want.JournalLineage ||
			!validUUID(id) || id == "00000000-0000-0000-0000-000000000000" ||
			rec.Proof != (RepositoryEnrollmentProof{want.RequestID, want.ManagementIdentity, id, want.Plan, true}) {
			return RepositoryEnrollment{}, ErrOutcomeUnknown
		}
		got = want
		got.RepositoryID = id
	}
	if !verifiedRepositoryLink(ctx, r, got) {
		return RepositoryEnrollment{}, ErrOutcomeUnknown
	}
	got.Confirmed = true
	got.StockBindingObserved = want.Plan.StockOwnerID > 0
	// A second Manager can be recovering or capturing the ACK concurrently.
	// Commit only against the exact state and receipt read before upstream I/O.
	e = m.journal.transaction(ctx, func(tx *sql.Tx) error {
		result := encoded(got)
		q, err := tx.Exec("UPDATE intents SET state='confirmed',result_json=?,updated_at=? WHERE request_id=? AND request_hash=? AND state=? AND result_json IS ?", result, timestamp(), got.RequestID, hash, state, raw)
		if err != nil {
			return ErrJournal
		}
		n, err := q.RowsAffected()
		if err != nil || n != 1 {
			return ErrOutcomeUnknown
		}
		return audit(tx, got.RequestID, "confirmed", result)
	})
	if e != nil {
		if raw, found, e := m.journal.replay(ctx, got.RequestID, hash); e == nil && found {
			existing, err := decodeEnrollment(raw, want, true)
			if err == nil && existing == got {
				return existing, nil
			}
		}
		return RepositoryEnrollment{}, ErrOutcomeUnknown
	}
	return got, nil
}
