package garmmanagement

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

const repositoryActivationProtocol = "repository-pool-activation/v1"
const repositoryActivationReason = "activate exact reviewed repository pool through qualified writer"

var errRepositoryActivationUnavailable = errors.New("qualified repository activation unavailable")

// The repository, pool and source fields come from the same #536 read,
// protected startup configuration, and the existing journal. The group is a fixed
// caller-side review choice, never an upstream writable URL or name fallback.
type repositoryActivationSubject struct {
	OriginalRegistration, DisabledStage, Repository, Pool, Group string
	ManagementIdentity, JournalLineage, Provider, ForgeEndpoint  string
	DisabledFingerprint, SpecFingerprint                         string
	GitHubSource                                                 string
	GitHubID, GitHubOwnerID                                      int64
	DisabledGeneration                                           uint64
}

// These fields require an independent held admission and installed-writer
// boundary. Exact GARM/GitHub GETs, a closed inactive route and a configured
// credential do not prove either authority.
type repositoryActivationPermit struct {
	Subject                                                               repositoryActivationSubject
	AdmissionLedger, MembershipReceipt, AdmissionRevision, AdmissionRoute string
	InstalledWriter, WriterEpoch, ExpectedSourceRevision                  string
}

type repositoryActivationPlan struct {
	Protocol, OperationID string
	Permit                repositoryActivationPermit
}

type repositoryActivationDispatch struct {
	API, PlanHash string
}

// A positive receipt describes only the original committed operation. A
// rejection receipt must prove the original operation definitively had no
// effect. Neither result establishes that the pool has the same state now.
type repositoryActivationReceipt struct {
	Protocol, OperationID, PlanHash, InstalledWriter, WriterEpoch string
	PriorRevision, CommittedRevision, Outcome                     string
}

type repositoryActivationSend func(context.Context, repositoryActivationPlan, string, func() bool) (repositoryActivationReceipt, error)

// No production type implements this contract. The admission and writer fences
// must be held across a synchronous callback, including cancellation. send must atomically
// compare the source revision and exact disabled pool scope and record the
// original receipt with the enable, on the independently qualified authority.
// It must call beforeSource at the final source dispatch boundary.
// lookupOriginal is lookup-only, not an idempotent mutation replay; neither
// method may manufacture a receipt from a current GET or caller's echoed fields.
type repositoryActivationAuthority interface {
	identity() string
	withActivation(context.Context, repositoryActivationSubject, func(repositoryActivationPermit, repositoryActivationSend, func() bool) error) error
	lookupOriginal(context.Context, repositoryActivationPlan, string, func() bool) (repositoryActivationReceipt, error)
}

func repositoryActivationKey(stageID string) string {
	sum := sha256.Sum256([]byte(repositoryActivationProtocol + "\x00" + stageID))
	sum[6], sum[8] = (sum[6]&0x0f)|0x80, (sum[8]&0x3f)|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func (p repositoryActivationPermit) valid() bool {
	s := p.Subject
	return originUUID(s.OriginalRegistration) && originUUID(s.DisabledStage) && s.OriginalRegistration != s.DisabledStage &&
		originUUID(s.Repository) && originUUID(s.Pool) && originUUID(s.Group) &&
		validJournalLineage(s.ManagementIdentity) && validJournalLineage(s.JournalLineage) &&
		originText(s.Provider, 128) && originText(s.ForgeEndpoint, 128) &&
		s.GitHubID > 0 && s.GitHubOwnerID > 0 && validJournalLineage(s.GitHubSource) &&
		validJournalLineage(s.DisabledFingerprint) && validJournalLineage(s.SpecFingerprint) &&
		validJournalLineage(p.AdmissionLedger) && validJournalLineage(p.MembershipReceipt) && validJournalLineage(p.AdmissionRevision) && validJournalLineage(p.AdmissionRoute) &&
		validJournalLineage(p.InstalledWriter) && validJournalLineage(p.WriterEpoch) && validJournalLineage(p.ExpectedSourceRevision)
}

func (p repositoryActivationPlan) hash() (string, error) {
	if p.Protocol != repositoryActivationProtocol || !p.Permit.valid() || p.OperationID != repositoryActivationKey(p.Permit.Subject.DisabledStage) {
		return "", errRepositoryActivationUnavailable
	}
	return requestHash(p.OperationID, p.Permit.Subject.Pool, p.Permit.ExpectedSourceRevision, "pool", repositoryActivationReason, p)
}

func (r repositoryActivationReceipt) matches(plan repositoryActivationPlan, hash string) bool {
	if r.Protocol != plan.Protocol || r.OperationID != plan.OperationID ||
		r.PlanHash != hash || r.InstalledWriter != plan.Permit.InstalledWriter || r.WriterEpoch != plan.Permit.WriterEpoch ||
		r.PriorRevision != plan.Permit.ExpectedSourceRevision {
		return false
	}
	switch r.Outcome {
	case "enabled":
		return validJournalLineage(r.CommittedRevision) && r.CommittedRevision != r.PriorRevision
	case "rejected_no_effect":
		return r.CommittedRevision == ""
	}
	return false
}

func repositoryActivationContext(ctx context.Context) (context.Context, context.CancelFunc, func() bool, bool) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, nil, false
	}
	started := time.Now()
	budget := 5 * time.Second
	if inherited, ok := ctx.Deadline(); ok && inherited.Sub(started) < budget {
		budget = inherited.Sub(started)
	}
	if budget <= 0 {
		return nil, nil, nil, false
	}
	deadline := started.Add(budget)
	bounded, cancel := context.WithDeadline(ctx, deadline)
	return bounded, cancel, func() bool { return bounded.Err() == nil && time.Now().Before(deadline) }, true
}

// activateConfiguredRepositoryPool is a private coordinator, not a stock
// writer adapter and not an operator endpoint. Both a fresh source join and a
// held admission/writer scope are required before it journals any intent.
func (r *RepositoryPreactivationReviewer) activateConfiguredRepositoryPool(ctx context.Context, group string, authority repositoryActivationAuthority) (repositoryActivationReceipt, error) {
	var none repositoryActivationReceipt
	if r == nil || r.manager == nil || authority == nil || !originUUID(group) || !validJournalLineage(authority.identity()) {
		return none, errRepositoryActivationUnavailable
	}
	ctx, cancel, current, ok := repositoryActivationContext(ctx)
	if !ok {
		return none, errRepositoryActivationUnavailable
	}
	defer cancel()
	m := r.manager
	if err := m.enter(ctx); err != nil {
		return none, err
	}
	defer m.leave()
	id := repositoryActivationKey(r.stage.RequestID)
	// A known original request is never submitted a second time, even
	// when the original outcome was definitely rejected.
	var exists bool
	err := m.journal.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM intents WHERE request_id=?)", id).Scan(&exists)
	if err != nil || exists {
		return none, ErrBlocked
	}
	if !current() {
		return none, errRepositoryActivationUnavailable
	}
	facts, err := m.reviewOriginalRepositoryPreactivation(ctx, r.originRequestID, nil, r.stage, r.github)
	if err != nil || !current() {
		return none, errRepositoryActivationUnavailable
	}
	seen := facts.Pool
	subject := repositoryActivationSubject{
		OriginalRegistration: facts.OriginRequestID, DisabledStage: seen.RequestID, Repository: seen.RepositoryID,
		Pool: seen.PoolID, Group: group, ManagementIdentity: seen.ManagementIdentity, JournalLineage: seen.JournalLineage,
		Provider: seen.ProviderName, ForgeEndpoint: seen.ForgeEndpointName, DisabledFingerprint: seen.PoolFingerprint,
		SpecFingerprint: seen.SpecFingerprint, DisabledGeneration: seen.Generation,
		GitHubID: facts.GitHubID, GitHubOwnerID: facts.GitHubOwnerID, GitHubSource: facts.GitHubSource,
	}
	var answer atomic.Pointer[repositoryActivationReceipt]
	var called, scopeActive atomic.Bool
	scopeActive.Store(true)
	err = authority.withActivation(ctx, subject, func(p repositoryActivationPermit, send repositoryActivationSend, held func() bool) error {
		if !scopeActive.Load() || !called.CompareAndSwap(false, true) || p.Subject != subject || authority.identity() != p.InstalledWriter || send == nil || held == nil {
			return errRepositoryActivationUnavailable
		}
		atSource := func() bool {
			return scopeActive.Load() && current() && m.journal.overviewReadPathMatches() && held() && authority.identity() == p.InstalledWriter
		}
		if !atSource() {
			return errRepositoryActivationUnavailable
		}
		plan := repositoryActivationPlan{repositoryActivationProtocol, id, p}
		hash, err := plan.hash()
		if err != nil {
			return err
		}
		op := repositoryActivationIntent(plan, hash)
		found, err := m.journal.begin(ctx, op, hash, p.ExpectedSourceRevision)
		if err != nil {
			return err
		}
		if found != nil {
			return ErrBlocked
		}
		if !atSource() {
			// The coordinator did not invoke the adapter, unlike ambiguity
			// after a sent request. Never treat adapter errors as this case.
			if m.persistRepositoryActivation(plan, hash, "rejected", nil) != nil {
				return ErrOutcomeUnknown
			}
			return errRepositoryActivationUnavailable
		}
		var checkedGuard atomic.Bool
		receipt, err := send(ctx, plan, hash, func() bool {
			if atSource() {
				checkedGuard.Store(true)
				return true
			}
			return false
		})
		if err != nil || !checkedGuard.Load() || !atSource() || !receipt.matches(plan, hash) {
			_ = m.persistRepositoryActivation(plan, hash, "unknown", nil)
			return ErrOutcomeUnknown
		}
		if err := m.persistOriginalRepositoryActivationReceipt(plan, hash, receipt); err != nil {
			return err
		}
		answer.Store(&receipt)
		return nil
	})
	scopeActive.Store(false)
	if err != nil {
		return none, err
	}
	result := answer.Load()
	if !called.Load() || result == nil {
		return none, errRepositoryActivationUnavailable
	}
	return *result, nil
}

func repositoryActivationIntent(plan repositoryActivationPlan, hash string) Intent {
	return Intent{RequestID: plan.OperationID, Kind: "pool", Target: plan.Permit.Subject.Pool, Reason: repositoryActivationReason,
		Before: encoded(struct{}{}), Desired: encoded(plan), Dispatch: encoded(repositoryActivationDispatch{repositoryActivationProtocol, hash})}
}

// RequiresOriginalRepositoryActivationReceipt is a recovery requirement,
// never confirmation that an activation took place. Recognize either reserved
// marker to deny generic observation/replay even in a malformed record.
func RequiresOriginalRepositoryActivationReceipt(i Intent) bool {
	if i.Kind != "pool" || (i.State != "pending" && i.State != "unknown") {
		return false
	}
	var mark struct{ API string }
	if json.Unmarshal(i.Dispatch, &mark) == nil && mark.API == repositoryActivationProtocol {
		return true
	}
	var desired struct{ Protocol string }
	return json.Unmarshal(i.Desired, &desired) == nil && desired.Protocol == repositoryActivationProtocol
}

func (m *Manager) persistOriginalRepositoryActivationReceipt(plan repositoryActivationPlan, hash string, receipt repositoryActivationReceipt) error {
	state := "confirmed"
	if receipt.Outcome == "rejected_no_effect" {
		state = "rejected"
	}
	if !receipt.matches(plan, hash) || m.persistRepositoryActivation(plan, hash, state, encoded(receipt)) != nil {
		return ErrOutcomeUnknown
	}
	return nil
}

func (m *Manager) persistRepositoryActivation(plan repositoryActivationPlan, hash, state string, raw []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	in := repositoryActivationIntent(plan, hash)
	return m.journal.transaction(ctx, func(tx *sql.Tx) error {
		if !m.journal.overviewReadPathMatches() || !m.registrationOriginJournalIs(ctx, registrationOriginScope{
			Management: plan.Permit.Subject.ManagementIdentity, Journal: plan.Permit.Subject.JournalLineage,
		}, tx) {
			return ErrJournal
		}
		res, err := tx.ExecContext(ctx, `UPDATE intents SET state=?,result_json=?,updated_at=?
 WHERE request_id=? AND request_hash=? AND kind='pool' AND role='management' AND target=? AND expected=? AND reason=?
 AND before_json=? AND desired_json=? AND dispatch_json=? AND result_json IS NULL AND state IN ('pending','unknown')`,
			state, raw, timestamp(), in.RequestID, hash, in.Target, plan.Permit.ExpectedSourceRevision, in.Reason,
			[]byte(in.Before), []byte(in.Desired), []byte(in.Dispatch))
		if err != nil {
			return ErrJournal
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrJournal
		}
		return audit(tx, in.RequestID, state, raw)
	})
}

// recoverConfiguredRepositoryPool only asks the same qualified authority for
// the original durable receipt. It never asks current settings, re-reviews the
// now potentially enabled pool, or re-presents the mutation after an outage.
func (r *RepositoryPreactivationReviewer) recoverConfiguredRepositoryPool(ctx context.Context, group string, authority repositoryActivationAuthority) (repositoryActivationReceipt, error) {
	var none repositoryActivationReceipt
	if r == nil || r.manager == nil || authority == nil || !originUUID(group) || !validJournalLineage(authority.identity()) {
		return none, errRepositoryActivationUnavailable
	}
	ctx, cancel, current, ok := repositoryActivationContext(ctx)
	if !ok {
		return none, errRepositoryActivationUnavailable
	}
	defer cancel()
	m := r.manager
	if err := m.enter(ctx); err != nil {
		return none, err
	}
	defer m.leave()
	if !current() || !m.journal.overviewReadPathMatches() {
		return none, errRepositoryActivationUnavailable
	}
	id := repositoryActivationKey(r.stage.RequestID)
	var plan repositoryActivationPlan
	var hash, target, expected string
	var before, desired, dispatch []byte
	err := m.journal.db.QueryRowContext(ctx, `SELECT request_hash,target,expected,before_json,
 CASE WHEN length(desired_json)<=8192 THEN desired_json END,dispatch_json FROM intents
 WHERE request_id=? AND kind='pool' AND role='management' AND reason=? AND result_json IS NULL AND state IN ('pending','unknown')`, id, repositoryActivationReason).
		Scan(&hash, &target, &expected, &before, &desired, &dispatch)
	if err != nil || json.Unmarshal(desired, &plan) != nil || !bytes.Equal(encoded(plan), desired) {
		return none, ErrBlocked
	}
	computed, err := plan.hash()
	s := plan.Permit.Subject
	if err != nil || computed != hash || plan.OperationID != id || target != s.Pool ||
		expected != plan.Permit.ExpectedSourceRevision || !bytes.Equal(before, encoded(struct{}{})) ||
		!bytes.Equal(dispatch, encoded(repositoryActivationDispatch{repositoryActivationProtocol, hash})) ||
		s.OriginalRegistration != r.originRequestID || s.DisabledStage != r.stage.RequestID ||
		s.Repository != r.stage.RepositoryID || s.Pool != r.stage.PoolID || s.ForgeEndpoint != r.stage.ForgeEndpoint ||
		s.Group != group || s.ManagementIdentity != m.remote.ManagementIdentity() || s.JournalLineage != m.journal.Lineage() ||
		plan.Permit.InstalledWriter != authority.identity() || !m.registrationOriginJournalIs(ctx, registrationOriginScope{
		Management: s.ManagementIdentity, Journal: s.JournalLineage,
	}, m.journal.db) {
		return none, ErrBlocked
	}
	atSource := func() bool {
		return current() && m.journal.overviewReadPathMatches() && authority.identity() == plan.Permit.InstalledWriter
	}
	if !atSource() {
		return none, ErrBlocked
	}
	var checkedGuard atomic.Bool
	receipt, err := authority.lookupOriginal(ctx, plan, hash, func() bool {
		if atSource() {
			checkedGuard.Store(true)
			return true
		}
		return false
	})
	if err != nil || !checkedGuard.Load() || !atSource() || !receipt.matches(plan, hash) {
		return none, ErrOutcomeUnknown
	}
	if err := m.persistOriginalRepositoryActivationReceipt(plan, hash, receipt); err != nil {
		return none, err
	}
	return receipt, nil
}
