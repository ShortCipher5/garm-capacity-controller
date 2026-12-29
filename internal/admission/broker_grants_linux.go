package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"slices"
	"time"
)

var ErrBrokerGrant = fmt.Errorf("%w: matching durable broker grant required", ErrDenied)

// BrokerGrantSpec is server-owned admission configuration, never provider JSON.
// Execution.Name must be empty: the real stock runner identity exists only at
// redemption. A grant is a capacity charge, not permission to execute a create.
type BrokerGrantSpec struct {
	Authority           StockProviderAuthority `json:"authority"`
	Host                string                 `json:"host"`
	HostBindingSequence int64                  `json:"host_binding_sequence"`
	Resources           Resources              `json:"resources"`
	Execution           ExecutionImage         `json:"execution"`
	ExpiresAt           time.Time              `json:"expires_at"`
}
type BrokerGrant struct {
	ID                   string          `json:"id"`
	Spec                 BrokerGrantSpec `json:"spec"`
	State                string          `json:"state"`
	RequestKey           string          `json:"request_key,omitempty"`
	StagedDirStorage     bool            `json:"staged_dir_storage,omitempty"`
	PendingDirCreate     bool            `json:"pending_dir_create,omitempty"`
	PendingDirRequestKey string          `json:"-"`
	issuedSequence       int64
	IssuedAt             time.Time `json:"-"`
	EvidenceBound        bool      `json:"-"`
	superseded           bool
}

// Superseded reports that a coherent ledger read found a newer reconciliation,
// policy or profile revision. Such unused commitments stay charged until their retirement commits.
func (g BrokerGrant) Superseded() bool { return g.superseded }

// RedeemableAt checks only the grant's state and clock window. A caller
// still needs the current scope, binding and full capacity checks.
func (g BrokerGrant) RedeemableAt(now time.Time) bool {
	return g.redeemableAt(now, false)
}

func (g BrokerGrant) redeemableAt(now time.Time, exactDirRegistration bool) bool {
	return g.State == "unused" && !g.Superseded() && !g.IssuedAt.IsZero() &&
		!now.Before(g.IssuedAt) && (exactDirRegistration || g.Spec.ExpiresAt.After(now))
}

// EvidenceNotBefore is the time at which the broker validated its evidence.
// The spec expiries supply the upper bound. Older manifests omit the lower bound.
type BrokerGrantBatch struct {
	ID                string            `json:"id"`
	ExpectedSequence  int64             `json:"expected_sequence"`
	PolicyRevision    int64             `json:"policy_revision"`
	Grants            []BrokerGrantSpec `json:"grants"`
	EvidenceNotBefore *time.Time        `json:"evidence_not_before,omitempty"`
}

// PoolBinding resolves the exact native identity behind a physical placement.
func (v BrokerGrantState) PoolBinding(pool, host string) (HostBinding, bool) {
	if b, ok := v.PoolHostBindings[pool]; ok {
		return b, b.Host == host
	}
	b, ok := v.HostBindings[host]
	return b, ok
}

type BrokerGrantState struct {
	BurstRemaining  map[string]int64      `json:"burst_remaining,omitempty"`
	Lent            map[string]int64      `json:"lent,omitempty"`
	Repayment       []string              `json:"repayment,omitempty"`
	Sizing          *SizingRoute          `json:"sizing,omitempty"`
	WorkflowChoices []WorkflowChoice      `json:"workflow_choices,omitempty"`
	FairUse         map[string]FairStatus `json:"fair_use,omitempty"`
	// ReadyDirCharges are frozen reservations discounted only in the
	// concurrent grant plan so each lane can redeem its existing slot.
	ReadyDirCharges    []BrokerPlanningCharge         `json:"ready_dir_charges,omitempty"`
	DirPreparations    []DirPreparation               `json:"dir_preparations,omitempty"`
	PoolHostBindings   map[string]HostBinding         `json:",omitempty"`
	PoolNativeDomains  map[string]NativeDomainBinding `json:",omitempty"`
	PendingBirthPools  map[string]PendingBirthPool    `json:",omitempty"`
	ArtifactOverheads  []NativeArtifactOverhead
	DomainOverheads    []NativeDomainOverhead
	NativeDomains      map[int64]NativeDomainBinding
	PoolProfiles       map[string]BrokerPoolProfile
	PoolOwnerConflicts map[string]bool
	Allocated          Allocations
	HostBindings       map[string]HostBinding
	ExecutionPlans     map[string]ExecutionPlan
	Sequence           int64
	Policy             BrokerPolicy
	Config             Config
	Ready              bool
	Epoch              int64
	Reservations       map[string]Reservation
	Inventory          []InventoryResource
	Released           map[string]bool
	Grants             []BrokerGrant
}

const sqliteBrokerGrantSchema = `
CREATE TABLE broker_grant_legacy_stock (request_key TEXT PRIMARY KEY NOT NULL REFERENCES execution_plans(request_key)) STRICT;
INSERT INTO broker_grant_legacy_stock SELECT request_key FROM stock_provider_origins;
CREATE TRIGGER broker_grant_legacy_no_insert BEFORE INSERT ON broker_grant_legacy_stock BEGIN SELECT RAISE(ABORT,'legacy grant marker closed'); END;
CREATE TRIGGER broker_grant_legacy_no_update BEFORE UPDATE ON broker_grant_legacy_stock BEGIN SELECT RAISE(ABORT,'legacy grant marker immutable'); END;
CREATE TRIGGER broker_grant_legacy_no_delete BEFORE DELETE ON broker_grant_legacy_stock BEGIN SELECT RAISE(ABORT,'legacy grant marker permanent'); END;
CREATE TABLE broker_grant_batches (
 batch_id TEXT PRIMARY KEY NOT NULL, payload TEXT NOT NULL, payload_hash TEXT NOT NULL,
 sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)
) STRICT;
CREATE TABLE broker_grants (
 grant_id TEXT PRIMARY KEY NOT NULL,
 batch_id TEXT NOT NULL REFERENCES broker_grant_batches(batch_id),
 payload TEXT NOT NULL, payload_hash TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('unused','consumed','revoked','expired')),
 request_key TEXT UNIQUE REFERENCES execution_plans(request_key),
 CHECK((state='consumed' AND request_key IS NOT NULL) OR (state!='consumed' AND request_key IS NULL))
) STRICT;
CREATE TRIGGER broker_batch_no_update BEFORE UPDATE ON broker_grant_batches BEGIN SELECT RAISE(ABORT,'grant batch immutable'); END;
CREATE TRIGGER broker_batch_no_delete BEFORE DELETE ON broker_grant_batches BEGIN SELECT RAISE(ABORT,'grant batch permanent'); END;
CREATE TRIGGER broker_grant_no_delete BEFORE DELETE ON broker_grants BEGIN SELECT RAISE(ABORT,'grant permanent'); END;
CREATE TRIGGER broker_grant_identity_immutable BEFORE UPDATE ON broker_grants
WHEN OLD.grant_id IS NOT NEW.grant_id OR OLD.batch_id IS NOT NEW.batch_id OR OLD.payload IS NOT NEW.payload OR OLD.payload_hash IS NOT NEW.payload_hash
BEGIN SELECT RAISE(ABORT,'grant identity immutable'); END;
CREATE TRIGGER broker_grant_terminal BEFORE UPDATE ON broker_grants
WHEN OLD.state!='unused' OR NEW.state='unused'
BEGIN SELECT RAISE(ABORT,'grant transition forbidden'); END;
ALTER TABLE reservations ADD COLUMN accounting_version INTEGER NOT NULL DEFAULT 0;
CREATE TRIGGER reservation_current_accounting BEFORE INSERT ON reservations
WHEN NEW.accounting_version!=17
BEGIN SELECT RAISE(ABORT,'current shared grant accounting required'); END;
ALTER TABLE dispatches ADD COLUMN grant_accounting_version INTEGER NOT NULL DEFAULT 0;
CREATE TRIGGER dispatch_current_accounting BEFORE INSERT ON dispatches
WHEN NEW.grant_accounting_version!=17
BEGIN SELECT RAISE(ABORT,'current shared grant accounting required'); END;
PRAGMA user_version=17;
`

func grantHash(v any) (string, string, error) {
	raw, e := json.Marshal(v)
	if e != nil {
		return "", "", e
	}
	h := sha256.Sum256(raw)
	return string(raw), hex.EncodeToString(h[:]), nil
}
func validGrantSpec(g BrokerGrantSpec) bool {
	if g.Execution.Name != "" || g.HostBindingSequence <= 0 || g.ExpiresAt.IsZero() {
		return false
	}
	e := g.Execution
	e.Name = "grant-validation"
	r := Request{Pool: g.Authority.PoolID, Host: g.Host, Resources: g.Resources, Key: executionKey(e, g.Authority.PoolID)}
	return validRequest(r) && validExecution(e, r) && validStockOrigin(stockProviderOrigin{Authority: g.Authority, CommandDigest: fmt.Sprintf("%064d", 0)}, PlacementRequest{Pool: r.Pool, Execution: e})
}
func validBatchGrantSpecs(b BrokerGrantBatch) bool {
	if b.EvidenceNotBefore != nil && b.EvidenceNotBefore.IsZero() {
		return false
	}
	for _, g := range b.Grants {
		if !validGrantSpec(g) || (b.EvidenceNotBefore != nil && !g.ExpiresAt.After(*b.EvidenceNotBefore)) {
			return false
		}
	}
	return true
}
func grantProfileMatches(g BrokerGrantSpec, r PlacementRequest, a StockProviderAuthority) bool {
	e := r.Execution
	e.Name = ""
	return g.Authority == a && g.Resources == r.Resources && reflect.DeepEqual(g.Execution, e) && contains(r.Hosts, g.Host)
}
func sqliteBrokerGrants(tx *sql.Tx) ([]BrokerGrant, error) {
	rows, e := tx.Query(`SELECT g.grant_id,g.payload,g.payload_hash,g.state,COALESCE(g.request_key,''),b.sequence,a.recorded_at
 FROM broker_grants g LEFT JOIN broker_grant_batches b ON b.batch_id=g.batch_id
 LEFT JOIN audit a ON a.sequence=b.sequence AND a.kind='broker_grants_issued' AND a.request_key=b.batch_id
 WHERE g.payload!='' ORDER BY g.grant_id LIMIT 100001`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []BrokerGrant{}
	for rows.Next() {
		var g BrokerGrant
		var raw, hash string
		var issuance sql.NullString
		var sequence sql.NullInt64
		if e = rows.Scan(&g.ID, &raw, &hash, &g.State, &g.RequestKey, &sequence, &issuance); e != nil {
			return nil, e
		}
		g.issuedSequence = sequence.Int64
		g.IssuedAt, e = time.Parse(time.RFC3339Nano, issuance.String)
		if e != nil || !sequence.Valid || g.IssuedAt.IsZero() || g.issuedSequence <= 0 {
			return nil, ErrBrokerGrant
		}
		if len(out) >= 100000 || !bindingFingerprint(g.ID) || len(raw) > 16384 || json.Unmarshal([]byte(raw), &g.Spec) != nil || !validGrantSpec(g.Spec) || !g.Spec.ExpiresAt.After(g.IssuedAt) {
			return nil, ErrBrokerGrant
		}
		canonical, digest, e := grantHash(g.Spec)
		if e != nil || canonical != raw || digest != hash {
			return nil, ErrBrokerGrant
		}
		if (g.State == "consumed") != (g.RequestKey != "") {
			return nil, ErrBrokerGrant
		}
		out = append(out, g)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	rows.Close()
	if e = validateBrokerGrantHistory(tx, out); e != nil {
		return nil, e
	}
	return out, nil
}

// Every canonical DB allocation consumer uses this wrapper. Expired-but-unused
// grants remain charged until a durable terminal transition. Clock movement
// alone cannot release capacity.
func sqliteAllocationsWithGrants(tx *sql.Tx, c Config, r map[string]Reservation, i []InventoryResource, released map[string]bool) (Allocations, error) {
	return sqliteAllocationsForPurpose(tx, c, r, i, released, false)
}

// The grant planner may propose redeeming a staged runner's own reserved slot.
// Every mutation still includes that slot until the exact transfer commits.
func sqliteAllocationsForPurpose(tx *sql.Tx, c Config, r map[string]Reservation, i []InventoryResource, released map[string]bool, planning bool) (Allocations, error) {
	out, e := sqliteAllocations(c, r, i, released)
	if e != nil {
		return out, e
	}
	grants, e := sqliteBrokerGrants(tx)
	if e != nil {
		return Allocations{}, e
	}
	for _, g := range grants {

		if g.State == "consumed" {
			plan, e := executionPlanRecord(tx, g.RequestKey)
			if e != nil {
				return Allocations{}, ErrBrokerGrant
			}
			if plan.Request.Host != g.Spec.Host || plan.HostBindingSequence != g.Spec.HostBindingSequence || !grantProfileMatches(g.Spec, PlacementRequest{Execution: plan.Execution, Resources: plan.Request.Resources, Hosts: []string{plan.Request.Host}}, g.Spec.Authority) {
				return Allocations{}, ErrBrokerGrant
			}
			var originRaw string
			if tx.QueryRow("SELECT payload FROM stock_provider_origins WHERE request_key=?", g.RequestKey).Scan(&originRaw) != nil {
				return Allocations{}, ErrBrokerGrant
			}
			var origin stockProviderOrigin
			if json.Unmarshal([]byte(originRaw), &origin) != nil || origin.Authority != g.Spec.Authority {
				return Allocations{}, ErrBrokerGrant
			}
			reservation, ok := r[g.RequestKey]
			if !ok {
				cancelled, e := cancellationRecord(tx, g.RequestKey)
				if e != nil {
					return Allocations{}, ErrBrokerGrant
				}
				reservation.Request = cancelled.Request
			}
			if reservation.Request.Host != g.Spec.Host || reservation.Request.Pool != g.Spec.Authority.PoolID || reservation.Request.Resources != g.Spec.Resources {
				return Allocations{}, ErrBrokerGrant
			}
			continue
		}
		if g.State != "unused" {
			continue
		}
		if _, ok := c.Hosts[g.Spec.Host]; !ok {
			return Allocations{}, ErrBrokerGrant
		}
		if _, ok := c.Pools[g.Spec.Authority.PoolID]; !ok {
			return Allocations{}, ErrBrokerGrant
		}
		if !out.addPoolCharge(c, g.Spec.Host, g.Spec.Authority.PoolID, g.Spec.Resources) {
			return Allocations{}, ErrBrokerGrant
		}
	}
	records, e := sqliteNativeDomainOverheads(tx)
	if e != nil {
		return Allocations{}, e
	}
	if e = addDomainOverheads(&out, c, records); e != nil {
		return Allocations{}, e
	}
	artifacts, e := sqliteNativeArtifactOverheads(tx)
	if e != nil {
		return Allocations{}, e
	}
	if e = addArtifactOverheads(&out, c, artifacts); e != nil {
		return Allocations{}, e
	}
	if planning {
		exists, err := dirLaneTableExists(tx)
		if err != nil {
			return Allocations{}, err
		}
		if exists {
			if err := verifyDirLaneUpgrade(tx); err != nil {
				return Allocations{}, err
			}
		}
	} else {
		if err := addReservedDirLaneCharges(tx, c, &out); err != nil {
			return Allocations{}, err
		}
	}
	return out, nil
}
func sqliteBrokerPolicy(tx *sql.Tx) (BrokerPolicy, error) {
	var p BrokerPolicy
	var raw []byte
	e := tx.QueryRow("SELECT revision,document FROM broker_policy WHERE id=1").Scan(&p.Revision, &raw)
	if e != nil {
		return p, e
	}
	var groups []byte
	if e = tx.QueryRow("SELECT document FROM broker_group_policy WHERE id=1").Scan(&groups); e != nil {
		return p, e
	}
	if !p.readGroupDocument(groups) {
		return p, ErrBrokerGrant
	}
	if json.Unmarshal(raw, &p.Repositories) != nil || ValidateBrokerPolicy(p) != nil {
		return p, ErrBrokerGrant
	}
	return p, nil
}
func (s *SQLiteStore) ReadBrokerGrantState(ctx context.Context) (BrokerGrantState, error) {
	return s.readBrokerGrantState(ctx, nil, false, nil)
}

// ReadScalingAccounting captures the runner-size catalog and accounting at the
// same ledger revision. The catalog includes current retirements and references.
func (s *SQLiteStore) ReadScalingAccounting(ctx context.Context) (BrokerGrantState, []Profile, error) {
	var profiles []Profile
	state, err := s.readBrokerGrantState(ctx, &profiles, false, nil)
	if err != nil {
		return BrokerGrantState{}, nil, err
	}
	return state, profiles, nil
}

func (s *SQLiteStore) readBrokerGrantState(ctx context.Context, profiles *[]Profile, planning bool, laneWork *[]LanePlanningWork) (BrokerGrantState, error) {
	var v BrokerGrantState
	e := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var e error
		if v.DirPreparations, e = readDirPreparations(tx); e != nil {
			return e
		}
		v.Config, v.Ready, v.Epoch, _, e = sqliteMetadata(tx)
		if e != nil {
			return e
		}
		v.FairUse = fairStatuses(tx, v.Config, s.now())
		v.Ready = v.Ready && sqliteObservationsFresh(v.Config, s.now())
		if v.HostBindings, e = sqliteHostBindings(tx, v.Config); e != nil {
			return e
		}
		v.PoolOwnerConflicts = map[string]bool{}
		if v.PoolProfiles, e = readBrokerPoolProfiles(tx, v.PoolOwnerConflicts); e != nil {
			return e
		}
		// Resolve the exact immutable enrollment referenced by each saved profile
		// inside this transaction, never via a later independently timed read.
		v.NativeDomains = map[int64]NativeDomainBinding{}
		for _, profile := range v.PoolProfiles {
			for _, ref := range profile.Domains {
				if _, exists := v.NativeDomains[ref.Sequence]; exists {
					continue
				}
				if len(v.NativeDomains) >= 1000 {
					return ErrBrokerGrant
				}
				domain, err := nativeDomainRecord(tx, ref.Sequence)
				if err != nil {
					return err
				}
				v.NativeDomains[ref.Sequence] = domain
			}
		}
		if v.PendingBirthPools, e = s.birthPoolsForState(tx, &v); e != nil {
			return e
		}
		if laneWork != nil {
			if s.ActiveTier1WriterBound() && s.teamEnabled.Load() {
				policy, err := loadTeamPolicy(tx)
				if err != nil {
					return err
				}
				if policy.revision > 0 {
					act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
					if err != nil {
						return err
					}
					v.WorkflowChoices, err = policy.mappings(tx, act.Spec, auth.Generation, s.now())
					if err != nil {
						return err
					}
				}
			}
			if s.ActiveTier1WriterBound() {
				document, _, err := fleetRecord(tx, "")
				if err != nil {
					return err
				}
				// Explicit operator policy wins over a delegated tie-break.
				for _, repo := range slices.Sorted(maps.Keys(document.After.Workflows)) {
					routes := document.After.Workflows[repo]
					for _, wf := range slices.Sorted(maps.Keys(routes)) {
						v.WorkflowChoices = append(v.WorkflowChoices, WorkflowChoice{Repository: repo, Workflow: wf, Pool: routes[wf]})
					}
				}
			}
			if *laneWork, e = readLanePlanningWork(tx); e != nil {
				return e
			}
		}
		if v.Policy, e = sqliteBrokerPolicy(tx); e != nil {
			return e
		}
		if planning || laneWork != nil {
			if v.Policy, e = s.effectiveRequestPolicy(tx, v.Policy); e != nil {
				return e
			}
		}
		if planning && s.ActiveTier1WriterBound() {
			if v.Policy.Sharing != nil {
				v.Lent = map[string]int64{}
				now := s.now()
				history, err := loanHistory(tx, now)
				if err != nil {
					return err
				}
				for i := len(history) - 1; i >= 0; i-- {
					l := history[i]
					if l.Returned == 0 {
						v.Lent[l.Lender]++
					}
					if l.Returned == 0 && !slices.Contains(v.Repayment, l.Lender) {
						v.Repayment = append(v.Repayment, l.Lender)
					}
				}
				// Count the complete rolling window, not just the display page.
				c := v.Policy.Sharing
				v.BurstRemaining = map[string]int64{}
				for repo, x := range c.Shares {
					var n int64
					if len(history) != 0 {
						if err := tx.QueryRow(activeLoanCount, repo, now.Unix(), now.Unix()-c.Window).Scan(&n); err != nil {
							return err
						}
					}
					overdue := slices.ContainsFunc(history, func(l Loan) bool {
						return l.Borrower == repo && l.Returned == 0 && now.Unix() >= l.Expires
					})
					if !overdue && len(history) < 767 && v.Lent[repo] == 0 {
						v.BurstRemaining[repo] = max(0, x.Burst-n)
					}
				}
			}
			s.predictionTarget(tx, &v.Policy, nil, false)
		}
		if laneWork != nil && s.ActiveTier1WriterBound() && s.sizingLease.Load() != nil {
			if v.Sizing, e = s.planningSizing(tx, v); e != nil {
				return e
			}
		}
		if v.Reservations, e = sqliteReservations(tx); e != nil {
			return e
		}
		if v.Inventory, e = sqliteInventory(tx); e != nil {
			return e
		}
		if v.Released, e = sqliteReleasedKeys(tx); e != nil {
			return e
		}
		if v.Grants, e = sqliteBrokerGrants(tx); e != nil {
			return e
		}
		staged, err := stagedDirGrants(tx)
		if err != nil {
			return err
		}
		for i := range v.Grants {
			v.Grants[i].StagedDirStorage = staged[v.Grants[i].ID]
		}
		if e = markPendingDirGrants(tx, v.Grants); e != nil {
			return e
		}
		var enrolled map[string]BrokerPoolProfile
		if v.Policy.Revision > 0 {
			enrolled = v.PoolProfiles
		}
		if e = markSupersededGrants(tx, v.Grants, enrolled); e != nil {
			return e
		}
		if v.ArtifactOverheads, e = sqliteNativeArtifactOverheads(tx); e != nil {
			return e
		}
		if v.DomainOverheads, e = sqliteNativeDomainOverheads(tx); e != nil {
			return e
		}
		if v.Allocated, e = sqliteAllocationsForPurpose(tx, v.Config, v.Reservations, v.Inventory, v.Released, planning); e != nil {
			return e
		}
		v.ExecutionPlans = map[string]ExecutionPlan{}
		for _, g := range v.Grants {
			if g.State != "consumed" || v.Released[g.RequestKey] {
				continue
			}
			if _, active := v.Reservations[g.RequestKey]; !active {
				continue
			}
			p, err := executionPlanRecord(tx, g.RequestKey)
			if err != nil {
				return err
			}
			v.ExecutionPlans[g.RequestKey] = p
		}
		if profiles != nil {
			if *profiles, e = readProfilesTx(tx, v.PoolProfiles); e != nil {
				return e
			}
		}
		return tx.QueryRow("SELECT COALESCE(max(sequence),0) FROM audit").Scan(&v.Sequence)
	})
	return v, e
}

// CheckOfflineBroker checks persisted authority on the same connection that
// will perform local admission. The mutation transactions repeat the check.
func (s *SQLiteStore) CheckOfflineBroker(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrBrokerGrant
	}
	return s.transaction(ctx, requireOfflineBroker)
}

func requireOfflineBroker(tx *sql.Tx) error {
	var kind string
	if err := tx.QueryRow("SELECT runtime_kind FROM ledger_lineage WHERE id=1").Scan(&kind); err != nil {
		return err
	}
	if kind != "offline" {
		return ErrBrokerGrant
	}
	return nil
}

// IssueBrokerGrants validates one exact coherent read revision and commits all
// grants plus audit under BEGIN IMMEDIATE. Caller is the trusted broker, not a
// public API. Exact batch retry cannot allocate twice, even after terminal state.
func (s *SQLiteStore) IssueBrokerGrants(ctx context.Context, b BrokerGrantBatch) ([]BrokerGrant, error) {
	return s.issueBrokerGrants(ctx, b, 100000)
}

// BrokerGrantIssuanceDiagnostic is an in-process observation of a refused
// offline transaction, never an admission receipt, a job binding or a wire error.
type BrokerGrantIssuanceDiagnostic uint8

const (
	BrokerGrantNoDiagnostic BrokerGrantIssuanceDiagnostic = iota
	// BrokerGrantNamedGroupRunnerLimit means the named group's runner count
	// was the only failing capacity predicate for this one grant at that snapshot.
	BrokerGrantNamedGroupRunnerLimit
)

// IssueBrokerGrantsWithDiagnostic applies the same rules as IssueBrokerGrants.
// The trusted offline caller receives an optional typed refusal for a new
// single-grant batch; generic errors and all existing callers are unchanged.
// A refusal writes no diagnostics, charges or history. It identifies a capacity
// predicate at that instant; it does not certify that persistence would
// succeed or predict a decision against a different snapshot.
func (s *SQLiteStore) IssueBrokerGrantsWithDiagnostic(ctx context.Context, b BrokerGrantBatch) ([]BrokerGrant, BrokerGrantIssuanceDiagnostic, error) {
	grants, observation, err := s.IssueBrokerGrantsWithDenialObservation(ctx, b)
	if _, ok := observation.Snapshot(); ok {
		return grants, BrokerGrantNamedGroupRunnerLimit, err
	}
	return grants, BrokerGrantNoDiagnostic, err
}

// BrokerGrantDenialSnapshot describes a single refused candidate and the
// aggregate charged runner counts at that transaction's observed revision.
// It identifies no specific occupant and does not prove physical occupancy.
type BrokerGrantDenialSnapshot struct {
	CandidateBatchDigest string
	AuditSequence        int64
	PolicyRevision       int64
	GroupID              string
	RequestedRunners     int64
	GroupRunnerLimit     int64
	ChargedGroupRunners  int64
	ChargedGlobalRunners int64
	ChargedHostRunners   int64
	ChargedPoolRunners   int64
	ObservedAt           time.Time
}

// BrokerGrantDenialChargedRunner binds one refusal to the exact original
// allocation whose runner charge occupies the refusing group's slot. The
// identity is the ledger's own immutable request key for that allocation; no
// runner name is matched and the aggregate count is never read backwards to
// invent an occupant. It is in-process evidence about ledger accounting only:
// it proves no physical Incus identity, no incarnation, no retirement and no
// release authority, and it grants no installed authority of any kind.
type BrokerGrantDenialChargedRunner struct {
	RequestKey     string
	GroupID        string
	Host           string
	Pool           string
	ChargedRunners int64
	GroupRunners   int64
	ObservedAt     time.Time
}

// BrokerGrantDenialObservation retains immutable evidence of one refusal.
// It is not a grant, a live reading or proof of an individual charge.
type BrokerGrantDenialObservation struct {
	snapshot BrokerGrantDenialSnapshot
	charged  BrokerGrantDenialChargedRunner
}

// Snapshot returns a detached copy. A zero observation has no snapshot.
func (o BrokerGrantDenialObservation) Snapshot() (BrokerGrantDenialSnapshot, bool) {
	return o.snapshot, o.snapshot.CandidateBatchDigest != ""
}

// ChargedRunner returns a detached copy of the A-bound evidence captured by
// the same refusing transaction. It is present only when that transaction
// resolved the caller's expected identity to one still-charged reservation
// that accounts for the group's occupied runner slot. A zero observation, an
// unrequested identity or any unresolved doubt reports none; the ordinary
// snapshot and the grant decision stay exactly as they are.
func (o BrokerGrantDenialObservation) ChargedRunner() (BrokerGrantDenialChargedRunner, bool) {
	return o.charged, o.charged.RequestKey != ""
}

// IssueBrokerGrantsWithDenialObservation performs ordinary issuance and can
// return an in-process observation only for the existing qualified offline
// single-candidate denial. Successful issuance is unchanged and returns no
// observation; this is not a preview or a read-only method on success.
func (s *SQLiteStore) IssueBrokerGrantsWithDenialObservation(ctx context.Context, b BrokerGrantBatch) ([]BrokerGrant, BrokerGrantDenialObservation, error) {
	return s.issueBrokerGrantsDenial(ctx, b, "")
}

// IssueBrokerGrantsWithBoundDenialObservation performs ordinary issuance and,
// only for the existing qualified offline single-candidate named group runner
// limit refusal, additionally tries to bind that refusal to the caller's
// expected original allocation. expectedChargedRunner is the ledger request
// key of the runner the offline acceptance caller believes occupies the
// group's slot. It is read only inside the already-open refusing transaction,
// beside the rows that produced the cap decision. An absent, foreign, released
// or otherwise unresolvable identity simply omits the bound evidence: the
// grants returned, the error, the ordinary snapshot and every existing caller
// are unchanged. This adds no database write, no migration, no route and no
// installed authority. It is offline evidence about ledger occupancy only.
func (s *SQLiteStore) IssueBrokerGrantsWithBoundDenialObservation(ctx context.Context, b BrokerGrantBatch, expectedChargedRunner string) ([]BrokerGrant, BrokerGrantDenialObservation, error) {
	return s.issueBrokerGrantsDenial(ctx, b, expectedChargedRunner)
}

func (s *SQLiteStore) issueBrokerGrantsDenial(ctx context.Context, b BrokerGrantBatch, expectedChargedRunner string) ([]BrokerGrant, BrokerGrantDenialObservation, error) {
	if s == nil || ctx == nil {
		return nil, BrokerGrantDenialObservation{}, ErrBrokerGrant
	}
	var observation BrokerGrantDenialObservation
	grants, err := s.issueBrokerGrantsObserved(ctx, b, 100000, &observation, expectedChargedRunner)
	if _, ok := observation.Snapshot(); ok {
		deadline, bounded := ctx.Deadline()
		if err != ErrBrokerGrant || s.closed.Load() || s.poisoned.Load() || ctx.Err() != nil || (bounded && !time.Now().Before(deadline)) {
			observation = BrokerGrantDenialObservation{}
		}
	}
	return grants, observation, err
}

// A lower internal bound is used by boundary regression tests, never by ingress.
func (s *SQLiteStore) issueBrokerGrants(ctx context.Context, b BrokerGrantBatch, historyLimit int) ([]BrokerGrant, error) {
	return s.issueBrokerGrantsObserved(ctx, b, historyLimit, nil, "")
}

func (s *SQLiteStore) issueBrokerGrantsObserved(ctx context.Context, b BrokerGrantBatch, historyLimit int, observation *BrokerGrantDenialObservation, expectedChargedRunner string) ([]BrokerGrant, error) {
	if historyLimit < 1 || historyLimit > 100000 {
		return nil, ErrBrokerGrant
	}

	if !bindingFingerprint(b.ID) || b.ExpectedSequence < 0 || b.PolicyRevision < 0 || len(b.Grants) == 0 || len(b.Grants) > 1000 {
		return nil, ErrBrokerGrant
	}
	raw, hash, e := grantHash(b)
	if e != nil || len(raw) > 1<<20 {
		return nil, ErrBrokerGrant
	}
	// Own a detached canonical copy before entering the transaction.
	var owned BrokerGrantBatch
	if json.Unmarshal([]byte(raw), &owned) != nil {
		return nil, ErrBrokerGrant
	}
	b = owned
	if !validBatchGrantSpecs(b) {
		return nil, ErrBrokerGrant
	}
	var result []BrokerGrant
	e = s.transaction(ctx, func(tx *sql.Tx) error {
		var txErr error
		result, txErr = s.issueBrokerGrantsObservedTx(tx, b, raw, hash, historyLimit, observation, expectedChargedRunner, nil)
		return txErr
	})
	if e != nil {
		return nil, e
	}
	return result, nil
}

func (s *SQLiteStore) issueBrokerGrantsObservedTx(tx *sql.Tx, b BrokerGrantBatch, raw, hash string, historyLimit int, observation *BrokerGrantDenialObservation, expectedChargedRunner string, activePools map[string]activeBrokerPoolEvidence) ([]BrokerGrant, error) {
	var result []BrokerGrant
	var stored string
	err := tx.QueryRow("SELECT payload_hash FROM broker_grant_batches WHERE batch_id=?", b.ID).Scan(&stored)
	if err == nil {
		if stored != hash {
			return nil, ErrConflict
		}
		if e := validateBrokerArchiveMetadata(tx); e != nil {
			return nil, e
		}
		loaded, e := loadBrokerBatch(tx, b.ID)
		if e != nil {
			return nil, e
		}
		return brokerBatchGrantRows(tx, loaded)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	// An installed v32 ledger has no qualified stock admission authority;
	// only an offline ledger or an activated v33 Tier 1 writer may issue grants.
	if err := s.requireBrokerAuthority(tx); err != nil {
		return nil, err
	}
	if s.ActiveTier1WriterBound() {
		_, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil {
			return nil, err
		}
		if auth.GrantsPaused {
			return nil, ErrTier1GrantsPaused
		}
	}
	var grantCount, batchCount int
	if tx.QueryRow("SELECT count(*) FROM broker_grants WHERE payload!=''").Scan(&grantCount) != nil || tx.QueryRow("SELECT count(*) FROM broker_grant_batches WHERE payload!=''").Scan(&batchCount) != nil {
		return nil, ErrBrokerGrant
	}
	if len(b.Grants) > historyLimit || grantCount > historyLimit-len(b.Grants) || batchCount >= historyLimit {
		return nil, ErrBrokerGrant
	}
	var seq int64
	if tx.QueryRow("SELECT COALESCE(max(sequence),0) FROM audit").Scan(&seq) != nil || seq != b.ExpectedSequence {
		return nil, ErrBrokerConflict
	}
	policy, e := sqliteBrokerPolicy(tx)
	if e != nil {
		return nil, e
	}
	if policy.Revision != b.PolicyRevision {
		return nil, ErrBrokerConflict
	}
	// New shared commitments must be usable under the same evidence
	// contract as redemption. Exact historical batches replay above.
	if policy.Revision > 0 && b.EvidenceNotBefore == nil {
		return nil, ErrBrokerGrant
	}
	config, ready, epoch, _, e := sqliteMetadata(tx)
	if e != nil {
		return nil, e
	}
	now := s.now()
	if !ready || epoch == int64(1<<63-1) || !sqliteObservationsFresh(config, now) ||
		(b.EvidenceNotBefore != nil && now.Before(*b.EvidenceNotBefore)) {
		return nil, ErrReconciliation
	}
	reservations, e := sqliteReservations(tx)
	if e != nil {
		return nil, e
	}
	inventory, e := sqliteInventory(tx)
	if e != nil {
		return nil, e
	}
	released, e := sqliteReleasedKeys(tx)
	if e != nil {
		return nil, e
	}
	allocated, e := sqliteAllocationsWithGrants(tx, config, reservations, inventory, released)
	if e != nil {
		return nil, e
	}
	bindings, e := sqliteHostBindings(tx, config)
	if e != nil {
		return nil, e
	}
	shared, e := s.readSharedAdmission(tx, policy, allocated)
	if e != nil {
		return nil, e
	}
	perPoolBindings := map[string]map[string]HostBinding{}
	expires := b.Grants[0].ExpiresAt
	checkedCPU := map[string]FairStatus{}
	for _, g := range b.Grants {
		if g.ExpiresAt.Before(expires) {
			expires = g.ExpiresAt
		}
		status, seen := checkedCPU[g.Host]
		if !seen {
			status = fairStatus(tx, config, g.Host, now)
			checkedCPU[g.Host] = status
		}
		if !config.Hosts[g.Host].FairUse.AllowsPool(status, g.Authority.PoolID) {
			return nil, ErrBrokerGrant
		}
		id := g.Authority.PoolID
		scoped, loaded := perPoolBindings[id]
		if !loaded {
			scoped, e = poolNativeBindings(tx, id, bindings)
			if e != nil {
				return nil, e
			}
			perPoolBindings[id] = scoped
		}
		if s.ActiveTier1WriterBound() {
			evidence := activePools[id]
			at := evidence.ownership.ObservedAt()
			cutoff := at.Add(min(15*time.Second, config.MaxObservationAge))
			if !evidence.matches(shared) || at.After(now) || !cutoff.After(now) {
				return nil, ErrBrokerGrant
			}
			if cutoff.Before(expires) {
				expires = cutoff
			}
		}
		if !shared.permitsCharge(id, g.Resources, g.Resources.Runners, allocated.Pools[id].Runners) ||
			!shared.permitsExecution(id, g.Execution, &g.Authority) {
			return nil, ErrBrokerGrant
		}
		if !shared.permitsGroup(id, g.Host, allocated, g.Resources) {
			if observation != nil && len(b.Grants) == 1 && shared.permitsHost(id, g.Host, g.HostBindingSequence, config) &&
				brokerGrantPlacementFits(g, config, scoped, allocated, now) {
				groupID, used, limit, countOnly := namedGroupRunnerLimitOnly(shared, g, allocated)
				if !countOnly {
					return nil, ErrBrokerGrant
				}
				runner, bound := boundChargedGroupRunner(shared, groupID, expectedChargedRunner, reservations, inventory, released, allocated)
				// Check freshness after attribution as well as accounting.
				// A long read, expiry, or a backwards clock jump must not
				// turn a now-ambiguous refusal into positive attribution.
				checkedAt := s.now()
				if !checkedAt.Before(now) && !checkedAt.Round(0).Before(now.Round(0)) &&
					g.ExpiresAt.After(checkedAt) && sqliteObservationsFresh(config, checkedAt) {
					observation.snapshot = BrokerGrantDenialSnapshot{
						CandidateBatchDigest: hash, AuditSequence: seq, PolicyRevision: policy.Revision,
						GroupID: groupID, RequestedRunners: g.Resources.Runners, GroupRunnerLimit: limit,
						ChargedGroupRunners: used, ChargedGlobalRunners: allocated.Global.Runners,
						ChargedHostRunners: allocated.Hosts[g.Host].Runners, ChargedPoolRunners: allocated.Pools[id].Runners,
						ObservedAt: checkedAt.UTC(),
					}
					if bound {
						runner.ObservedAt = checkedAt.UTC()
						observation.charged = runner
					}
				}
			}
			return nil, ErrBrokerGrant
		}
		if !shared.permitsHost(id, g.Host, g.HostBindingSequence, config) {
			return nil, ErrBrokerGrant
		}
		if !brokerGrantPlacementFits(g, config, scoped, allocated, now) {
			return nil, ErrDenied
		}
		if !allocated.addPoolCharge(config, g.Host, g.Authority.PoolID, g.Resources) {
			return nil, ErrBrokerGrant
		}
		if shared != nil {
			shared.recordRunners(id, g.Resources.Runners)
		}
	}
	issuedAt := s.now()
	if issuedAt.Before(now) || !expires.After(issuedAt) || !sqliteObservationsFresh(config, issuedAt) {
		return nil, ErrReconciliation
	}
	if e = sqliteAudit(tx, "broker_grants_issued", b.ID, issuedAt); e != nil {
		return nil, e
	}
	if e = tx.QueryRow("SELECT max(sequence) FROM audit").Scan(&seq); e != nil {
		return nil, e
	}
	if _, e = tx.Exec("INSERT INTO broker_grant_batches VALUES(?,?,?,?)", b.ID, raw, hash, seq); e != nil {
		return nil, e
	}
	for index, g := range b.Grants {
		payload, digest, e := grantHash(g)
		if e != nil {
			return nil, e
		}
		id := brokerGrantID(b.ID, index)
		if _, e = tx.Exec("INSERT INTO broker_grants VALUES(?,?,?,?,'unused',NULL)", id, b.ID, payload, digest); e != nil {
			return nil, e
		}
		result = append(result, BrokerGrant{ID: id, Spec: g, State: "unused", issuedSequence: seq, IssuedAt: issuedAt, EvidenceBound: b.EvidenceNotBefore != nil})
	}
	last := s.now()
	if last.Before(issuedAt) || !expires.After(last) || !sqliteObservationsFresh(config, last) {
		return nil, ErrReconciliation
	}
	return result, nil
}

func brokerGrantPlacementFits(g BrokerGrantSpec, config Config, bindings map[string]HostBinding, allocated Allocations, now time.Time) bool {
	host, ok := config.Hosts[g.Host]
	pool, pok := config.Pools[g.Authority.PoolID]
	binding, bok := bindings[g.Host]
	return ok && pok && bok && binding.Sequence == g.HostBindingSequence && contains(pool.Hosts, g.Host) &&
		host.Mode == "enabled" && host.Healthy && g.ExpiresAt.After(now) && !g.ExpiresAt.After(now.Add(24*time.Hour)) &&
		allocated.fitsHeavy(g.Host, host, g.Resources) && fits(allocated.Global, g.Resources, config.Global) && fits(allocated.Hosts[g.Host], g.Resources, host.Budget) &&
		fits(allocated.Pools[g.Authority.PoolID], g.Resources, pool.Budget)
}

// OfflineRunnerCapCandidate describes one capacity predicate to check against
// one requested offline ledger snapshot. It is not a batch, replay, job
// binding, dispatch request, or source of new authority.
type OfflineRunnerCapCandidate struct {
	Spec                   BrokerGrantSpec
	ExpectedAuditSequence  int64
	ExpectedPolicyRevision int64
	EvidenceNotBefore      time.Time
	HeldRequestKey         string
}

// OfflineRunnerCapObservation describes a point-in-time counterfactual: this
// candidate did not fit only the named group's runner count and its only
// charged runner was the expected reservation. It is not a durable refusal,
// grant, live proof or physical runner identity.
type OfflineRunnerCapObservation struct {
	CandidateDigest, GroupID, HeldRequestKey string
	AuditSequence, PolicyRevision, Limit     int64
	ObservedAt                               time.Time
}

// ObserveOfflineRunnerCap checks one candidate through a physically read-only
// snapshot. A successful return neither admits capacity nor predicts that
// an actual grant batch would commit. Never use the observation to authorize
// release, dispatch or an installed provider action.
func (s *SQLiteStore) ObserveOfflineRunnerCap(ctx context.Context, candidate OfflineRunnerCapCandidate) (OfflineRunnerCapObservation, error) {
	var empty OfflineRunnerCapObservation
	if s == nil || ctx == nil || ctx.Err() != nil ||
		candidate.ExpectedAuditSequence < 0 || candidate.ExpectedPolicyRevision <= 0 ||
		!bindingFingerprint(candidate.HeldRequestKey) || candidate.EvidenceNotBefore.IsZero() {
		return empty, ErrBrokerGrant
	}
	raw, digest, err := grantHash(candidate)
	if err != nil || len(raw) > 1<<20 {
		return empty, ErrBrokerGrant
	}
	var owned OfflineRunnerCapCandidate
	if json.Unmarshal([]byte(raw), &owned) != nil || !validGrantSpec(owned.Spec) ||
		!owned.Spec.ExpiresAt.After(owned.EvidenceNotBefore) {
		return empty, ErrBrokerGrant
	}
	var result OfflineRunnerCapObservation
	err = s.readTransaction(ctx, func(tx *sql.Tx) error {
		if err := requireOfflineBroker(tx); err != nil {
			return err
		}
		var seq int64
		if tx.QueryRowContext(ctx, "SELECT COALESCE(max(sequence),0) FROM audit").Scan(&seq) != nil || seq != owned.ExpectedAuditSequence {
			return ErrBrokerConflict
		}
		policy, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		if policy.Revision != owned.ExpectedPolicyRevision {
			return ErrBrokerConflict
		}
		var grants, batches int
		if tx.QueryRowContext(ctx, "SELECT count(*) FROM broker_grants WHERE payload!=''").Scan(&grants) != nil ||
			tx.QueryRowContext(ctx, "SELECT count(*) FROM broker_grant_batches WHERE payload!=''").Scan(&batches) != nil ||
			grants >= 100000 || batches >= 100000 {
			return ErrBrokerGrant
		}
		config, ready, epoch, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		now := s.now()
		if !ready || epoch == int64(1<<63-1) || !sqliteObservationsFresh(config, now) || now.Before(owned.EvidenceNotBefore) {
			return ErrReconciliation
		}
		reservations, err := sqliteReservations(tx)
		if err != nil {
			return err
		}
		inventory, err := sqliteInventory(tx)
		if err != nil {
			return err
		}
		released, err := sqliteReleasedKeys(tx)
		if err != nil {
			return err
		}
		allocation, err := sqliteAllocationsWithGrants(tx, config, reservations, inventory, released)
		if err != nil {
			return err
		}
		bindings, err := sqliteHostBindings(tx, config)
		if err != nil {
			return err
		}
		shared, err := s.readSharedAdmission(tx, policy, allocation)
		if err != nil {
			return err
		}
		g := owned.Spec
		id := g.Authority.PoolID
		bindings, err = poolNativeBindings(tx, id, bindings)
		if err != nil {
			return err
		}
		if !shared.permitsCharge(id, g.Resources, g.Resources.Runners, allocation.Pools[id].Runners) ||
			!shared.permitsExecution(id, g.Execution, &g.Authority) ||
			!shared.permitsHost(id, g.Host, g.HostBindingSequence, config) ||
			!brokerGrantPlacementFits(g, config, bindings, allocation, now) ||
			shared.permitsGroup(id, g.Host, allocation, g.Resources) {
			return ErrBrokerGrant
		}
		if _, _, _, countOnly := namedGroupRunnerLimitOnly(shared, g, allocation); !countOnly {
			return ErrBrokerGrant
		}
		groupID := shared.groups.byPool[id]
		group := shared.groups.groups[groupID]
		a, ok := reservations[owned.HeldRequestKey]
		if !ok || released[owned.HeldRequestKey] || a.Request.Resources.Runners != 1 ||
			!shared.groups.hasHost(groupID, a.Request.Host) || shared.groups.byPool[a.Request.Pool] != groupID {
			return ErrBrokerGrant
		}
		// Canonical arithmetic charges every unreleased reservation at its
		// host including A, and all other runner contributions are
		// nonnegative. A accounts for the whole group count exactly when it
		// contributes one and that count is one, including pending grants.
		used, ok := shared.groups.charged(groupID, allocation)
		if !ok || used.Runners != 1 {
			return ErrBrokerGrant
		}
		checkedAt := s.now()
		if checkedAt.Before(now) || checkedAt.Round(0).Before(now.Round(0)) ||
			!g.ExpiresAt.After(checkedAt) || !sqliteObservationsFresh(config, checkedAt) {
			return ErrBrokerGrant
		}
		result = OfflineRunnerCapObservation{
			CandidateDigest: digest, GroupID: groupID, HeldRequestKey: owned.HeldRequestKey,
			AuditSequence: seq, PolicyRevision: policy.Revision, Limit: group.Limit.Runners, ObservedAt: checkedAt.UTC(),
		}
		return nil
	})
	if err != nil {
		return empty, err
	}
	deadline, bounded := ctx.Deadline()
	if ctx.Err() != nil || (bounded && !time.Now().Before(deadline)) || s.closed.Load() || s.poisoned.Load() {
		return empty, ErrBrokerGrant
	}
	return result, nil
}

// namedGroupRunnerLimitOnly runs only after the existing group guard rejected.
// Use the same membership, charge sum and fit algebra as group admission,
// removing just the runner-count limit for the diagnostic counterfactual.
func namedGroupRunnerLimitOnly(shared *sharedAdmission, g BrokerGrantSpec, allocated Allocations) (groupID string, charged, limit int64, ok bool) {
	if shared == nil || shared.groups == nil {
		return "", 0, 0, false
	}
	id := shared.groups.byPool[g.Authority.PoolID]
	group, ok := shared.groups.groups[id]
	if id == "" || !ok || !shared.groups.hasHost(id, g.Host) || !shared.groups.allowsSubdivision(g.Host, g.Authority.PoolID, allocated, g.Resources) {
		return "", 0, 0, false
	}
	used, ok := shared.groups.charged(id, allocated)
	if !ok || fitsBounded(used.Runners, g.Resources.Runners, group.Limit.Runners) {
		return "", 0, 0, false
	}
	relaxed := group.Limit
	relaxed.Runners = math.MaxInt64
	if !fits(used, g.Resources, relaxed) {
		return "", 0, 0, false
	}
	return id, used.Runners, group.Limit.Runners, true
}

// boundChargedGroupRunner resolves the offline caller's expected identity to
// the one original allocation that explains the refusing group's occupied
// runner slot, using only the rows this transaction already read.
//
// The occupancy figure is re-derived from those rows with sqliteAllocations'
// own reservation and inventory rules instead of trusting the aggregate that
// the cap decision reported, then required to equal it and to be accounted for
// entirely by the expected reservation. That is what proves this reservation
// is the charge, rather than merely a row that happens to exist. Anything the
// accounting cannot attribute to it - a release tombstone, a foreign group, a
// second runner charge, a retained grant charge, an unlinked or
// retired-identity inventory row, or any disagreement with the cap decision's
// own number - reports no bound runner.
// It never matches a runner name, never infers an occupant from the count and
// never opens a second transaction.
func boundChargedGroupRunner(shared *sharedAdmission, groupID, expected string, reservations map[string]Reservation, inventory []InventoryResource, released map[string]bool, allocated Allocations) (BrokerGrantDenialChargedRunner, bool) {
	empty := BrokerGrantDenialChargedRunner{}
	if shared == nil || shared.groups == nil || groupID == "" || expected == "" || len(expected) > 256 {
		return empty, false
	}
	_, ok := shared.groups.groups[groupID]
	if !ok {
		return empty, false
	}
	holder, ok := reservations[expected]
	if !ok || released[expected] || holder.Request.Resources.Runners != 1 {
		return empty, false
	}
	if !shared.groups.hasHost(groupID, holder.Request.Host) || shared.groups.byPool[holder.Request.Pool] != groupID {
		return empty, false
	}
	var occupied int64
	for _, r := range reservations {
		if shared.groups.chargeOwner(r.Request.Host, r.Request.Pool) != groupID || released[r.Request.Key] {
			continue
		}
		occupied += r.Request.Resources.Runners
	}
	for _, resource := range inventory {
		if shared.groups.chargeOwner(resource.Host, resource.Pool) != groupID {
			continue
		}
		if resource.ReservationKey != "" {
			// The linked runner is already counted through its reservation;
			// a retired identity reappearing under its key is charged in full.
			if released[resource.ReservationKey] {
				occupied += resource.Resources.Runners
			}
			continue
		}
		occupied += resource.Resources.Runners
	}
	used, ok := shared.groups.charged(groupID, allocated)
	if !ok || used.Runners != occupied || occupied != holder.Request.Resources.Runners {
		return empty, false
	}
	return BrokerGrantDenialChargedRunner{
		RequestKey: expected, GroupID: groupID,
		Host: holder.Request.Host, Pool: holder.Request.Pool,
		ChargedRunners: holder.Request.Resources.Runners, GroupRunners: used.Runners,
	}, true
}

func brokerGrantID(batch string, index int) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", batch, index)))
	return hex.EncodeToString(h[:])
}

// RetireUnusedBrokerGrant never releases a consumed/in-flight reservation. The
// transition is permanent, including when the wall clock subsequently rolls back.
func (s *SQLiteStore) RetireUnusedBrokerGrant(ctx context.Context, id string, expire bool) error {
	target := "revoked"
	if expire {
		target = "expired"
	}
	return s.retireUnusedBrokerGrant(ctx, id, target, false)
}

// RetireSupersededBrokerGrant is the bounded maintenance path for a grant
// that can no longer be redeemed. A snapshot selection grants no authority
// to revoke: the issuer sequence and its superseding fence are checked here.
func (s *SQLiteStore) RetireSupersededBrokerGrant(ctx context.Context, id string) error {
	return s.retireUnusedBrokerGrant(ctx, id, "revoked", true)
}

func (s *SQLiteStore) retireUnusedBrokerGrant(ctx context.Context, id, target string, requireSuperseded bool) error {
	if !bindingFingerprint(id) {
		return ErrBrokerGrant
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		return s.retireUnusedBrokerGrantTx(tx, id, target, requireSuperseded)
	})
}

func (s *SQLiteStore) retireUnusedBrokerGrantTx(tx *sql.Tx, id, target string, requireSuperseded bool) error {
	g, err := lookupBrokerGrant(tx, id)
	if err != nil {
		return err
	}
	if g.State == target {
		return nil
	}
	if err := s.requireBrokerAuthority(tx); err != nil {
		return err
	}
	if g.State != "unused" || (target == "expired" && s.now().Before(g.Spec.ExpiresAt)) {
		return ErrBrokerGrant
	}
	staged, err := stagedDirGrants(tx)
	if err != nil {
		return err
	}
	if staged[id] {
		return ErrBrokerGrant
	}
	pending, err := guardedDirGrantPending(tx, id)
	if err != nil {
		return err
	}
	if pending {
		return ErrBrokerGrant
	}
	if requireSuperseded {
		if err := checkSupersededGrant(tx, g); err != nil {
			return err
		}
	}
	result, err := tx.Exec("UPDATE broker_grants SET state=? WHERE grant_id=? AND state='unused' AND request_key IS NULL", target, id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrBrokerGrant
	}
	return sqliteAudit(tx, "broker_grant_"+target, id, s.now())
}

func checkSupersededGrant(tx *sql.Tx, g BrokerGrant) error {
	// Only a live issuance with its original audit event supplies a sequence.
	if err := tx.QueryRow(`SELECT b.sequence FROM broker_grants g
		JOIN broker_grant_batches b ON g.batch_id=b.batch_id
		JOIN audit a ON a.sequence=b.sequence AND a.kind='broker_grants_issued' AND a.request_key=b.batch_id
		WHERE g.grant_id=? AND g.payload!='' AND b.payload!=''`, g.ID).Scan(&g.issuedSequence); err != nil {
		return err
	}
	if g.issuedSequence <= 0 {
		return ErrBrokerGrant
	}
	policy, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return err
	}
	var enrolled map[string]BrokerPoolProfile
	if policy.Revision > 0 {
		enrolled, err = sqliteBrokerPoolProfiles(tx)
		if err != nil {
			return err
		}
	}
	grants := []BrokerGrant{g}
	if err := markSupersededGrants(tx, grants, enrolled); err != nil {
		return err
	}
	if !grants[0].Superseded() {
		return ErrBrokerGrant
	}
	return nil
}

func markSupersededGrants(tx *sql.Tx, grants []BrokerGrant, profiles map[string]BrokerPoolProfile) error {
	var barrier int64
	if err := tx.QueryRow("SELECT COALESCE(max(sequence),0) FROM audit WHERE kind IN ('reconciliation_completed','advisory_broker_policy_replaced')").Scan(&barrier); err != nil {
		return err
	}
	// An authenticated revalidation dedicates one staged grant to its exact
	// pending stock CREATE. A later barrier invalidates that evidence again.
	renewals := map[string]int64{}
	rows, err := tx.Query(`SELECT request_key,MAX(sequence) FROM audit
 WHERE kind='dir_staged_grant_revalidated' AND sequence>? GROUP BY request_key`, barrier)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var seq int64
		if err := rows.Scan(&id, &seq); err != nil {
			return err
		}
		renewals[id] = seq
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i, g := range grants {
		if g.State == "unused" {
			grants[i].superseded = max(g.issuedSequence, renewals[g.ID]) <= max(barrier, profiles[g.Spec.Authority.PoolID].Sequence)
		}
	}
	return nil
}

func selectStockGrant(tx *sql.Tx, r PlacementRequest, a StockProviderAuthority, now time.Time, config Config, allocated Allocations, shared *sharedAdmission, dirAllocationKey, pendingDirGrantID string) (BrokerGrant, error) {
	all, e := sqliteBrokerGrants(tx)
	if e != nil {
		return BrokerGrant{}, e
	}
	// The batch audit sequence orders issuance against completed reconciliations,
	// saved policy revisions and the selected pool's profile. A stale unused
	// grant stays charged until its durable terminal transition.
	var enrolled map[string]BrokerPoolProfile
	if shared != nil {
		enrolled = shared.profiles
		if !shared.permitsCharge(r.Pool, r.Resources, 0, allocated.Pools[r.Pool].Runners) || !shared.permitsExecution(r.Pool, r.Execution, &a) {
			return BrokerGrant{}, ErrBrokerGrant
		}
	}
	if e = markSupersededGrants(tx, all, enrolled); e != nil {
		return BrokerGrant{}, e
	}
	for _, g := range all {
		if (pendingDirGrantID != "" && g.ID != pendingDirGrantID) ||
			(shared != nil && !g.EvidenceBound) || !g.redeemableAt(now, g.ID == pendingDirGrantID) || !grantProfileMatches(g.Spec, r, a) {
			continue
		}
		if dirAllocationKey != "" {
			var exact bool
			if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM guarded_dir_grant_links WHERE grant_id=? AND request_key=?)", g.ID, dirAllocationKey).Scan(&exact); err != nil {
				return BrokerGrant{}, err
			}
			if !exact {
				continue
			}
		}
		host, hostOK := config.Hosts[g.Spec.Host]
		pool, poolOK := config.Pools[r.Pool]
		// Redemption replaces an equal charge; it cannot evade reduced budgets.
		if !hostOK || !poolOK || host.Mode != "enabled" || !host.Healthy || !contains(pool.Hosts, g.Spec.Host) || !fits(allocated.Global, Resources{}, config.Global) || !fits(allocated.Pools[r.Pool], Resources{}, pool.Budget) || !fits(allocated.Hosts[g.Spec.Host], Resources{}, host.Budget) {
			continue
		}
		binding, err := birthRouteHostBindingTx(tx, r.Pool, g.Spec.Host)
		sequence := binding.Sequence
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return BrokerGrant{}, err
		}
		if sequence != g.Spec.HostBindingSequence || !shared.permitsGroup(r.Pool, g.Spec.Host, allocated, Resources{}) || !shared.permitsHost(r.Pool, g.Spec.Host, sequence, config) {
			continue
		}
		return g, nil
	}
	return BrokerGrant{}, ErrBrokerGrant
}
func subtractGrant(a, b Resources) Resources {
	return Resources{CPU: a.CPU - b.CPU, RAM: a.RAM - b.RAM, Disk: a.Disk - b.Disk, Runners: a.Runners - b.Runners}
}

func checkStockGrantLink(tx *sql.Tx, p ExecutionPlan, origin stockProviderOrigin) error {
	var legacy int
	if e := tx.QueryRow("SELECT count(*) FROM broker_grant_legacy_stock WHERE request_key=?", p.Request.Key).Scan(&legacy); e != nil {
		return e
	}
	if legacy == 1 {
		return nil
	}
	var id string
	if e := tx.QueryRow("SELECT grant_id FROM broker_grants WHERE request_key=?", p.Request.Key).Scan(&id); e != nil {
		return ErrBrokerGrant
	}
	g, e := lookupBrokerGrant(tx, id)
	if e != nil {
		return e
	}
	if g.State == "consumed" && g.RequestKey == p.Request.Key && g.Spec.Host == p.Request.Host && g.Spec.HostBindingSequence == p.HostBindingSequence && grantProfileMatches(g.Spec, PlacementRequest{Execution: p.Execution, Resources: p.Request.Resources, Hosts: []string{p.Request.Host}}, origin.Authority) {
		return nil
	}

	return ErrBrokerGrant
}

// Permanent issuance manifests make a missing grant fail closed instead of
// silently freeing a charge. The manifests and audit sequence are canonical.
func validateBrokerGrantHistory(tx *sql.Tx, grants []BrokerGrant) error {
	if e := validateBrokerArchiveMetadata(tx); e != nil {
		return e
	}
	var missing bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM audit a LEFT JOIN broker_grant_batches b ON b.sequence=a.sequence AND b.batch_id=a.request_key WHERE a.kind='broker_grants_issued' AND b.batch_id IS NULL LIMIT 1)`).Scan(&missing); err != nil {
		return err
	}
	if missing {
		return ErrBrokerGrant
	}

	byID := make(map[string]int, len(grants))
	for i, g := range grants {
		byID[g.ID] = i
	}
	rows, e := tx.Query("SELECT b.batch_id,b.payload,b.payload_hash,a.kind,a.request_key FROM broker_grant_batches b LEFT JOIN audit a ON a.sequence=b.sequence WHERE b.payload!='' ORDER BY b.batch_id LIMIT 100001")
	if e != nil {
		return e
	}
	defer rows.Close()
	expected := 0
	batches := 0
	for rows.Next() {
		batches++
		if batches > 100000 {
			return ErrBrokerGrant
		}
		var id, raw, hash string
		var kind, key sql.NullString
		if e = rows.Scan(&id, &raw, &hash, &kind, &key); e != nil {
			return e
		}
		b, e := decodeBrokerBatch(raw, hash, id)
		if e != nil || !kind.Valid || kind.String != "broker_grants_issued" || !key.Valid || key.String != id {
			return ErrBrokerGrant
		}
		for i, spec := range b.Grants {
			expected++
			if expected > 100000 {
				return ErrBrokerGrant
			}
			index, ok := byID[brokerGrantID(id, i)]
			if !ok || !reflect.DeepEqual(grants[index].Spec, spec) ||
				(b.EvidenceNotBefore != nil && grants[index].IssuedAt.Before(*b.EvidenceNotBefore)) {
				return ErrBrokerGrant
			}
			grants[index].EvidenceBound = b.EvidenceNotBefore != nil
		}
	}
	if e = rows.Err(); e != nil {
		return e
	}
	if expected != len(grants) {
		return ErrBrokerGrant
	}
	return nil
}
