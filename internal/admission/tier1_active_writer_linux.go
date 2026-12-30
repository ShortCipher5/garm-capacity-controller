//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// Tier1WriterRole identifies the mTLS-authenticated caller role on the
// separately operated Tier 1 writer service. Roles are always derived from the
// verified TLS 1.3 peer leaf against tier1_active_activations, never request JSON.
type Tier1WriterRole string

const (
	Tier1RoleGateway   Tier1WriterRole = "gateway"
	Tier1RoleAllocator Tier1WriterRole = "allocator"
	Tier1RoleOwner     Tier1WriterRole = "owner"
	Tier1RoleBirth     Tier1WriterRole = "birth"
	Tier1RoleOperator  Tier1WriterRole = "operator"
)

// Tier1WriterEnvelope binds every active writer mutation to an exact writer
// generation, authenticated caller role & leaf, unique operation ID, canonical
// request digest, and optional audit sequence CAS inside one BEGIN IMMEDIATE tx.
type Tier1WriterEnvelope struct {
	OperationID       string          `json:"operation_id"`
	Generation        uint64          `json:"generation"`
	Role              Tier1WriterRole `json:"role"`
	CallerFingerprint string          `json:"caller_fingerprint"`
	OpKind            string          `json:"op_kind"`
	RequestDigest     string          `json:"request_digest"`
	ExpectedSequence  int64           `json:"expected_sequence"`
	RequireSequence   bool            `json:"require_sequence"`
}

// Tier1HandoverReceipt describes a held or committed writer generation advance.
type Tier1HandoverReceipt struct {
	RequestID       string `json:"request_id"`
	FromGeneration  uint64 `json:"from_generation"`
	NextGeneration  uint64 `json:"next_generation"`
	FromAuthorityID string `json:"from_authority_id"`
	ToAuthorityID   string `json:"to_authority_id"`
	State           string `json:"state"`
	CreatedAt       string `json:"created_at"`
	CommittedAt     string `json:"committed_at,omitempty"`
}

// Tier1ActiveStatusReport is the operator-facing read-only status view of the
// canonical active Tier 1 ledger and writer authority.
type Tier1ActiveStatusReport struct {
	GatewaySuccessorExclusionHistory []GatewaySuccessorExclusionEpoch        `json:"gateway_successor_exclusion_history,omitempty"`
	GatewaySuccessorExclusion        *GatewaySuccessorExclusion              `json:"gateway_successor_exclusion,omitempty"`
	GatewaySuccessorExclusionRelease *GatewaySuccessorExclusionReleaseRecord `json:"gateway_successor_exclusion_release,omitempty"`
	State                            string                                  `json:"state"`
	Activated                        bool                                    `json:"activated"`
	Fenced                           bool                                    `json:"fenced"`
	HandoverPending                  bool                                    `json:"handover_pending"`
	GrantsPaused                     bool                                    `json:"grants_paused"`
	Generation                       uint64                                  `json:"generation"`
	AuthorityID                      string                                  `json:"authority_id,omitempty"`
	LineageID                        string                                  `json:"lineage_id,omitempty"`
	ControllerID                     string                                  `json:"controller_id,omitempty"`
	QualificationID                  string                                  `json:"qualification_id,omitempty"`
	AuditSequence                    int64                                   `json:"audit_sequence"`
	PendingOperationCount            int                                     `json:"pending_operation_count"`
	UnresolvedCreateCount            int                                     `json:"unresolved_create_count"`
	UnresolvedDispatchCount          int                                     `json:"unresolved_dispatch_count"`
	UnresolvedRetirementCount        int                                     `json:"unresolved_retirement_count"`
	HeldChargeCount                  int                                     `json:"held_charge_count"`
	ActiveGrantCount                 int                                     `json:"active_grant_count"`
	// PreparationCounts is the portion of GroupCharged awaiting a lane.
	PreparationCounts map[string]int64       `json:"-"`
	GroupCharged      map[string]int64       `json:"group_charged,omitempty"`
	PendingHandover   *Tier1HandoverReceipt  `json:"pending_handover,omitempty"`
	GuardedDirPools   []GuardedDirPoolStatus `json:"guarded_dir_pools,omitempty"`
}

func tier1RoleAuthorized(act Tier1ActivationRecord, role Tier1WriterRole, callerFP string) bool {
	if !nonZeroDigest(callerFP) {
		return false
	}
	switch role {
	case Tier1RoleGateway:
		return callerFP == act.Spec.GatewayClientLeaf
	case Tier1RoleAllocator:
		return callerFP == act.Spec.AllocatorClientLeaf
	case Tier1RoleOperator:
		return callerFP == act.Spec.OperatorClientLeaf
	case Tier1RoleBirth:
		for _, b := range act.Spec.BirthScopes {
			if b.BirthClientLeaf == callerFP {
				return true
			}
		}
		return false
	case Tier1RoleOwner:
		for _, owner := range act.Spec.Owners {
			if owner.OwnerClientLeaf == callerFP {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func validateWriterEnvelope(env Tier1WriterEnvelope) error {
	if !nonZeroDigest(env.OperationID) || env.Generation < 1 ||
		!nonZeroDigest(env.CallerFingerprint) || !nonZeroDigest(env.RequestDigest) ||
		env.OpKind == "" || len(env.OpKind) > 64 || env.ExpectedSequence < 0 {
		return ErrTier1WriterAuthority
	}
	switch env.Role {
	case Tier1RoleBirth:
		if env.OpKind != "reserve_guarded_dir_lane" && env.OpKind != "release_guarded_dir_lane" {
			return ErrTier1WriterAuthority
		}
		return nil
	case Tier1RoleGateway, Tier1RoleAllocator, Tier1RoleOwner, Tier1RoleOperator:
		return nil
	default:
		return ErrTier1WriterAuthority
	}
}

// ExecuteActiveTier1Mutation serializes authority validation, caller role
// enforcement, generation check, operation-ID idempotency/conflict checks,
// expected-sequence CAS, the ledger accounting mutation, audit logging, and
// outcome persistence inside ONE BEGIN IMMEDIATE SQLite transaction.
func (s *SQLiteStore) ExecuteActiveTier1Mutation(
	ctx context.Context,
	env Tier1WriterEnvelope,
	allowWhenHandoverPending bool,
	mutate func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error),
	beforeFreshCommit ...func() error,
) (respJSON []byte, replayed bool, auditSeq int64, err error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.ActiveTier1WriterBound() || mutate == nil {
		return nil, false, 0, ErrTier1WriterAuthority
	}
	if err := validateWriterEnvelope(env); err != nil {
		return nil, false, 0, err
	}

	err = s.runTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, loadErr := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
		if loadErr != nil {
			return loadErr
		}
		if !tier1RoleAuthorized(act, env.Role, env.CallerFingerprint) {
			return ErrTier1WriterAuthority
		}

		// Birth credentials have a separate immutable operation namespace. The
		// original v33 role constraints and native operation receipts stay intact.
		ledger := "tier1_writer_operations"
		if env.Role == Tier1RoleBirth {
			if _, err := birthLaneOperations.check(tx, true); err != nil {
				return err
			}
			ledger = birthLaneOperations.table
		}

		// Inspect durable operation ledger FIRST for exact replay or conflict.
		var prevGen uint64
		var prevRole, prevCaller, prevKind, prevDigest, prevState, prevResp, prevRespHash string
		var prevAudit sql.NullInt64
		scanErr := tx.QueryRow(
			`SELECT generation,role,caller_fingerprint,op_kind,request_digest,state,response_json,response_hash,audit_sequence
 FROM `+ledger+` WHERE operation_id=?`,
			env.OperationID,
		).Scan(&prevGen, &prevRole, &prevCaller, &prevKind, &prevDigest, &prevState, &prevResp, &prevRespHash, &prevAudit)
		if scanErr == nil {
			if prevDigest != env.RequestDigest || prevKind != env.OpKind ||
				prevRole != string(env.Role) || prevCaller != env.CallerFingerprint {
				return ErrTier1OperationConflict
			}
			// Stale or cross-generation replays are always refused.
			if prevGen != env.Generation || prevGen != auth.Generation {
				return ErrTier1WriterAuthority
			}
			if prevState == "pending" {
				return ErrUncertain
			}
			if prevState != "committed" || evidenceDigest([]byte(prevResp)) != prevRespHash {
				return ErrTier1OperationConflict
			}
			respJSON = []byte(prevResp)
			replayed = true
			if prevAudit.Valid {
				auditSeq = prevAudit.Int64
			}
			return nil
		}
		if !errors.Is(scanErr, sql.ErrNoRows) {
			return scanErr
		}

		// New operation: enforce active status, exact current generation, and sequence CAS.
		if auth.Status == "fenced" {
			return ErrTier1NotActivated
		}
		if auth.Status == "handover_pending" && !allowWhenHandoverPending {
			return ErrTier1NotActivated
		}
		if auth.Status != "active" && !allowWhenHandoverPending {
			return ErrTier1NotActivated
		}
		if env.Generation != auth.Generation {
			return ErrTier1WriterAuthority
		}

		var curSeq int64
		if err := tx.QueryRow("SELECT COALESCE(max(sequence),0) FROM audit").Scan(&curSeq); err != nil {
			return err
		}
		if env.RequireSequence && curSeq != env.ExpectedSequence {
			return ErrBrokerConflict
		}

		outBytes, mErr := mutate(tx, act, auth)
		if mErr != nil {
			return mErr
		}
		if len(outBytes) == 0 {
			outBytes = []byte("{}")
		}
		respHash := evidenceDigest(outBytes)

		var newSeq int64
		if err := tx.QueryRow("SELECT COALESCE(max(sequence),0) FROM audit").Scan(&newSeq); err != nil {
			return err
		}
		nowStr := s.now().UTC().Format(time.RFC3339Nano)
		if _, err := tx.Exec(
			`INSERT INTO `+ledger+`(
 operation_id,generation,role,caller_fingerprint,op_kind,request_digest,
 expected_sequence,state,response_json,response_hash,audit_sequence,created_at,completed_at
) VALUES(?,?,?,?,?,?,?,'committed',?,?,?,?,?)`,
			env.OperationID, env.Generation, string(env.Role), env.CallerFingerprint,
			env.OpKind, env.RequestDigest, env.ExpectedSequence,
			string(outBytes), respHash, newSeq, nowStr, nowStr,
		); err != nil {
			return err
		}
		lastSeq := auth.LastOperationSeq
		if newSeq > lastSeq {
			lastSeq = newSeq
		}
		if _, err := tx.Exec(
			`UPDATE tier1_writer_authority SET last_operation_seq=?,updated_at=? WHERE id=1`,
			lastSeq, nowStr,
		); err != nil {
			return err
		}
		respJSON = outBytes
		replayed = false
		auditSeq = newSeq
		return nil
	}, false, 1, func() error {
		if replayed {
			return nil
		}
		// Only fresh local mutations reach this point. Exact replay above
		// must never depend on a new observation or lease.
		for _, check := range beforeFreshCommit {
			if check != nil {
				if err := check(); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, false, 0, err
	}
	return respJSON, replayed, auditSeq, nil
}

// LookupActiveTier1Operation inspects tier1_writer_operations in a read-only
// transaction to return an exact committed replay or reject an altered/stale
// reuse of operationID before executing an external lifecycle step.
func (s *SQLiteStore) LookupActiveTier1Operation(
	ctx context.Context,
	operationID string,
	generation uint64,
	role Tier1WriterRole,
	callerFingerprint, opKind, requestDigest string,
) (respJSON []byte, found bool, err error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.ActiveTier1WriterBound() ||
		!nonZeroDigest(operationID) || generation < 1 || !nonZeroDigest(callerFingerprint) || !nonZeroDigest(requestDigest) {
		return nil, false, ErrTier1WriterAuthority
	}
	err = s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, loadErr := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
		if loadErr != nil {
			return loadErr
		}
		if !tier1RoleAuthorized(act, role, callerFingerprint) {
			return ErrTier1WriterAuthority
		}
		ledger := "tier1_writer_operations"
		if role == Tier1RoleBirth {
			ok, err := birthLaneOperations.check(tx, false)
			if !ok || err != nil {
				return err
			}
			ledger = birthLaneOperations.table
		}
		var prevGen uint64
		var prevRole, prevCaller, prevKind, prevDigest, prevState, prevResp, prevRespHash string
		scanErr := tx.QueryRow(
			`SELECT generation,role,caller_fingerprint,op_kind,request_digest,state,response_json,response_hash
 FROM `+ledger+` WHERE operation_id=?`,
			operationID,
		).Scan(&prevGen, &prevRole, &prevCaller, &prevKind, &prevDigest, &prevState, &prevResp, &prevRespHash)
		if errors.Is(scanErr, sql.ErrNoRows) {
			return nil
		}
		if scanErr != nil {
			return scanErr
		}
		if prevDigest != requestDigest || prevKind != opKind || prevRole != string(role) || prevCaller != callerFingerprint {
			return ErrTier1OperationConflict
		}
		if prevGen != generation || prevGen != auth.Generation {
			return ErrTier1WriterAuthority
		}
		if prevState == "pending" {
			return ErrUncertain
		}
		if prevState != "committed" || evidenceDigest([]byte(prevResp)) != prevRespHash {
			return ErrTier1OperationConflict
		}
		respJSON = []byte(prevResp)
		found = true
		return nil
	})
	return respJSON, found, err
}

// RecordActiveTier1OperationOutcome persists a committed lifecycle outcome
// atomically into tier1_writer_operations inside one BEGIN IMMEDIATE transaction.
func (s *SQLiteStore) RecordActiveTier1OperationOutcome(ctx context.Context, env Tier1WriterEnvelope, payload any) ([]byte, bool, int64, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, false, 0, ErrTier1WriterAuthority
	}
	return s.ExecuteActiveTier1Mutation(ctx, env, false, func(_ *sql.Tx, _ Tier1ActivationRecord, _ Tier1WriterAuthorityState) ([]byte, error) {
		return raw, nil
	})
}

// ActiveIssueBrokerGrants issues a broker grant batch on the canonical active
// v33 ledger inside ONE BEGIN IMMEDIATE transaction with writer generation,
// caller role, pause state, idempotency, owner-epoch binding, and capacity/cap checks.
func (s *SQLiteStore) ActiveIssueBrokerGrants(ctx context.Context, env Tier1WriterEnvelope, b BrokerGrantBatch,
	evidence ActiveBrokerGrantEvidence, expectedOwnerEpochs map[string]string) ([]BrokerGrant, bool, int64, error) {
	if env.Role != Tier1RoleAllocator {
		return nil, false, 0, ErrTier1WriterAuthority
	}
	if !bindingFingerprint(b.ID) || b.ExpectedSequence < 0 || b.PolicyRevision < 0 || len(b.Grants) == 0 || len(b.Grants) > 1000 {
		return nil, false, 0, ErrBrokerGrant
	}
	raw, hash, err := grantHash(b)
	if err != nil || len(raw) > 1<<20 {
		return nil, false, 0, ErrBrokerGrant
	}
	var owned BrokerGrantBatch
	if json.Unmarshal([]byte(raw), &owned) != nil || !validBatchGrantSpecs(owned) {
		return nil, false, 0, ErrBrokerGrant
	}
	env.OpKind = "issue_grants"
	env.ExpectedSequence = owned.ExpectedSequence
	env.RequireSequence = true

	respBytes, replayed, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if auth.GrantsPaused {
			return nil, ErrTier1GrantsPaused
		}
		// Every new grant requires an exact activated route plus independently
		// observed writer-side owner evidence. An allocator epoch is at most
		// an additional consistency assertion, not proof.
		scopeByPool := make(map[string]Tier1ScopePin, len(act.Spec.Scopes))
		for _, sc := range act.Spec.Scopes {
			if !act.Spec.IsPoolDetached(sc.PoolID) {
				scopeByPool[sc.PoolID] = sc
			}
		}
		ownerByHost := make(map[string]Tier1OwnerIdentityPin, len(act.Spec.Owners))
		for _, ow := range act.Spec.Owners {
			ownerByHost[ow.Host] = ow
		}
		required := make(map[int64]Tier1OwnerIdentityPin)
		pools := make(map[string]activeBrokerPoolEvidence)
		for _, g := range owned.Grants {
			sc, ok := scopeByPool[g.Authority.PoolID]
			if !ok || sc.Authority != g.Authority || sc.Host != g.Host {
				return nil, ErrTier1NotActivated
			}
			if sc.StorageBackend == nativeidentity.DirStorageBackend {
				return nil, ErrGuardedDirLifecycle
			}
			ow, ok := ownerByHost[g.Host]
			if !ok {
				return nil, ErrTier1NotActivated
			}
			required[ow.DomainBindingSequence] = ow
			pools[sc.PoolID] = activeBrokerPoolEvidence{scope: sc, ownership: evidence.Pools[sc.PoolID]}
		}
		for seq, ow := range required {
			if err := activeGrantOwnerCurrent(tx, s.now(), ow, evidence.Owners[seq], expectedOwnerEpochs); err != nil {
				return nil, err
			}
		}
		checkedAt := s.now()
		for seq := range required {
			if !activeGrantOwnerFresh(tx, checkedAt, evidence.Owners[seq]) {
				return nil, ErrNativeOwnerFence
			}
		}
		grants, err := s.issueBrokerGrantsObservedTx(tx, owned, raw, hash, 100000, nil, "", pools)
		if err != nil {
			return nil, err
		}
		return json.Marshal(grants)
	})
	if err != nil {
		return nil, false, 0, err
	}
	var grants []BrokerGrant
	if err := json.Unmarshal(respBytes, &grants); err != nil {
		return nil, false, 0, ErrUncertain
	}
	return grants, replayed, seq, nil
}

// ActiveBrokerGrantEvidence carries writer-observed owner epochs and provider
// pool ownership. The observation types are minted by their mTLS read paths.
type ActiveBrokerGrantEvidence struct {
	Owners map[int64]nativeidentity.OwnerEpochObservation
	Pools  map[string]stockidentity.Observation
}

type activeBrokerPoolEvidence struct {
	scope     Tier1ScopePin
	ownership stockidentity.Observation
}

func (e activeBrokerPoolEvidence) matches(shared *sharedAdmission) bool {
	if !e.ownership.Valid() || !shared.matchesTier1Scope(e.scope) {
		return false
	}
	profile := shared.profiles[e.scope.PoolID]
	facts := e.ownership.Facts()
	return e.ownership.ControllerID() == e.scope.Authority.Controller && e.ownership.SourceIdentity() == profile.SourceIdentity &&
		facts.Pool == e.scope.PoolID && facts.Repository == e.scope.RepositoryID && facts.Provider == e.scope.Authority.ProviderName &&
		facts.Fingerprint() == profile.PoolFingerprint
}

// ActiveRetireBrokerGrant retires one expired or superseded unused broker grant
// atomically on the active v33 ledger. Allowed while grants_paused=true.
// activeGrantOwnerCurrent is evaluated in the very transaction that would
// create new grants. The evidence must be fresh on the writer clock and still
// match the authoritative exact binding and its live host enrollment.
func activeGrantOwnerCurrent(tx *sql.Tx, now time.Time, owner Tier1OwnerIdentityPin,
	evidence nativeidentity.OwnerEpochObservation, expectedOwnerEpochs map[string]string) error {
	if !activeGrantOwnerFresh(tx, now, evidence) {
		return ErrNativeOwnerFence
	}
	bound, err := nativeOwnerEpochRecordTx(tx, owner.DomainBindingSequence)
	live := evidence.Record()
	if err != nil || bound.Host != owner.Host || bound.DomainID != owner.DomainID || bound.PolicyDigest != owner.PolicyDigest ||
		bound.OwnerClientLeaf != owner.OwnerClientLeaf || bound.OwnerServerLeaf != owner.OwnerServerLeaf ||
		live.DomainID != bound.DomainID || live.PolicyDigest != bound.PolicyDigest || live.OwnerClientLeaf != bound.OwnerClientLeaf ||
		live.OwnerServerLeaf != bound.OwnerServerLeaf || live.ScopeSHA256 != bound.OwnerScopeSHA256 ||
		live.Incarnation != bound.OwnerIncarnation || live.NativeServerKey != bound.NativeServerKey ||
		evidence.ObservedAt().Before(bound.BoundAt) {
		return ErrNativeOwnerFence
	}
	if len(expectedOwnerEpochs) > 0 && expectedOwnerEpochs[owner.Host] != bound.OwnerIncarnation {
		return ErrNativeOwnerFence
	}
	host, err := exactNativeHostTx(tx, owner.Host, bound.HostBindingSequence)
	if err != nil || host.Sequence != bound.HostBindingSequence ||
		!nativeHostAuditMatches(tx, host) ||
		!host.Matches(HostBinding{Host: owner.Host, ServerKeyFingerprint: live.NativeServerKey,
			OriginFingerprint: live.NativeOrigin, ScopeFingerprint: live.NativeScope,
			ServerName: live.NativeServerName, ServerVersion: live.NativeServerVersion}) {
		return ErrNativeOwnerFence
	}
	return nil
}

func activeGrantOwnerFresh(tx *sql.Tx, now time.Time, evidence nativeidentity.OwnerEpochObservation) bool {
	at := evidence.ObservedAt().Round(0)
	now = now.Round(0)
	return evidence.Valid() && nativeEvidenceFresh(tx, at, now) && now.Sub(at) <= 15*time.Second
}

func (s *SQLiteStore) ActiveRetireBrokerGrant(ctx context.Context, env Tier1WriterEnvelope, grantID string, expire, requireSuperseded bool) (bool, int64, error) {
	if env.Role != Tier1RoleAllocator || !bindingFingerprint(grantID) {
		return false, 0, ErrTier1WriterAuthority
	}
	target := "revoked"
	if expire {
		target = "expired"
	}
	env.OpKind = "retire_grant"
	_, replayed, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, _ Tier1ActivationRecord, _ Tier1WriterAuthorityState) ([]byte, error) {
		if err := s.retireUnusedBrokerGrantTx(tx, grantID, target, requireSuperseded); err != nil {
			return nil, err
		}
		return json.Marshal(map[string]string{"grant_id": grantID, "state": target})
	})
	return replayed, seq, err
}

// ActiveAdmitStockProviderPlacement consumes an issued grant and records the
// reservation, execution plan, and stock-provider origin atomically inside ONE
// BEGIN IMMEDIATE transaction on the canonical active v33 ledger.
func (s *SQLiteStore) ActiveAdmitStockProviderPlacement(ctx context.Context, env Tier1WriterEnvelope, request PlacementRequest, authority StockProviderAuthority, commandDigest string, pressure ...*Tier1PlacementPressure) (ExecutionPlan, bool, int64, error) {
	if env.Role != Tier1RoleGateway {
		return ExecutionPlan{}, false, 0, ErrTier1WriterAuthority
	}
	origin := stockProviderOrigin{Authority: authority, CommandDigest: commandDigest}
	if !validStockOrigin(origin, request) {
		return ExecutionPlan{}, false, 0, ErrStockProviderOrigin
	}
	env.OpKind = "admit_stock_placement"
	respBytes, replayed, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		matchedScope := false
		for _, sc := range act.Spec.Scopes {
			if sc.PoolID == request.Pool && sc.Authority == authority && !act.Spec.IsPoolDetached(sc.PoolID) {
				matchedScope = true
				break
			}
		}
		if !matchedScope {
			return nil, ErrTier1NotActivated
		}
		if act.Spec.GuardsDirPool(request.Pool) {
			return nil, ErrGuardedDirLifecycle
		}
		if err := checkTier1PlacementPressureTx(tx, act, auth, authority, s.now, pressure); err != nil {
			return nil, err
		}
		plan, outcome, txErr := s.admitPlacementTx(tx, request, &origin)
		if txErr != nil {
			return nil, txErr
		}
		if outcome != nil {
			return nil, outcome
		}
		return json.Marshal(plan)
	}, func() error {
		return checkTier1PlacementPressureFresh(s.now(), pressure)
	})
	if err != nil {
		return ExecutionPlan{}, false, 0, err
	}
	var plan ExecutionPlan
	if err := json.Unmarshal(respBytes, &plan); err != nil {
		return ExecutionPlan{}, false, 0, ErrUncertain
	}
	return plan, replayed, seq, nil
}

// SetActiveTier1GrantsPaused toggles operator new-grant pause atomically
// without stopping running jobs or blocking drain/retirement/release.
func (s *SQLiteStore) SetActiveTier1GrantsPaused(ctx context.Context, env Tier1WriterEnvelope, paused bool) (Tier1WriterAuthorityState, bool, int64, error) {
	if env.Role != Tier1RoleOperator {
		return Tier1WriterAuthorityState{}, false, 0, ErrTier1WriterAuthority
	}
	env.OpKind = "set_grants_paused"
	respBytes, replayed, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, _ Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		flag := 0
		auditKind := "tier1_grants_resumed"
		if paused {
			flag = 1
			auditKind = "tier1_grants_paused"
		}
		now := s.now().UTC()
		if err := sqliteAudit(tx, auditKind, auth.AuthorityID, now); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`UPDATE tier1_writer_authority SET grants_paused=?,updated_at=? WHERE id=1`, flag, now.Format(time.RFC3339Nano)); err != nil {
			return nil, err
		}
		auth.GrantsPaused = paused
		auth.UpdatedAt = now
		return json.Marshal(auth)
	})
	if err != nil {
		return Tier1WriterAuthorityState{}, false, 0, err
	}
	var out Tier1WriterAuthorityState
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return Tier1WriterAuthorityState{}, false, 0, ErrUncertain
	}
	return out, replayed, seq, nil
}

// FenceActiveTier1Authority permanently fences the writer authority inside ONE
// transaction; all future mutations fail closed while preserving held charges.
func (s *SQLiteStore) FenceActiveTier1Authority(ctx context.Context, env Tier1WriterEnvelope, reason string) (Tier1WriterAuthorityState, bool, int64, error) {
	if env.Role != Tier1RoleOperator || reason == "" || len(reason) > 128 {
		return Tier1WriterAuthorityState{}, false, 0, ErrTier1WriterAuthority
	}
	env.OpKind = "fence_authority"
	respBytes, replayed, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, true, func(tx *sql.Tx, _ Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		now := s.now().UTC()
		if err := sqliteAudit(tx, "tier1_authority_fenced", reason, now); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`UPDATE tier1_writer_authority SET status='fenced',updated_at=? WHERE id=1`, now.Format(time.RFC3339Nano)); err != nil {
			return nil, err
		}
		auth.Status = "fenced"
		auth.UpdatedAt = now
		return json.Marshal(auth)
	})
	if err != nil {
		return Tier1WriterAuthorityState{}, false, 0, err
	}
	var out Tier1WriterAuthorityState
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return Tier1WriterAuthorityState{}, false, 0, ErrUncertain
	}
	return out, replayed, seq, nil
}

func countUnresolvedMutationsTx(tx *sql.Tx) (pendingOps, unresolvedCreates, unresolvedDispatches, unresolvedRetirements int, err error) {
	if err = tx.QueryRow("SELECT COUNT(*) FROM tier1_writer_operations WHERE state='pending'").Scan(&pendingOps); err != nil {
		return
	}
	if err = tx.QueryRow(`SELECT COUNT(*) FROM guarded_stock_create_intents i
 LEFT JOIN guarded_stock_physical_bindings b ON b.permit_id=i.permit_id
 LEFT JOIN releases r ON r.request_key=i.request_key
 WHERE b.permit_id IS NULL AND r.request_key IS NULL`).Scan(&unresolvedCreates); err != nil {
		return
	}
	if err = tx.QueryRow(`SELECT COUNT(*) FROM dispatches d
 LEFT JOIN releases r ON r.request_key=d.reservation_key
 WHERE d.state IN ('intent','submitted','unknown') AND r.request_key IS NULL`).Scan(&unresolvedDispatches); err != nil {
		return
	}
	if err = tx.QueryRow(`SELECT COUNT(*) FROM native_retirement_intents ri
 LEFT JOIN tier1_active_releases tr ON tr.permit_id=ri.permit_id
 WHERE tr.permit_id IS NULL`).Scan(&unresolvedRetirements); err != nil {
		return
	}
	return
}

// Fixed and pre-concurrency DIR placements can have no lane reservation.
// Their immutable charge still pins the writer generation needed for retirement.
// Both phases of handover must see the matching release in this transaction.
func checkDirHandover(tx *sql.Tx) error {
	if exists, err := dirLaneTableExists(tx); err != nil {
		return err
	} else if exists {
		var live bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM guarded_dir_lane_reservations WHERE state!='released')").Scan(&live); err != nil {
			return err
		}
		if live {
			return ErrTier1UnresolvedHandover
		}
	}
	if preparations, e := readDirPreparations(tx); e != nil || len(preparations) > 0 {
		return ErrTier1UnresolvedHandover
	}

	var installed bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
        WHERE tbl_name IN ('guarded_dir_charges','guarded_dir_identity_events','guarded_dir_grant_links'))`).Scan(&installed); err != nil || !installed {
		return err
	}
	if err := initGuardedDirCatalog(tx); err != nil {
		return err
	}
	var held bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM guarded_dir_charges c
      WHERE NOT EXISTS (SELECT 1 FROM releases r JOIN guarded_dir_identity_events e ON e.request_key=r.request_key
      WHERE r.request_key=c.request_key AND e.event='release' AND e.payload_sha=r.absence_digest
        AND e.payload=CAST(r.record AS TEXT)))`).Scan(&held); err != nil {
		return err
	}
	if held {
		return ErrTier1UnresolvedHandover
	}
	return nil
}

// PrepareActiveTier1Handover prepares a durable single-hold generation handover
// (fromGen -> fromGen+1). It NEVER uses elapsed time to drop unresolved work:
// any pending operation, unresolved CREATE intent, in-flight dispatch, or
// uncompleted retirement causes ErrTier1UnresolvedHandover.
func (s *SQLiteStore) PrepareActiveTier1Handover(ctx context.Context, env Tier1WriterEnvelope, requestID string, fromGen uint64, toAuthorityID string) (Tier1HandoverReceipt, bool, int64, error) {
	if env.Role != Tier1RoleOperator || !nonZeroDigest(requestID) || !nonZeroDigest(toAuthorityID) || fromGen < 1 {
		return Tier1HandoverReceipt{}, false, 0, ErrTier1WriterAuthority
	}
	env.OpKind = "prepare_handover"
	respBytes, replayed, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, _ Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if auth.Status != "active" || auth.Generation != fromGen {
			return nil, ErrTier1WriterAuthority
		}
		pendingOps, unresolvedCreates, unresolvedDispatches, unresolvedRetirements, err := countUnresolvedMutationsTx(tx)
		if err != nil {
			return nil, err
		}
		if err := checkDirHandover(tx); err != nil {
			return nil, err
		}
		if pendingOps > 0 || unresolvedCreates > 0 || unresolvedDispatches > 0 || unresolvedRetirements > 0 {
			return nil, ErrTier1UnresolvedHandover
		}
		nextGen := fromGen + 1
		now := s.now().UTC()
		nowStr := now.Format(time.RFC3339Nano)
		if err := sqliteAudit(tx, "tier1_handover_prepared", requestID, now); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(
			`INSERT INTO tier1_writer_handovers(next_generation,request_id,from_generation,from_authority_id,to_authority_id,state,created_at,committed_at)
 VALUES(?,?,?,?,?,'held',?,'')`,
			nextGen, requestID, fromGen, auth.AuthorityID, toAuthorityID, nowStr,
		); err != nil {
			return nil, ErrTier1UnresolvedHandover
		}
		if _, err := tx.Exec(`UPDATE tier1_writer_authority SET status='handover_pending',updated_at=? WHERE id=1`, nowStr); err != nil {
			return nil, err
		}
		return json.Marshal(Tier1HandoverReceipt{
			RequestID:       requestID,
			FromGeneration:  fromGen,
			NextGeneration:  nextGen,
			FromAuthorityID: auth.AuthorityID,
			ToAuthorityID:   toAuthorityID,
			State:           "held",
			CreatedAt:       nowStr,
		})
	})
	if err != nil {
		return Tier1HandoverReceipt{}, false, 0, err
	}
	var out Tier1HandoverReceipt
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return Tier1HandoverReceipt{}, false, 0, ErrUncertain
	}
	return out, replayed, seq, nil
}

// CommitActiveTier1Handover atomically advances the writer generation and
// authority ID from a matching held handover, permanently fencing all clients
// and writers holding the prior generation or authority identity.
func (s *SQLiteStore) CommitActiveTier1Handover(ctx context.Context, env Tier1WriterEnvelope, requestID string, nextGen uint64, toAuthorityID string) (Tier1HandoverReceipt, bool, int64, error) {
	if env.Role != Tier1RoleOperator || !nonZeroDigest(requestID) || !nonZeroDigest(toAuthorityID) || nextGen < 2 {
		return Tier1HandoverReceipt{}, false, 0, ErrTier1WriterAuthority
	}
	env.OpKind = "commit_handover"
	respBytes, replayed, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, true, func(tx *sql.Tx, _ Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if auth.Status != "handover_pending" || auth.Generation+1 != nextGen {
			return nil, ErrTier1WriterAuthority
		}
		pendingOps, unresolvedCreates, unresolvedDispatches, unresolvedRetirements, err := countUnresolvedMutationsTx(tx)
		if err != nil {
			return nil, err
		}
		if err := checkDirHandover(tx); err != nil {
			return nil, err
		}
		if pendingOps > 0 || unresolvedCreates > 0 || unresolvedDispatches > 0 || unresolvedRetirements > 0 {
			return nil, ErrTier1UnresolvedHandover
		}
		var h Tier1HandoverReceipt
		if err := tx.QueryRow(
			`SELECT request_id,from_generation,next_generation,from_authority_id,to_authority_id,state,created_at
 FROM tier1_writer_handovers WHERE state='held'`,
		).Scan(&h.RequestID, &h.FromGeneration, &h.NextGeneration, &h.FromAuthorityID, &h.ToAuthorityID, &h.State, &h.CreatedAt); err != nil {
			return nil, ErrTier1WriterAuthority
		}
		if h.RequestID != requestID || h.NextGeneration != nextGen || h.FromGeneration != auth.Generation || h.ToAuthorityID != toAuthorityID {
			return nil, ErrTier1WriterAuthority
		}
		now := s.now().UTC()
		nowStr := now.Format(time.RFC3339Nano)
		if err := sqliteAudit(tx, "tier1_handover_committed", requestID, now); err != nil {
			return nil, err
		}
		res, err := tx.Exec(
			`UPDATE tier1_writer_handovers SET state='committed',committed_at=? WHERE next_generation=? AND request_id=? AND state='held'`,
			nowStr, nextGen, requestID,
		)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil, ErrTier1WriterAuthority
		}
		if _, err := tx.Exec(
			`UPDATE tier1_writer_authority SET generation=?,authority_id=?,status='active',updated_at=? WHERE id=1`,
			nextGen, toAuthorityID, nowStr,
		); err != nil {
			return nil, err
		}
		h.State = "committed"
		h.CommittedAt = nowStr
		return json.Marshal(h)
	})
	if err != nil {
		return Tier1HandoverReceipt{}, false, 0, err
	}
	var out Tier1HandoverReceipt
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return Tier1HandoverReceipt{}, false, 0, ErrUncertain
	}
	return out, replayed, seq, nil
}

// InspectActiveTier1Status returns a physically read-only status summary of
// the canonical active Tier 1 ledger and writer authority.
func (s *SQLiteStore) InspectActiveTier1Status(ctx context.Context) (Tier1ActiveStatusReport, error) {
	if s == nil || ctx == nil || !s.ActiveTier1WriterBound() {
		return Tier1ActiveStatusReport{State: "inactive"}, ErrTier1NotActivated
	}
	var out Tier1ActiveStatusReport
	err := s.readTransaction(ctx, func(tx *sql.Tx) error { return s.inspectActiveTier1StatusTx(tx, &out) })
	if err != nil {
		return Tier1ActiveStatusReport{State: "inactive"}, err
	}
	return out, nil
}

func (s *SQLiteStore) inspectActiveTier1StatusTx(tx *sql.Tx, out *Tier1ActiveStatusReport) error {
	act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
	if err != nil {
		out.State = "inactive"
		return nil
	}
	out.GatewaySuccessorExclusionHistory, err = readGatewaySuccessorExclusionHistoryTx(tx)
	if err == nil && len(out.GatewaySuccessorExclusionHistory) > 0 {
		last := out.GatewaySuccessorExclusionHistory[len(out.GatewaySuccessorExclusionHistory)-1]
		out.GatewaySuccessorExclusion = &last.Lock
		out.GatewaySuccessorExclusionRelease = last.Release
	}
	if err != nil {
		return err
	}
	out.Activated = true
	out.Fenced = auth.Status == "fenced"
	out.HandoverPending = auth.Status == "handover_pending"
	out.GrantsPaused = auth.GrantsPaused
	out.Generation = auth.Generation
	out.AuthorityID = auth.AuthorityID
	out.LineageID = act.Spec.LineageID
	out.ControllerID = act.Spec.ControllerID
	out.QualificationID = act.Spec.QualificationID
	switch {
	case out.Fenced:
		out.State = "fenced"
	case out.HandoverPending:
		out.State = "handover_pending"
	case out.GrantsPaused:
		out.State = "grants_paused"
	default:
		out.State = "active"
	}
	if err := tx.QueryRow("SELECT COALESCE(max(sequence),0) FROM audit").Scan(&out.AuditSequence); err != nil {
		return err
	}
	pendingOps, unresolvedCreates, unresolvedDispatches, unresolvedRetirements, err := countUnresolvedMutationsTx(tx)
	if err != nil {
		return err
	}
	out.PendingOperationCount = pendingOps
	out.UnresolvedCreateCount = unresolvedCreates
	out.UnresolvedDispatchCount = unresolvedDispatches
	out.UnresolvedRetirementCount = unresolvedRetirements
	if (pendingOps > 0 || unresolvedCreates > 0 || unresolvedDispatches > 0 || unresolvedRetirements > 0) && out.State == "active" {
		out.State = "pending_outcome"
	}
	if err := tx.QueryRow(`SELECT COUNT(*) FROM reservations r LEFT JOIN releases rel ON rel.request_key=r.request_key WHERE rel.request_key IS NULL`).Scan(&out.HeldChargeCount); err != nil {
		return err
	}
	if err := tx.QueryRow(`SELECT COUNT(*) FROM broker_grants WHERE state='unused'`).Scan(&out.ActiveGrantCount); err != nil {
		return err
	}
	config, _, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return err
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
	allocated, err := sqliteAllocationsWithGrants(tx, config, reservations, inventory, released)
	if err != nil {
		return err
	}
	policy, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return err
	}
	out.GroupCharged = make(map[string]int64, len(policy.Groups))
	charges, ok := policy.GroupCharges(allocated)
	if !ok {
		return ErrBrokerGrant
	}
	for id, used := range charges {
		out.GroupCharged[id] = used.Runners
	}
	preparations, err := readDirPreparations(tx)
	if err != nil {
		return err
	}
	if len(preparations) > 0 {
		out.PreparationCounts = make(map[string]int64)
		for _, p := range preparations {
			b, ok := act.Spec.CommissionedBirthScope(p.Pool)
			if !ok || !p.matches(act, auth, b) {
				return ErrDenied
			}
			out.PreparationCounts[p.GroupID]++
		}
	}
	out.GuardedDirPools, err = readGuardedDirPoolStatus(tx, act.Spec, allocated, out.GroupCharged)
	if err != nil {
		return err
	}
	var h Tier1HandoverReceipt
	if err := tx.QueryRow(
		`SELECT request_id,from_generation,next_generation,from_authority_id,to_authority_id,state,created_at
 FROM tier1_writer_handovers WHERE state='held'`,
	).Scan(&h.RequestID, &h.FromGeneration, &h.NextGeneration, &h.FromAuthorityID, &h.ToAuthorityID, &h.State, &h.CreatedAt); err == nil {
		out.PendingHandover = &h
	}
	return nil
}
