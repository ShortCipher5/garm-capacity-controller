//go:build linux

package admission

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
)

var ErrGuardedDirLifecycle = errors.New("guarded dir original or authority unavailable; retain charge")

// GuardedDirRoute is a protected writer-side pin. Never decode it from a
// provider or owner RPC body. The stock scope must also match active enrollment.
type GuardedDirRoute struct {
	ContinuityLeaseID           string                       `json:"continuity_lease_id,omitempty"`
	ContinuityEnforcementSHA256 string                       `json:"continuity_enforcement_sha256,omitempty"`
	Allocation                  nativeidentity.DirAllocation `json:"allocation"`
	PreviousAllocationSHA       string                       `json:"previous_allocation_sha256,omitempty"`
	OwnerKey                    string                       `json:"owner_public_key_hex"`
	StorageKey                  string                       `json:"storage_public_key_hex"`
	FreeFloor                   uint64                       `json:"free_floor_bytes"`
	PolicyGeneration            uint64                       `json:"policy_generation,omitempty"`
	ExclusionPolicySHA256       string                       `json:"exclusion_policy_sha256,omitempty"`
}

// PolicyPinned reports whether the route carries both deployed writer-side
// exclusion-policy pins: a positive policy_generation and a valid nonzero
// 64-char lowercase hex exclusion_policy_sha256.
func (r GuardedDirRoute) PolicyPinned() bool {
	return r.PolicyGeneration > 0 && nonZeroDigest(r.ExclusionPolicySHA256)
}

// ValidDeployed reports whether the route is valid for a deployed guarded-dir
// lane that can admit or release a live charge, including retained-only
// release routes. Legacy unpinned fixture routes use Valid separately.
func (r GuardedDirRoute) ValidDeployed() bool {
	return r.Valid() && r.PolicyPinned()
}

func (r GuardedDirRoute) Valid() bool {
	policyOK := (r.PolicyGeneration == 0 && r.ExclusionPolicySHA256 == "") || r.PolicyPinned()
	return (r.ContinuityLeaseID == "" && r.ContinuityEnforcementSHA256 == "" || nonZeroDigest(r.ContinuityLeaseID) && nonZeroDigest(r.ContinuityEnforcementSHA256)) && r.Allocation.Valid() && r.Allocation.NativeProject == "default" && nonZeroDigest(r.OwnerKey) && nonZeroDigest(r.StorageKey) &&
		r.OwnerKey != r.StorageKey && r.FreeFloor > 0 && policyOK &&
		(r.PreviousAllocationSHA == "" || r.Allocation.Staged() && nonZeroDigest(r.PreviousAllocationSHA) && r.PreviousAllocationSHA != r.Allocation.Digest())
}

func (r GuardedDirRoute) keys() (owner, storage ed25519.PublicKey) {
	o, _ := hex.DecodeString(r.OwnerKey)
	s, _ := hex.DecodeString(r.StorageKey)
	return ed25519.PublicKey(o), ed25519.PublicKey(s)
}

const dirChargesTable = `CREATE TABLE guarded_dir_charges (
 request_key TEXT PRIMARY KEY NOT NULL REFERENCES reservations(request_key),
 allocation_id TEXT UNIQUE NOT NULL CHECK(length(allocation_id)=64),
 allocation_sha TEXT UNIQUE NOT NULL CHECK(length(allocation_sha)=64),
 enrollment_sha TEXT NOT NULL CHECK(length(enrollment_sha)=64),
 writer_generation INTEGER NOT NULL,
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=8192)
) STRICT`

const dirGrantTable = `CREATE TABLE guarded_dir_grant_links (
 grant_id TEXT PRIMARY KEY NOT NULL REFERENCES broker_grants(grant_id),
 allocation_sha TEXT UNIQUE NOT NULL CHECK(length(allocation_sha)=64),
 request_key TEXT UNIQUE NOT NULL CHECK(length(request_key)=64)
) STRICT`

const dirIdentityTable = `CREATE TABLE guarded_dir_identity_events (
 request_key TEXT NOT NULL REFERENCES guarded_dir_charges(request_key),
 event TEXT NOT NULL CHECK(event IN ('pre_start','started','delete','release')),
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=16384),
 payload_sha TEXT NOT NULL CHECK(length(payload_sha)=64),
 PRIMARY KEY (request_key,event)
) STRICT`

func initGuardedDirCatalog(tx *sql.Tx) error {
	items := []struct{ kind, name, table, ddl string }{
		{"table", "guarded_dir_charges", "guarded_dir_charges", dirChargesTable},
		{"table", "guarded_dir_identity_events", "guarded_dir_identity_events", dirIdentityTable},
		{"table", "guarded_dir_grant_links", "guarded_dir_grant_links", dirGrantTable},
		{"trigger", "dir_grant_no_update", "guarded_dir_grant_links", `CREATE TRIGGER dir_grant_no_update BEFORE UPDATE ON guarded_dir_grant_links BEGIN SELECT RAISE(ABORT,'dir grant immutable'); END`},
		{"trigger", "dir_grant_no_delete", "guarded_dir_grant_links", `CREATE TRIGGER dir_grant_no_delete BEFORE DELETE ON guarded_dir_grant_links BEGIN SELECT RAISE(ABORT,'dir grant permanent'); END`},
		{"trigger", "dir_charge_no_update", "guarded_dir_charges", `CREATE TRIGGER dir_charge_no_update BEFORE UPDATE ON guarded_dir_charges BEGIN SELECT RAISE(ABORT,'dir charge immutable'); END`},
		{"trigger", "dir_charge_no_delete", "guarded_dir_charges", `CREATE TRIGGER dir_charge_no_delete BEFORE DELETE ON guarded_dir_charges BEGIN SELECT RAISE(ABORT,'dir charge permanent'); END`},
		{"trigger", "dir_event_no_update", "guarded_dir_identity_events", `CREATE TRIGGER dir_event_no_update BEFORE UPDATE ON guarded_dir_identity_events BEGIN SELECT RAISE(ABORT,'dir event immutable'); END`},
		{"trigger", "dir_event_no_delete", "guarded_dir_identity_events", `CREATE TRIGGER dir_event_no_delete BEFORE DELETE ON guarded_dir_identity_events BEGIN SELECT RAISE(ABORT,'dir event permanent'); END`},
	}
	var count int
	err := tx.QueryRow("SELECT COUNT(*) FROM main.sqlite_schema WHERE tbl_name IN ('guarded_dir_charges','guarded_dir_identity_events','guarded_dir_grant_links') AND (type!='index' OR sql IS NOT NULL)").Scan(&count)
	if err != nil {
		return err
	}
	if count == 0 {
		for _, it := range items {
			if _, err := tx.Exec(it.ddl); err != nil {
				return err
			}
		}
	} else if count != len(items) {
		return ErrGuardedDirLifecycle
	}
	for _, it := range items {
		var exact string
		if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE type=? AND name=? AND tbl_name=?", it.kind, it.name, it.table).Scan(&exact) != nil || exact != it.ddl {
			return ErrGuardedDirLifecycle
		}
	}
	return nil
}

// ActivatedOwner resolves the exact native owner pinned by the route and writer activation.
func (pin GuardedDirRoute) ActivatedOwner(act Tier1ActivationRecord) (Tier1OwnerIdentityPin, bool) {
	a := pin.Allocation
	if !pin.Valid() || a.Controller != act.Spec.ControllerID || !slices.ContainsFunc(act.Spec.Scopes, func(sc Tier1ScopePin) bool {
		return sc.StorageBackend == nativeidentity.DirStorageBackend && sc.PoolID == a.GARMPoolID && sc.Host == a.Host &&
			sc.GroupID == a.GroupID && sc.RepositoryID == a.RepositoryID
	}) {
		return Tier1OwnerIdentityPin{}, false
	}
	owner, ok := act.Spec.OwnerForPool(a.Host, a.GARMPoolID)
	return owner, ok && (owner.DomainID == a.DomainID && owner.PolicyDigest == a.PolicyDigest || pin.PreviousAllocationSHA != "")
}

func guardedDirRouteMatches(act Tier1ActivationRecord, pin GuardedDirRoute, ownerLeaf string, stock *StockProviderAuthority) bool {
	owner, ok := pin.ActivatedOwner(act)
	if !ok || (ownerLeaf != "" && ownerLeaf != owner.OwnerClientLeaf) {
		return false
	}
	return stock == nil || slices.ContainsFunc(act.Spec.Scopes, func(sc Tier1ScopePin) bool {
		return sc.PoolID == pin.Allocation.GARMPoolID && sc.Authority == *stock
	})
}

// MatchesOwnerEpoch checks the challenge-bound identity before enrollment or a
// placement transaction. A protected route file alone cannot mint an epoch.
func (pin GuardedDirRoute) MatchesOwnerEpoch(observation nativeidentity.OwnerEpochObservation) bool {
	a, owner := pin.Allocation, observation.Record()
	return pin.Valid() && observation.Valid() && owner.DomainID == a.DomainID && owner.PolicyDigest == a.PolicyDigest &&
		owner.Incarnation == a.OwnerIncarnation && owner.ScopeSHA256 == a.OwnerScopeSHA256 && owner.NativeServerKey == a.NativeServerKey &&
		owner.NativeOrigin == a.NativeOrigin && owner.NativeScope == a.NativeScope && owner.NativeServerVersion == nativeidentity.DirIncusVersion
}

func guardedDirOwnerCurrent(tx *sql.Tx, now time.Time, act Tier1ActivationRecord, pin GuardedDirRoute, observation nativeidentity.OwnerEpochObservation) error {
	return guardedDirCheckOwner(tx, now, act, pin, observation, true)
}

func guardedDirCheckOwner(tx *sql.Tx, now time.Time, act Tier1ActivationRecord, pin GuardedDirRoute,
	observation nativeidentity.OwnerEpochObservation, current bool) error {
	owner, ok := pin.ActivatedOwner(act)
	if !ok || !pin.MatchesOwnerEpoch(observation) {
		return ErrGuardedDirLifecycle
	}
	if !pin.Allocation.Staged() && slices.ContainsFunc(act.Spec.BirthScopes, func(b Tier1BirthScope) bool { return b.Scope.PoolID == pin.Allocation.GARMPoolID }) {
		return ErrGuardedDirLifecycle
	}
	if pin.Allocation.Staged() {
		installed, err := dirGenerationSchema(tx, false)
		if err != nil {
			return err
		}
		if installed {
			latest, _, err := latestDirGeneration(tx, pin.Allocation)
			if err == nil {
				exact := latest == pin
				if !current && !exact {
					exact, err = exactDirGeneration(tx, pin)
				}
				if err != nil || !exact || !dirGenerationOwnerMatches(tx, now, act, pin, observation) {
					return ErrGuardedDirLifecycle
				}
				return nil
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		if pin.PreviousAllocationSHA != "" || slices.ContainsFunc(act.Spec.BirthScopes, func(b Tier1BirthScope) bool { return b.Scope.PoolID == pin.Allocation.GARMPoolID }) {
			// A prospective route cannot fall back to the original static-epoch
			// qualification during recovery between promotion and enrollment.
			return ErrGuardedDirLifecycle
		}
	}
	return activeGrantOwnerCurrent(tx, now, owner, observation, nil)
}

func guardedDirCharge(tx *sql.Tx, pin GuardedDirRoute, generation uint64) (Request, error) {
	a := pin.Allocation
	var key, digest, enrollmentSHA, payload string
	var gen uint64
	if err := tx.QueryRow("SELECT request_key,allocation_sha,enrollment_sha,writer_generation,payload FROM guarded_dir_charges WHERE allocation_id=?", a.ID).
		Scan(&key, &digest, &enrollmentSHA, &gen, &payload); err != nil {
		return Request{}, err
	}
	exact, err := json.Marshal(a)
	pins, pinErr := json.Marshal(pin)
	if err != nil || pinErr != nil || digest != a.Digest() || enrollmentSHA != evidenceDigest(pins) ||
		gen != generation || payload != string(exact) {
		return Request{}, ErrGuardedDirLifecycle
	}
	if !a.Staged() && key != a.RequestKey {
		return Request{}, ErrGuardedDirLifecycle
	}
	if a.Staged() {
		if _, err := readDirStockOrigin(tx, key, pin.Allocation); err != nil {
			return Request{}, ErrGuardedDirLifecycle
		}
	}
	plan, err := executionPlanRecord(tx, key)
	if err != nil || plan.Request.Host != a.Host || plan.Request.Pool != a.GARMPoolID || plan.Request.Resources.Runners != 1 {
		return Request{}, ErrGuardedDirLifecycle
	}
	var hasCharge bool
	r := plan.Request
	if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM reservations WHERE request_key=? AND host=? AND pool=? AND cpu=? AND ram=? AND disk=? AND runners=?)",
		r.Key, r.Host, r.Pool, r.Resources.CPU, r.Resources.RAM, r.Resources.Disk, r.Resources.Runners).Scan(&hasCharge) != nil || !hasCharge {
		return Request{}, ErrGuardedDirLifecycle
	}
	return r, nil
}

// ActiveAdmitGuardedDirStockPlacement redeems the existing stock demand grant
// through the existing placement function. The dir allocation is persisted
// in the same transaction. It cannot be adopted onto a preexisting plan.
func (s *SQLiteStore) ActiveAdmitGuardedDirStockPlacement(ctx context.Context, env Tier1WriterEnvelope, request PlacementRequest,
	authority StockProviderAuthority, digest string, pin GuardedDirRoute, owner nativeidentity.OwnerEpochObservation,
	lease nativeidentity.DirCustodyLease, sample nativeidentity.DirHeadroomEvidence, pressure ...*Tier1PlacementPressure) (ExecutionPlan, bool, int64, error) {
	if pin.Allocation.Staged() || pin.Allocation.RequestKey != request.Key {
		return ExecutionPlan{}, false, 0, ErrGuardedDirLifecycle
	}
	return s.admitGuardedDirStockPlacement(ctx, env, request, stockProviderOrigin{Authority: authority, CommandDigest: digest},
		pin, nil, "", owner, lease, sample, pressure)
}

// ActiveAdmitStagedDirStockCreate joins the original provider command and JIT
// registration to an independently staged allocation while consuming its grant.
func (s *SQLiteStore) ActiveAdmitStagedDirStockCreate(ctx context.Context, env Tier1WriterEnvelope, request PlacementRequest,
	authority StockProviderAuthority, digest string, pin GuardedDirRoute, source stockjit.ProtectedBootstrap, policy nativeapi.Policy,
	owner nativeidentity.OwnerEpochObservation, lease nativeidentity.DirCustodyLease, sample nativeidentity.DirHeadroomEvidence,
	pressure ...*Tier1PlacementPressure) (ExecutionPlan, bool, int64, error) {
	origin := stockProviderOrigin{Authority: authority, CommandDigest: digest}
	stock, err := dirStockCreateOrigin(request, origin, pin, source, policy)
	if err != nil {
		return ExecutionPlan{}, false, 0, err
	}
	// Commit the stable exact registration identity for this operation.
	// Observation times and renewable bootstrap credentials are never inputs.
	pendingIdentity, err := dirPendingCreateIdentity(env, pin, stock)
	if err != nil {
		return ExecutionPlan{}, false, 0, err
	}
	raw, err := json.Marshal([]any{env.RequestDigest, stock.registrationIdentity()})
	if err != nil || !nonZeroDigest(env.RequestDigest) {
		return ExecutionPlan{}, false, 0, ErrGuardedDirLifecycle
	}
	env.RequestDigest = evidenceDigest(raw)
	return s.admitGuardedDirStockPlacement(ctx, env, request, origin, pin, &stock, pendingIdentity, owner, lease, sample, pressure)
}

func (s *SQLiteStore) admitGuardedDirStockPlacement(ctx context.Context, env Tier1WriterEnvelope, request PlacementRequest,
	origin stockProviderOrigin, pin GuardedDirRoute, stock *GuardedDirStockOrigin, pendingIdentity string, owner nativeidentity.OwnerEpochObservation,
	lease nativeidentity.DirCustodyLease, sample nativeidentity.DirHeadroomEvidence, pressure []*Tier1PlacementPressure) (ExecutionPlan, bool, int64, error) {
	a := pin.Allocation
	authority := origin.Authority
	if env.Role != Tier1RoleGateway || !pin.Valid() || !validStockOrigin(origin, request) ||
		request.Resources.Runners != 1 || request.Resources.Disk <= 0 ||
		request.Resources.Disk > int64((1<<50)/(1<<20)) || uint64(request.Resources.Disk)*(1<<20) < a.AllocatedBytes {
		return ExecutionPlan{}, false, 0, ErrGuardedDirLifecycle
	}
	request.Hosts = []string{a.Host}
	env.OpKind = "admit_guarded_dir_stock_placement"
	out, replay, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if auth.GrantsPaused || !guardedDirRouteMatches(act, pin, "", &authority) || initGuardedDirCatalog(tx) != nil {
			return nil, ErrGuardedDirLifecycle
		}
		if err := guardedDirOwnerCurrent(tx, s.now(), act, pin, owner); err != nil {
			return nil, err
		}
		pendingDirGrantID, err := requiredPendingDirGrant(tx, pin, stock, pendingIdentity)
		if err != nil {
			return nil, err
		}
		if stock != nil {
			if err := validateDirStockOriginTx(tx, *stock, pin, s.now()); err != nil {
				return nil, err
			}
			if err := initDirStockOrigins(tx); err != nil {
				return nil, err
			}
		}
		if err := checkTier1PlacementPressureTx(tx, act, auth, authority, s.now, pressure); err != nil {
			return nil, err
		}
		guard := s.guardedDirPlacementGuard(tx, pin, lease, sample)
		plan, denied, err := s.admitPlacementTx(tx, request, &origin, placementGuard{dirAllocationKey: a.RequestKey, pendingDirGrantID: pendingDirGrantID, check: guard})
		if err != nil {
			return nil, err
		}
		if denied != nil {
			return nil, denied
		}
		if plan.Replay || plan.Request.Host != a.Host {
			return nil, ErrGuardedDirLifecycle
		}
		data, err := json.Marshal(a)
		pins, pinErr := json.Marshal(pin)
		if err != nil || pinErr != nil {
			return nil, ErrGuardedDirLifecycle
		}
		if _, err := tx.Exec("INSERT INTO guarded_dir_charges VALUES(?,?,?,?,?,?)", request.Key, a.ID, a.Digest(), evidenceDigest(pins), auth.Generation, string(data)); err != nil {
			return nil, err
		}
		if stock != nil {
			if err := insertDirStockOrigin(tx, *stock); err != nil {
				return nil, err
			}
		}
		if err := sqliteAudit(tx, "dir_allocation_bound_at_placement", request.Key, s.now()); err != nil {
			return nil, err
		}
		return json.Marshal(plan)
	}, func() error {
		now := s.now()
		if _, _, ok := sample.Current(a, now); !ok || !lease.PermitsCreate(a, now) {
			return ErrGuardedDirLifecycle
		}
		return checkTier1PlacementPressureFresh(now, pressure)
	})
	var plan ExecutionPlan
	if err != nil {
		return plan, false, 0, err
	}
	if json.Unmarshal(out, &plan) != nil || plan.Request.Key != request.Key || plan.Request.Host != a.Host {
		return ExecutionPlan{}, false, 0, ErrUncertain
	}
	return plan, replay, seq, nil
}

func dirEvent(tx *sql.Tx, request, event string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	raw, digest := string(data), evidenceDigest(data)
	var previous, oldHash string
	err = tx.QueryRow("SELECT payload,payload_sha FROM guarded_dir_identity_events WHERE request_key=? AND event=?", request, event).Scan(&previous, &oldHash)
	if err == nil && previous == raw && oldHash == digest {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ErrGuardedDirLifecycle
	}
	_, err = tx.Exec("INSERT INTO guarded_dir_identity_events VALUES(?,?,?,?)", request, event, raw, digest)
	return err
}

func readDirEvent(tx *sql.Tx, request, event string, target any) error {
	var raw, hash string
	if tx.QueryRow("SELECT payload,payload_sha FROM guarded_dir_identity_events WHERE request_key=? AND event=?", request, event).Scan(&raw, &hash) != nil ||
		evidenceDigest([]byte(raw)) != hash || json.Unmarshal([]byte(raw), target) != nil {
		return ErrGuardedDirLifecycle
	}
	data, err := json.Marshal(target)
	if err != nil || string(data) != raw {
		return ErrGuardedDirLifecycle
	}
	return nil
}

type DirDeleteRecord struct {
	Claim           string          `json:"claim"`
	Operation       string          `json:"operation"`
	ProcessRecord   string          `json:"process_record_sha256"`
	RetainedProcess json.RawMessage `json:"retained_process"`
}

type DirRetainedDelete struct {
	DirDeleteRecord
	Original nativeidentity.DirIncarnation `json:"original"`
}

// GuardedDirLifecycleReport is accepted only from the pinned native owner
// role. Pre-start and START are permanent. DELETE recording requires the
// separately signed owner process proof, checked inside the writer tx.
type GuardedDirLifecycleReport struct {
	PreStart   *nativeidentity.DirPreStart    `json:"pre_start,omitempty"`
	Started    *nativeidentity.DirIncarnation `json:"started,omitempty"`
	Delete     *DirDeleteRecord               `json:"delete,omitempty"`
	Challenge  string                         `json:"challenge,omitempty"`
	OwnerProof json.RawMessage                `json:"owner_proof,omitempty"`
}

func (s *SQLiteStore) ActiveRecordGuardedDirLifecycle(ctx context.Context, env Tier1WriterEnvelope, pin GuardedDirRoute, in GuardedDirLifecycleReport,
	ownerEpoch ...nativeidentity.OwnerEpochObservation) (bool, int64, error) {
	if env.Role != Tier1RoleOwner || !pin.Valid() || pin.Allocation.Staged() && len(ownerEpoch) != 1 {
		return false, 0, ErrGuardedDirLifecycle
	}
	env.OpKind = "record_guarded_dir_lifecycle"
	a := pin.Allocation
	_, replay, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if !guardedDirRouteMatches(act, pin, env.CallerFingerprint, nil) {
			return nil, ErrGuardedDirLifecycle
		}
		req, err := guardedDirCharge(tx, pin, auth.Generation)
		if err != nil {
			return nil, ErrGuardedDirLifecycle
		}
		// Only the first durable positive observation gets a phase timestamp.
		// Retries, including originals predating phase-specific audits, must
		// never acquire an apparent creation or boot time on replay.
		phase := "pre_start"
		if in.Delete != nil {
			phase = "delete"
		} else if in.Started != nil {
			phase = "started"
		}
		var existing bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM guarded_dir_identity_events WHERE request_key=? AND event=?)", req.Key, phase).Scan(&existing); err != nil {
			return nil, err
		}
		kind := "dir_original_lifecycle_recorded"
		if !existing {
			kind = "dir_original_" + phase + "_observed"
		}
		if a.Staged() {
			if err := guardedDirCheckOwner(tx, s.now(), act, pin, ownerEpoch[0], false); err != nil {
				return nil, err
			}
			switch {
			case in.Delete != nil:
				target, _, checkErr := readDirDrainTarget(tx, pin, auth.Generation)
				claim, claimErr := readDirRetirementClaim(tx, req.Key, "delete")
				if checkErr != nil || claimErr != nil || claim.Target != target || claim.Claim != in.Delete.Claim {
					return nil, ErrGuardedDirLifecycle
				}
				err = recordGuardedDirDelete(tx, req.Key, pin, target.Original, in, s.now())
			case in.Started != nil:
				err = recordStagedDirStarted(tx, pin, req, in, s.now())
			default:
				err = recordStagedDirPreStart(tx, pin, req, in)
			}
			if err != nil {
				return nil, err
			}
			return []byte("{}"), sqliteAudit(tx, kind, req.Key, s.now())
		}
		if _, err := releaseRecord(tx, a.RequestKey); !errors.Is(err, sql.ErrNoRows) {
			return nil, ErrGuardedDirLifecycle
		}
		if err := recordGuardedDirLifecycle(tx, pin, in, s.now()); err != nil {
			return nil, err
		}
		return []byte("{}"), sqliteAudit(tx, kind, a.RequestKey, s.now())
	})
	return replay, seq, err
}

func recordGuardedDirLifecycle(tx *sql.Tx, pin GuardedDirRoute, in GuardedDirLifecycleReport, now time.Time) error {
	a := pin.Allocation
	var prior nativeidentity.DirPreStart
	var original nativeidentity.DirIncarnation
	switch {
	case in.PreStart != nil && in.Started == nil && in.Delete == nil && in.Challenge == "" && len(in.OwnerProof) == 0:
		if !in.PreStart.Valid() || in.PreStart.Allocation != a {
			return ErrGuardedDirLifecycle
		}
		return dirEvent(tx, a.RequestKey, "pre_start", in.PreStart)
	case in.PreStart == nil && in.Started != nil && in.Delete == nil && in.Challenge == "" && len(in.OwnerProof) == 0:
		if !in.Started.Valid() || in.Started.PreStart.Allocation != a ||
			readDirEvent(tx, a.RequestKey, "pre_start", &prior) != nil || in.Started.PreStart != prior {
			return ErrGuardedDirLifecycle
		}
		return dirEvent(tx, a.RequestKey, "started", in.Started)
	case in.PreStart == nil && in.Started == nil && in.Delete != nil:
		if readDirEvent(tx, a.RequestKey, "started", &original) != nil || original.PreStart.Allocation != a {
			return ErrGuardedDirLifecycle
		}
		return recordGuardedDirDelete(tx, a.RequestKey, pin, original, in, now)
	default:
		return ErrGuardedDirLifecycle
	}
}

func recordGuardedDirDelete(tx *sql.Tx, key string, pin GuardedDirRoute, original nativeidentity.DirIncarnation, in GuardedDirLifecycleReport, now time.Time) error {
	if in.PreStart != nil || in.Started != nil || in.Delete == nil || !original.Valid() || original.PreStart.Allocation != pin.Allocation {
		return ErrGuardedDirLifecycle
	}
	owner, _ := pin.keys()
	verified, err := nativeidentity.VerifyDirProcessRetirement(in.OwnerProof, original, nativeidentity.DirRetirementTrust{
		OwnerKey: owner, DeleteClaim: in.Delete.Claim, DeleteID: in.Delete.Operation, Challenge: in.Challenge,
	}, now)
	retained, retainedErr := nativeidentity.VerifyDirRetainedProcess(in.Delete.RetainedProcess, owner, original, in.Delete.Claim, in.Delete.Operation, now)
	if err != nil || retainedErr != nil || verified.TerminalRecord != in.Delete.ProcessRecord ||
		retained.TerminalRecord() != in.Delete.ProcessRecord || !retained.CompletedAt.Equal(verified.CompletedAt) {
		return ErrGuardedDirLifecycle
	}
	return dirEvent(tx, key, "delete", in.Delete)
}

// The immutable linkage excludes dir grants from legacy placement even if a
// writer is restarted without its dir endpoint configuration.
func guardedDirRequestLinked(tx *sql.Tx, request, grant string) (bool, error) {
	var installed bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='guarded_dir_grant_links')").Scan(&installed); err != nil || !installed {
		return false, err
	}
	var linked bool
	err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM guarded_dir_grant_links WHERE request_key=? OR grant_id=?)", request, grant).Scan(&linked)
	return linked, err
}

// ReadActiveGuardedDirDelete permits exact owner-side terminal receipt
// recovery. It never recreates an operation or a hold from a hostname.
func (s *SQLiteStore) ReadActiveGuardedDirDelete(ctx context.Context, pin GuardedDirRoute, generation uint64, ownerLeaf string) (DirRetainedDelete, error) {
	var out DirRetainedDelete
	if s == nil || ctx == nil || !s.ActiveTier1WriterBound() || !pin.Valid() {
		return out, ErrGuardedDirLifecycle
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Generation != generation || !guardedDirRouteMatches(act, pin, ownerLeaf, nil) {
			return ErrGuardedDirLifecycle
		}
		req, err := guardedDirCharge(tx, pin, generation)
		if err != nil {
			return ErrGuardedDirLifecycle
		}
		if readDirEvent(tx, req.Key, "started", &out.Original) != nil || !out.Original.Valid() ||
			out.Original.PreStart.Allocation != pin.Allocation {
			return ErrGuardedDirLifecycle
		}
		return readDirEvent(tx, req.Key, "delete", &out.DirDeleteRecord)
	})
	if err != nil {
		return DirRetainedDelete{}, err
	}
	return out, nil
}

func (s *SQLiteStore) guardedDirPlacementGuard(tx *sql.Tx, pin GuardedDirRoute, lease nativeidentity.DirCustodyLease, sample nativeidentity.DirHeadroomEvidence) func(Allocations, HostBinding, Request, *BrokerGrant) error {
	a := pin.Allocation
	_, key := pin.keys()
	return func(charges Allocations, b HostBinding, r Request, grant *BrokerGrant) error {
		var linkage string
		if grant == nil || tx.QueryRow("SELECT allocation_sha FROM guarded_dir_grant_links WHERE grant_id=? AND request_key=?", grant.ID, a.RequestKey).Scan(&linkage) != nil ||
			linkage != a.Digest() {
			return ErrGuardedDirLifecycle
		}
		now := s.now()
		available, _, ok := sample.Current(a, now)
		if r.Host != a.Host || !guardedDirHostMatches(pin, b) || !ok || !sample.SameCustodyChallenge(lease) || !lease.SignedBy(key) || !lease.PermitsCreate(a, now) ||
			!meetsDirHeadroom(available, pin.FreeFloor, a.AllocatedBytes, charges.Hosts[r.Host].Disk) {
			return ErrGuardedDirLifecycle
		}
		return nil
	}
}
