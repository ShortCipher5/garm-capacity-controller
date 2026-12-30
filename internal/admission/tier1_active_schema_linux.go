//go:build linux

package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const (
	// sqliteTier1ActiveVersion is the explicit versioned active schema for the
	// separately operated Tier 1 production writer service. Ordinary v32
	// OpenRuntimeSQLite / OpenSQLite handles refuse v33 so the gateway cannot
	// open the canonical active Tier 1 ledger for writes.
	sqliteTier1ActiveVersion = 33

	// Tier1ActiveActivationVersion identifies the canonical activation record
	// schema binding writer authority, controller, owner identities, ledger
	// lineage, enrolled scopes, and installed qualification ID.
	Tier1ActiveActivationVersion = "tier1-active-activation/v1"

	tier1ActiveMigrationAudit  = "schema_migrated_v33_tier1_active"
	tier1ActiveActivationAudit = "tier1_active_ledger_activated"
)

var (
	// ErrTier1ActiveMigration refuses invalid, partial, downgraded, or
	// non-active ledgers during explicit v32 -> v33 active migration without
	// changing persisted state.
	ErrTier1ActiveMigration = errors.New("explicit active Tier 1 ledger migration refused; ledger unchanged")
	// ErrTier1NotActivated refuses operations when the active v33 ledger lacks
	// an exact matching activation record or its authority is fenced/inactive.
	ErrTier1NotActivated = errors.New("active Tier 1 activation record missing, mismatched, or fenced")
	// ErrTier1WriterAuthority refuses stale generations, mismatched writer
	// authority identities, or invalid caller roles.
	ErrTier1WriterAuthority = errors.New("active Tier 1 writer authority or generation check failed")
	// ErrTier1OperationConflict refuses reusing an operation ID with a
	// different request digest, role, caller, or operation kind.
	ErrTier1OperationConflict = errors.New("active Tier 1 operation ID reused with conflicting payload")
	// ErrTier1GrantsPaused refuses new grant issuance while operator pause is active.
	ErrTier1GrantsPaused = errors.New("active Tier 1 new grant issuance paused by operator")
	// ErrTier1UnresolvedHandover refuses generation rotation/handover while
	// unresolved writer operations or in-flight mutations remain pending.
	ErrTier1UnresolvedHandover = errors.New("active Tier 1 writer handover refused while unresolved operations remain")
)

const sqliteTier1ActiveReleasesTableSQL = `CREATE TABLE tier1_active_releases (
 handle TEXT PRIMARY KEY NOT NULL REFERENCES offline_stock_create_handles(handle),
 request_key TEXT UNIQUE NOT NULL REFERENCES releases(request_key),
 permit_id TEXT UNIQUE NOT NULL REFERENCES guarded_stock_physical_bindings(permit_id),
 owner_incarnation TEXT NOT NULL CHECK(length(owner_incarnation)=64),
 owner_scope_sha256 TEXT NOT NULL CHECK(length(owner_scope_sha256)=64),
 group_id TEXT NOT NULL,
 writer_generation INTEGER NOT NULL CHECK(writer_generation>=1),
 operation_id TEXT NOT NULL CHECK(length(operation_id)=64),
 proof_digest TEXT NOT NULL CHECK(length(proof_digest)=64),
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=8192),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)
) STRICT`
const sqliteTier1ActiveReleaseImmutableSQL = `CREATE TRIGGER tier1_active_release_immutable
BEFORE UPDATE ON tier1_active_releases
BEGIN SELECT RAISE(ABORT,'tier1 active release is immutable'); END`
const sqliteTier1ActiveReleasePermanentSQL = `CREATE TRIGGER tier1_active_release_permanent
BEFORE DELETE ON tier1_active_releases
BEGIN SELECT RAISE(ABORT,'tier1 active release is permanent'); END`

const sqliteTier1ActiveActivationsTableSQL = `CREATE TABLE tier1_active_activations (
 id INTEGER PRIMARY KEY CHECK(id=1),
 lineage_id TEXT NOT NULL CHECK(length(lineage_id)=64),
 writer_authority_id TEXT NOT NULL CHECK(length(writer_authority_id)=64),
 controller_id TEXT NOT NULL CHECK(length(controller_id)>0 AND length(controller_id)<=128),
 qualification_id TEXT NOT NULL CHECK(length(qualification_id)=64),
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=32768),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)
) STRICT`
const sqliteTier1ActiveActivationRequiresActiveSQL = `CREATE TRIGGER tier1_active_activation_requires_active
BEFORE INSERT ON tier1_active_activations
WHEN NOT EXISTS(SELECT 1 FROM ledger_lineage WHERE id=1 AND runtime_kind='active' AND lineage_id=NEW.lineage_id)
BEGIN SELECT RAISE(ABORT,'active runtime ledger lineage required for activation'); END`
const sqliteTier1ActiveActivationImmutableSQL = `CREATE TRIGGER tier1_active_activation_immutable
BEFORE UPDATE ON tier1_active_activations
BEGIN SELECT RAISE(ABORT,'tier1 active activation is immutable'); END`
const sqliteTier1ActiveActivationPermanentSQL = `CREATE TRIGGER tier1_active_activation_permanent
BEFORE DELETE ON tier1_active_activations
BEGIN SELECT RAISE(ABORT,'tier1 active activation is permanent'); END`

const sqliteTier1WriterAuthorityTableSQL = `CREATE TABLE tier1_writer_authority (
 id INTEGER PRIMARY KEY CHECK(id=1),
 generation INTEGER NOT NULL CHECK(generation>=1 AND generation<=9007199254740991),
 authority_id TEXT NOT NULL CHECK(length(authority_id)=64),
 status TEXT NOT NULL CHECK(status IN ('active','fenced','handover_pending')),
 grants_paused INTEGER NOT NULL CHECK(grants_paused IN (0,1)),
 last_operation_seq INTEGER NOT NULL CHECK(last_operation_seq>=0),
 updated_at TEXT NOT NULL CHECK(length(updated_at)>0)
) STRICT`
const sqliteTier1WriterAuthorityMonotonicSQL = `CREATE TRIGGER tier1_writer_authority_monotonic
BEFORE UPDATE ON tier1_writer_authority
WHEN NEW.id!=OLD.id OR NEW.generation<OLD.generation OR NEW.last_operation_seq<OLD.last_operation_seq
BEGIN SELECT RAISE(ABORT,'writer authority generation is monotonic'); END`
const sqliteTier1WriterAuthorityPermanentSQL = `CREATE TRIGGER tier1_writer_authority_permanent
BEFORE DELETE ON tier1_writer_authority
BEGIN SELECT RAISE(ABORT,'writer authority is permanent'); END`

const sqliteTier1WriterHandoversTableSQL = `CREATE TABLE tier1_writer_handovers (
 next_generation INTEGER PRIMARY KEY CHECK(next_generation>=2 AND next_generation<=9007199254740991),
 request_id TEXT NOT NULL UNIQUE CHECK(length(request_id)=64),
 from_generation INTEGER NOT NULL CHECK(from_generation=next_generation-1),
 from_authority_id TEXT NOT NULL CHECK(length(from_authority_id)=64),
 to_authority_id TEXT NOT NULL CHECK(length(to_authority_id)=64),
 state TEXT NOT NULL CHECK(state IN ('held','committed')),
 created_at TEXT NOT NULL CHECK(length(created_at)>0),
 committed_at TEXT NOT NULL
) STRICT`
const sqliteTier1WriterHandoverOneHoldSQL = `CREATE UNIQUE INDEX tier1_writer_handover_one_hold ON tier1_writer_handovers((1)) WHERE state='held'`
const sqliteTier1WriterHandoverImmutableSQL = `CREATE TRIGGER tier1_writer_handover_immutable
BEFORE UPDATE ON tier1_writer_handovers
WHEN OLD.state!='held' OR NEW.state!='committed' OR NEW.next_generation!=OLD.next_generation OR NEW.request_id!=OLD.request_id OR NEW.from_generation!=OLD.from_generation OR NEW.from_authority_id!=OLD.from_authority_id OR NEW.to_authority_id!=OLD.to_authority_id OR NEW.created_at!=OLD.created_at
BEGIN SELECT RAISE(ABORT,'same held handover required'); END`
const sqliteTier1WriterHandoverPermanentSQL = `CREATE TRIGGER tier1_writer_handover_permanent
BEFORE DELETE ON tier1_writer_handovers
BEGIN SELECT RAISE(ABORT,'writer handover history is permanent'); END`

const sqliteTier1WriterOperationsTableSQL = `CREATE TABLE tier1_writer_operations (
 operation_id TEXT PRIMARY KEY NOT NULL CHECK(length(operation_id)=64),
 generation INTEGER NOT NULL CHECK(generation>=1),
 role TEXT NOT NULL CHECK(role IN ('gateway','allocator','owner','operator')),
 caller_fingerprint TEXT NOT NULL CHECK(length(caller_fingerprint)=64),
 op_kind TEXT NOT NULL CHECK(length(op_kind)>0 AND length(op_kind)<=64),
 request_digest TEXT NOT NULL CHECK(length(request_digest)=64),
 expected_sequence INTEGER NOT NULL CHECK(expected_sequence>=0),
 state TEXT NOT NULL CHECK(state IN ('pending','committed','refused')),
 response_json TEXT NOT NULL,
 response_hash TEXT NOT NULL CHECK(length(response_hash)=64),
 audit_sequence INTEGER,
 created_at TEXT NOT NULL CHECK(length(created_at)>0),
 completed_at TEXT NOT NULL
) STRICT`
const sqliteTier1WriterOperationsImmutableSQL = `CREATE TRIGGER tier1_writer_operations_immutable
BEFORE UPDATE ON tier1_writer_operations
WHEN OLD.operation_id!=NEW.operation_id OR OLD.generation!=NEW.generation OR OLD.role!=NEW.role OR OLD.caller_fingerprint!=NEW.caller_fingerprint OR OLD.op_kind!=NEW.op_kind OR OLD.request_digest!=NEW.request_digest OR OLD.expected_sequence!=NEW.expected_sequence OR OLD.state!='pending' OR NEW.state='pending'
BEGIN SELECT RAISE(ABORT,'writer operation outcome is immutable'); END`
const sqliteTier1WriterOperationsPermanentSQL = `CREATE TRIGGER tier1_writer_operations_permanent
BEFORE DELETE ON tier1_writer_operations
BEGIN SELECT RAISE(ABORT,'writer operation history is permanent'); END`

var sqliteTier1ActiveOnlyObjects = []struct {
	kind, name, table, sql string
}{
	{"table", "tier1_active_releases", "tier1_active_releases", sqliteTier1ActiveReleasesTableSQL},
	{"trigger", "tier1_active_release_immutable", "tier1_active_releases", sqliteTier1ActiveReleaseImmutableSQL},
	{"trigger", "tier1_active_release_permanent", "tier1_active_releases", sqliteTier1ActiveReleasePermanentSQL},
	{"table", "tier1_active_activations", "tier1_active_activations", sqliteTier1ActiveActivationsTableSQL},
	{"trigger", "tier1_active_activation_requires_active", "tier1_active_activations", sqliteTier1ActiveActivationRequiresActiveSQL},
	{"trigger", "tier1_active_activation_immutable", "tier1_active_activations", sqliteTier1ActiveActivationImmutableSQL},
	{"trigger", "tier1_active_activation_permanent", "tier1_active_activations", sqliteTier1ActiveActivationPermanentSQL},
	{"table", "tier1_writer_authority", "tier1_writer_authority", sqliteTier1WriterAuthorityTableSQL},
	{"trigger", "tier1_writer_authority_monotonic", "tier1_writer_authority", sqliteTier1WriterAuthorityMonotonicSQL},
	{"trigger", "tier1_writer_authority_permanent", "tier1_writer_authority", sqliteTier1WriterAuthorityPermanentSQL},
	{"table", "tier1_writer_handovers", "tier1_writer_handovers", sqliteTier1WriterHandoversTableSQL},
	{"index", "tier1_writer_handover_one_hold", "tier1_writer_handovers", sqliteTier1WriterHandoverOneHoldSQL},
	{"trigger", "tier1_writer_handover_immutable", "tier1_writer_handovers", sqliteTier1WriterHandoverImmutableSQL},
	{"trigger", "tier1_writer_handover_permanent", "tier1_writer_handovers", sqliteTier1WriterHandoverPermanentSQL},
	{"table", "tier1_writer_operations", "tier1_writer_operations", sqliteTier1WriterOperationsTableSQL},
	{"trigger", "tier1_writer_operations_immutable", "tier1_writer_operations", sqliteTier1WriterOperationsImmutableSQL},
	{"trigger", "tier1_writer_operations_permanent", "tier1_writer_operations", sqliteTier1WriterOperationsPermanentSQL},
}

const sqliteTier1ActiveOnlySchema = sqliteTier1ActiveReleasesTableSQL + ";\n" +
	sqliteTier1ActiveReleaseImmutableSQL + ";\n" +
	sqliteTier1ActiveReleasePermanentSQL + ";\n" +
	sqliteTier1ActiveActivationsTableSQL + ";\n" +
	sqliteTier1ActiveActivationRequiresActiveSQL + ";\n" +
	sqliteTier1ActiveActivationImmutableSQL + ";\n" +
	sqliteTier1ActiveActivationPermanentSQL + ";\n" +
	sqliteTier1WriterAuthorityTableSQL + ";\n" +
	sqliteTier1WriterAuthorityMonotonicSQL + ";\n" +
	sqliteTier1WriterAuthorityPermanentSQL + ";\n" +
	sqliteTier1WriterHandoversTableSQL + ";\n" +
	sqliteTier1WriterHandoverOneHoldSQL + ";\n" +
	sqliteTier1WriterHandoverImmutableSQL + ";\n" +
	sqliteTier1WriterHandoverPermanentSQL + ";\n" +
	sqliteTier1WriterOperationsTableSQL + ";\n" +
	sqliteTier1WriterOperationsImmutableSQL + ";\n" +
	sqliteTier1WriterOperationsPermanentSQL

// Tier1OwnerIdentityPin binds one enrolled native domain on one host inside
// the active Tier 1 activation record.
type Tier1OwnerIdentityPin struct {
	PoolID                string `json:"pool_id,omitempty"`
	Host                  string `json:"host"`
	DomainBindingSequence int64  `json:"domain_binding_sequence"`
	DomainID              string `json:"domain_id"`
	PolicyDigest          string `json:"policy_digest"`
	OwnerClientLeaf       string `json:"owner_client_leaf"`
	OwnerServerLeaf       string `json:"owner_server_leaf"`
}

// Tier1ScopePin binds one fixed preconfigured pool, repository, host, shared
// group, and stock provider leaf authority inside the active activation record.
type Tier1ScopePin struct {
	GroupID      string                 `json:"group_id"`
	RepositoryID string                 `json:"repository_id"`
	PoolID       string                 `json:"pool_id"`
	Host         string                 `json:"host"`
	Authority    StockProviderAuthority `json:"authority"`
	// An omitted backend preserves the original ZFS activation encoding.
	StorageBackend string `json:"storage_backend,omitempty"`
}

// GuardsDirPool reports the backend sealed in the canonical activation.
func (a Tier1ActivationSpec) GuardsDirPool(pool string) bool {
	if a.IsPoolDetached(pool) {
		return false
	}
	if slices.ContainsFunc(a.BirthScopes, func(b Tier1BirthScope) bool { return b.Scope.PoolID == pool }) {
		return true
	}
	return slices.ContainsFunc(a.Scopes, func(scope Tier1ScopePin) bool {
		return scope.PoolID == pool && scope.StorageBackend == nativeidentity.DirStorageBackend
	})
}

// Tier1ActivationSpec is the explicit opt-in activation document binding the
// separately operated writer authority, controller, role-separated mTLS client
// identities, native owners, ledger lineage, host/pool/repo scopes, and
// installed qualification ID. Missing or mismatched inputs remain blocked.
type Tier1ActivationSpec struct {
	// DirPreparationKeys pins the Ed25519 host receipt key by commissioned pool.
	DirPreparationKeys map[string]string `json:"dir_preparation_keys,omitempty"`
	// ConcurrentDirPools opts a new, independently commissioned fleet into
	// one live allocation per pool. Legacy owner domains are host-wide.
	ConcurrentDirPools  bool                      `json:"concurrent_dir_pools,omitempty"`
	PreparedStockRoutes []StockRouteActivationPin `json:"prepared_stock_routes,omitempty"`
	Version             string                    `json:"version"`
	LineageID           string                    `json:"lineage_id"`
	WriterAuthorityID   string                    `json:"writer_authority_id"`
	ControllerID        string                    `json:"controller_id"`
	GatewayClientLeaf   string                    `json:"gateway_client_leaf"`
	AllocatorClientLeaf string                    `json:"allocator_client_leaf"`
	OperatorClientLeaf  string                    `json:"operator_client_leaf"`
	Owners              []Tier1OwnerIdentityPin   `json:"owners"`
	Scopes              []Tier1ScopePin           `json:"scopes"`
	BirthScopes         []Tier1BirthScope         `json:"birth_scopes,omitempty"`
	QualificationID     string                    `json:"qualification_id"`
	// Detached records post-activation scope withdrawals. It is derived from
	// the append-only expansion log and never serialized into the immutable
	// initial activation document.
	Detached      []FleetScopeIdentity `json:"-"`
	detachedPools map[string]bool      `json:"-"`
}

// IsPoolDetached reports whether an enrolled scope was safely withdrawn by a
// later operator detachment. Historical rows and charges remain readable.
func (a Tier1ActivationSpec) IsPoolDetached(pool string) bool {
	return a.detachedPools[pool]
}

// Tier1ActivationRecord is the persisted immutable activation record.
type Tier1ActivationRecord struct {
	Spec           Tier1ActivationSpec `json:"spec"`
	PayloadHash    string              `json:"payload_hash"`
	RecordSequence int64               `json:"record_sequence"`
}

// Tier1WriterAuthorityState summarizes the persisted writer authority row.
type Tier1WriterAuthorityState struct {
	Generation       uint64    `json:"generation"`
	AuthorityID      string    `json:"authority_id"`
	Status           string    `json:"status"`
	GrantsPaused     bool      `json:"grants_paused"`
	LastOperationSeq int64     `json:"last_operation_seq"`
	UpdatedAt        time.Time `json:"updated_at"`
}

func nonZeroDigest(s string) bool {
	return bindingFingerprint(s) && s != strings.Repeat("0", 64)
}

func canonicalTier1ActivationPayload(spec Tier1ActivationSpec) (string, string, error) {
	raw, err := json.Marshal(spec)
	if err != nil || len(raw) == 0 || len(raw) > 32768 {
		return "", "", ErrTier1NotActivated
	}
	return string(raw), evidenceDigest([]byte("tier1-active-activation/v1\x00" + spec.LineageID + "\x00" + string(raw))), nil
}

// ValidateTier1ActivationSpec enforces strict role separation, non-zero
// cryptographic bindings, and non-empty owner/scope sets.
func ValidateTier1ActivationSpec(spec Tier1ActivationSpec) error {
	keys := map[string]bool{}
	for pool, key := range spec.DirPreparationKeys {
		if !spec.CanPrepareDirPool(pool) || keys[key] {
			return ErrTier1NotActivated
		}
		keys[key] = true
	}
	if spec.Version != Tier1ActiveActivationVersion ||
		!nonZeroDigest(spec.LineageID) ||
		!nonZeroDigest(spec.WriterAuthorityID) ||
		!bindingName(spec.ControllerID) ||
		!nonZeroDigest(spec.GatewayClientLeaf) ||
		!nonZeroDigest(spec.AllocatorClientLeaf) ||
		!nonZeroDigest(spec.OperatorClientLeaf) ||
		!nonZeroDigest(spec.QualificationID) ||
		len(spec.Owners)+len(spec.BirthScopes) == 0 || len(spec.Owners) > 64 ||
		len(spec.Scopes)+len(spec.BirthScopes) == 0 || len(spec.Scopes)+len(spec.BirthScopes) > 128 {
		return ErrTier1NotActivated
	}
	roleKeys := map[string]string{
		spec.WriterAuthorityID:   "writer",
		spec.GatewayClientLeaf:   "gateway",
		spec.AllocatorClientLeaf: "allocator",
		spec.OperatorClientLeaf:  "operator",
	}
	if len(roleKeys) != 4 {
		return ErrTier1NotActivated
	}
	ownersByHost := make(map[string]Tier1OwnerIdentityPin, len(spec.Owners))
	for _, owner := range spec.Owners {
		if owner.PoolID != "" || !bindingName(owner.Host) || owner.DomainBindingSequence <= 0 ||
			!nonZeroDigest(owner.DomainID) || !nonZeroDigest(owner.PolicyDigest) ||
			!nonZeroDigest(owner.OwnerClientLeaf) || !nonZeroDigest(owner.OwnerServerLeaf) ||
			owner.OwnerClientLeaf == owner.OwnerServerLeaf {
			return ErrTier1NotActivated
		}
		if _, dup := ownersByHost[owner.Host]; dup {
			return ErrTier1NotActivated
		}
		if _, collision := roleKeys[owner.OwnerClientLeaf]; collision {
			return ErrTier1NotActivated
		}
		if _, collision := roleKeys[owner.OwnerServerLeaf]; collision {
			return ErrTier1NotActivated
		}
		ownersByHost[owner.Host] = owner
	}
	seenPools := make(map[string]bool, len(spec.Scopes))
	seenStockClients := make(map[string]bool, len(spec.Scopes))
	for _, sc := range spec.Scopes {
		if !bindingName(sc.GroupID) || !bindingName(sc.RepositoryID) || !bindingName(sc.PoolID) || !bindingName(sc.Host) ||
			sc.Authority.Controller != spec.ControllerID || sc.Authority.PoolID != sc.PoolID ||
			!bindingName(sc.Authority.ProviderName) || !nonZeroDigest(sc.Authority.ClientFingerprint) ||
			sc.StorageBackend != "" && sc.StorageBackend != nativeidentity.DirStorageBackend {
			return ErrTier1NotActivated
		}
		if _, hostOK := ownersByHost[sc.Host]; !hostOK {
			return ErrTier1NotActivated
		}
		if seenPools[sc.PoolID] || seenStockClients[sc.Authority.ClientFingerprint] {
			return ErrTier1NotActivated
		}
		if _, collision := roleKeys[sc.Authority.ClientFingerprint]; collision {
			return ErrTier1NotActivated
		}
		seenPools[sc.PoolID] = true
		seenStockClients[sc.Authority.ClientFingerprint] = true
	}
	if spec.ConcurrentDirPools && (len(spec.BirthScopes) == 0 || len(spec.Owners) != 0 || len(spec.Scopes) != 0) {
		return ErrTier1NotActivated
	}
	return validateBirthRoles(spec, roleKeys, seenPools, seenStockClients)
}

func preparedActiveTier1Schema(tx *sql.Tx) bool {
	var kind string
	if err := tx.QueryRow("SELECT runtime_kind FROM ledger_lineage WHERE id=1").Scan(&kind); err != nil || kind != "active" {
		return false
	}
	if !guardedTier1CatalogExact(tx) {
		return false
	}
	expected := map[string]int{}
	for _, obj := range sqliteTier1ActiveOnlyObjects {
		expected[obj.table]++
		var got string
		if err := tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE type=? AND name=? AND tbl_name=?", obj.kind, obj.name, obj.table).Scan(&got); err != nil || got != obj.sql {
			return false
		}
	}
	lock, _, lockErr := readGatewaySuccessorExclusionTx(tx)
	if lockErr != nil {
		return false
	}
	if lock != nil {
		expected["tier1_writer_authority"]++
	}
	if !checkRenewalCatalog(tx, expected) {
		return false
	}
	for table, want := range expected {
		var objects int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM main.sqlite_schema
WHERE tbl_name=? AND (type!='index' OR sql IS NOT NULL)`, table).Scan(&objects); err != nil || objects != want {
			return false
		}
	}
	return true
}

func (s *SQLiteStore) permitsGuardedTier1Store() bool {
	if s == nil {
		return false
	}
	if s.ActiveTier1WriterBound() {
		return true
	}
	return !s.RuntimeLineageBound()
}

func (s *SQLiteStore) preparedStockDispatchForStore(tx *sql.Tx) bool {
	if s != nil && s.ActiveTier1WriterBound() {
		return preparedActiveTier1Schema(tx)
	}
	return preparedOfflineStockDispatch(tx)
}

func (s *SQLiteStore) preparedGuardedTier1ForStore(tx *sql.Tx) bool {
	if s != nil && s.ActiveTier1WriterBound() {
		return preparedActiveTier1Schema(tx)
	}
	return preparedGuardedStockTier1(tx)
}

func tier1ActiveMigrationPreflight(path, expectedLineage string) (int, error) {
	location := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&immutable=1&_query_only=true"}
	db, err := sql.Open("sqlite3", location.String())
	if err != nil {
		return 0, ErrTier1ActiveMigration
	}
	defer db.Close()
	var version, application int
	if db.QueryRow("PRAGMA user_version").Scan(&version) != nil ||
		db.QueryRow("PRAGMA application_id").Scan(&application) != nil ||
		application != 0x47434331 ||
		(version != sqliteCurrentVersion && version != sqliteTier1ActiveVersion) {
		return 0, ErrTier1ActiveMigration
	}
	if err := sqliteRuntimeIdentity(db.QueryRow, expectedLineage); err != nil {
		return 0, ErrTier1ActiveMigration
	}
	return version, nil
}

type tier1PreservedTableDigest struct {
	count  int64
	digest string
}

var tier1PreservedTables = []string{
	"ledger_lineage",
	"metadata",
	"reservations",
	"inventory",
	"releases",
	"execution_plans",
	"dispatches",
	"cancellations",
	"broker_policy",
	"broker_group_policy",
	"broker_pool_profiles",
	"broker_grant_batches",
	"broker_grants",
	"host_bindings",
	"native_domain_bindings",
	"native_executions",
	"native_execution_consumptions",
	"native_operation_intents",
	"native_operation_receipts",
	"native_operation_quotas",
	"native_bootstrap_bindings",
	"native_bootstrap_intents",
	"native_bootstrap_receipts",
	"native_runner_bindings",
	"native_job_observations",
	"native_root_fences",
	"native_retirement_intents",
	"native_retirement_claims",
	"native_retirement_receipts",
	"profiles",
	"stock_provider_origins",
}

func snapshotPreservedTables(tx *sql.Tx) (map[string]tier1PreservedTableDigest, error) {
	tables := slices.Clone(tier1PreservedTables)
	if exists, err := stockRouteCatalog(tx, false); err != nil {
		return nil, err
	} else if exists {
		tables = append(tables, "stock_prepared_routes", "stock_prepared_activations", "stock_repository_dormant_links", "stock_repository_policy_links")
	}
	if exists, err := stockRouteCatalogFor(tx, false, true); err != nil {
		return nil, err
	} else if exists {
		tables = append(tables, "stock_scoped_prepared_routes", "stock_scoped_prepared_activations")
	}
	if exists, err := stockPoolHolds(tx, false); err != nil {
		return nil, err
	} else if exists {
		tables = append(tables, "stock_pool_holds", "stock_pool_hold_outcomes")
	}
	out := make(map[string]tier1PreservedTableDigest, len(tables))
	for _, table := range tables {
		rows, err := tx.Query("SELECT * FROM " + table + " ORDER BY rowid")
		if err != nil {
			return nil, fmt.Errorf("%w: preserved table %s unavailable", ErrTier1ActiveMigration, table)
		}
		cols, err := rows.Columns()
		if err != nil {
			rows.Close()
			return nil, ErrTier1ActiveMigration
		}
		h := sha256.New()
		var count int64
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				rows.Close()
				return nil, ErrTier1ActiveMigration
			}
			count++
			for _, v := range vals {
				fmt.Fprintf(h, "%T:%v\x00", v, v)
			}
			h.Write([]byte{'\n'})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, ErrTier1ActiveMigration
		}
		rows.Close()
		out[table] = tier1PreservedTableDigest{count: count, digest: hex.EncodeToString(h.Sum(nil))}
	}
	return out, nil
}

func checkForeignKeysClean(tx *sql.Tx) error {
	rows, err := tx.Query("PRAGMA foreign_key_check")
	if err != nil {
		return ErrTier1ActiveMigration
	}
	defer rows.Close()
	if rows.Next() {
		return ErrTier1ActiveMigration
	}
	return rows.Err()
}

// MigrateActiveTier1SQLite performs an explicit, transactional, versioned
// v32 -> v33 schema upgrade on an existing active runtime ledger (never an
// offline, archive, or restored file). Runtime lineage kind ('active') and
// lineage_id remain immutable; all existing balances, policies, profiles,
// charges, tombstones, and unresolved operations must survive unchanged or the
// entire transaction rolls back without altering state.
func MigrateActiveTier1SQLite(ctx context.Context, path, identityPath string) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrTier1ActiveMigration
	}
	if _, err := sqliteRuntimePrivatePath(identityPath, true); err != nil {
		return ErrTier1ActiveMigration
	}
	rawID, err := securefiles.Read(identityPath, 65)
	if err != nil {
		return ErrTier1ActiveMigration
	}
	lineageID := strings.TrimSuffix(string(rawID), "\n")
	if !nonZeroDigest(lineageID) {
		return ErrTier1ActiveMigration
	}
	absolute, err := sqliteRuntimePrivatePath(path, true)
	if err != nil {
		return ErrTier1ActiveMigration
	}
	initialInfo, err := os.Lstat(absolute)
	if err != nil || !initialInfo.Mode().IsRegular() || initialInfo.Mode().Perm()&0077 != 0 {
		return ErrTier1ActiveMigration
	}
	if _, err := tier1ActiveMigrationPreflight(absolute, lineageID); err != nil {
		return err
	}

	location := url.URL{Scheme: "file", Path: absolute}
	query := url.Values{
		"mode": {"rw"}, "_busy_timeout": {"5000"}, "_foreign_keys": {"on"},
		"_journal_mode": {"WAL"}, "_synchronous": {"FULL"}, "_txlock": {"immediate"},
	}
	location.RawQuery = query.Encode()
	db, err := sql.Open("sqlite3", location.String())
	if err != nil {
		return ErrTier1ActiveMigration
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer db.Close()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return ErrTier1ActiveMigration
	}
	defer tx.Rollback()

	curInfo, err := os.Lstat(absolute)
	if err != nil || !os.SameFile(initialInfo, curInfo) {
		return ErrTier1ActiveMigration
	}
	var version, syncMode, foreignKeys, application int
	var journal string
	for pragma, target := range map[string]any{
		"PRAGMA user_version": &version, "PRAGMA application_id": &application,
		"PRAGMA synchronous": &syncMode, "PRAGMA foreign_keys": &foreignKeys,
		"PRAGMA journal_mode": &journal,
	} {
		if err := tx.QueryRowContext(ctx, pragma).Scan(target); err != nil {
			return ErrTier1ActiveMigration
		}
	}
	if journal != "wal" || syncMode != 2 || foreignKeys != 1 || application != 0x47434331 {
		return ErrTier1ActiveMigration
	}
	if err := sqliteRuntimeIdentity(tx.QueryRow, lineageID); err != nil {
		return ErrTier1ActiveMigration
	}

	if version == sqliteTier1ActiveVersion {
		if !preparedActiveTier1Schema(tx) || checkForeignKeysClean(tx) != nil {
			return ErrTier1ActiveMigration
		}
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			return ErrTier1ActiveMigration
		}
		return nil
	}
	if version != sqliteCurrentVersion {
		return ErrTier1ActiveMigration
	}

	// Refuse any partial or drifted Tier 1 / handle objects already present on v32.
	var stray int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.sqlite_schema WHERE tbl_name IN (
 'offline_stock_create_handles','offline_native_identities','offline_stock_identity_receipts',
 'guarded_native_owner_epochs','guarded_stock_create_intents','guarded_stock_physical_bindings',
 'tier1_active_releases','tier1_active_activations','tier1_writer_authority',
 'tier1_writer_handovers','tier1_writer_operations')`).Scan(&stray); err != nil || stray != 0 {
		return ErrTier1ActiveMigration
	}
	if err := checkForeignKeysClean(tx); err != nil {
		return err
	}
	if _, err := sqliteBrokerPolicy(tx); err != nil {
		return ErrTier1ActiveMigration
	}
	if _, _, _, _, err := sqliteMetadata(tx); err != nil {
		return ErrTier1ActiveMigration
	}
	before, err := snapshotPreservedTables(tx)
	if err != nil {
		return err
	}

	ddl := sqliteOfflineStockCreateHandleSchema + ";\n" +
		sqliteGuardedTier1Schema + ";\n" +
		sqliteTier1ActiveOnlySchema + ";\n" +
		fmt.Sprintf("PRAGMA user_version=%d;", sqliteTier1ActiveVersion)
	if _, err := tx.ExecContext(ctx, ddl); err != nil {
		return ErrTier1ActiveMigration
	}
	if err := sqliteAudit(tx, tier1ActiveMigrationAudit, lineageID, time.Now().UTC()); err != nil {
		return ErrTier1ActiveMigration
	}
	if !preparedActiveTier1Schema(tx) || checkForeignKeysClean(tx) != nil {
		return ErrTier1ActiveMigration
	}
	if err := sqliteRuntimeIdentity(tx.QueryRow, lineageID); err != nil {
		return ErrTier1ActiveMigration
	}
	after, err := snapshotPreservedTables(tx)
	if err != nil {
		return err
	}
	for table, pre := range before {
		if post := after[table]; post != pre {
			return ErrTier1ActiveMigration
		}
	}
	if err := tx.Commit(); err != nil {
		return ErrTier1ActiveMigration
	}

	// Checkpoint into the main database file so immutable read-only preflights
	// immediately observe PRAGMA user_version=33 without requiring WAL replay.
	var mode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode=DELETE").Scan(&mode); err != nil || mode != "delete" {
		return ErrTier1ActiveMigration
	}
	return db.Close()
}

// InitializeActiveTier1SQLite creates a brand-new active runtime ledger and
// explicitly migrates it to v33 in one operator workflow. Refuses any existing
// database, identity file, or sidecar.
func InitializeActiveTier1SQLite(ctx context.Context, path, identityPath string, initial Config) error {
	if err := InitializeSQLite(path, identityPath, initial); err != nil {
		return err
	}
	return MigrateActiveTier1SQLite(ctx, path, identityPath)
}

func openActiveTier1SQLiteInternal(ctx context.Context, path, identityPath, expectedAuthorityID string, requireActivated bool) (*SQLiteStore, error) {
	return renewalRecords(securefiles.ReadRootPublicRecord).openActive(ctx, path, identityPath, expectedAuthorityID, requireActivated)
}

func (records renewalRecords) openActive(ctx context.Context, path, identityPath, expectedAuthorityID string, requireActivated bool) (*SQLiteStore, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrTier1NotActivated
	}
	if requireActivated && !nonZeroDigest(expectedAuthorityID) {
		return nil, ErrTier1WriterAuthority
	}
	if _, err := sqliteRuntimePrivatePath(identityPath, true); err != nil {
		return nil, ErrRuntimeLineage
	}
	rawID, err := securefiles.Read(identityPath, 65)
	if err != nil {
		return nil, ErrRuntimeLineage
	}
	lineageID := strings.TrimSuffix(string(rawID), "\n")
	if !nonZeroDigest(lineageID) {
		return nil, ErrRuntimeLineage
	}
	absolute, err := sqliteRuntimePrivatePath(path, true)
	if err != nil {
		return nil, ErrRuntimeLineage
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, ErrRuntimeLineage
	}

	// Read-only immutable preflight strictly requires v33 + active lineage.
	location := url.URL{Scheme: "file", Path: absolute, RawQuery: "mode=ro&immutable=1&_query_only=true"}
	preDB, err := sql.Open("sqlite3", location.String())
	if err != nil {
		return nil, ErrRuntimeLineage
	}
	var preVer, preApp int
	preErr := preDB.QueryRowContext(ctx, "PRAGMA user_version").Scan(&preVer)
	if preErr == nil {
		preErr = preDB.QueryRowContext(ctx, "PRAGMA application_id").Scan(&preApp)
	}
	if preErr == nil {
		preErr = sqliteRuntimeIdentity(preDB.QueryRow, lineageID)
	}
	preDB.Close()
	if preErr != nil || preApp != 0x47434331 || preVer != sqliteTier1ActiveVersion {
		return nil, ErrRuntimeLineage
	}

	rwLoc := url.URL{Scheme: "file", Path: absolute}
	query := url.Values{
		"mode": {"rw"}, "_busy_timeout": {"5000"}, "_foreign_keys": {"on"},
		"_journal_mode": {"WAL"}, "_synchronous": {"FULL"}, "_txlock": {"immediate"},
	}
	rwLoc.RawQuery = query.Encode()
	db, err := sql.Open("sqlite3", rwLoc.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &SQLiteStore{
		db:                db,
		now:               time.Now,
		path:              absolute,
		runtimeID:         lineageID,
		runtimeFile:       info,
		expectedVersion:   sqliteTier1ActiveVersion,
		activeTier1Writer: true,
		writerAuthorityID: expectedAuthorityID,
	}
	err = s.gatewayExclusionTransaction(ctx, func(tx *sql.Tx) error {
		var version, syncMode, foreignKeys, application int
		var journal string
		for pragma, target := range map[string]any{
			"PRAGMA user_version": &version, "PRAGMA application_id": &application,
			"PRAGMA synchronous": &syncMode, "PRAGMA foreign_keys": &foreignKeys,
			"PRAGMA journal_mode": &journal,
		} {
			if err := tx.QueryRowContext(ctx, pragma).Scan(target); err != nil {
				return err
			}
		}
		if journal != "wal" || syncMode != 2 || foreignKeys != 1 || application != 0x47434331 || version != sqliteTier1ActiveVersion {
			return ErrRuntimeLineage
		}
		if !preparedActiveTier1Schema(tx) {
			return ErrTier1ActiveMigration
		}
		if _, err := sqliteBrokerPolicy(tx); err != nil {
			return err
		}
		if _, _, _, _, err := sqliteMetadata(tx); err != nil {
			return err
		}
		if requireActivated {
			if err := records.checkFloor(tx, lineageID, true); err != nil {
				return err
			}
			if _, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, false); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	s.initialized = true
	return s, nil
}

// OpenActiveTier1UnactivatedSQLite opens a migrated v33 active ledger before
// activation (for enrolling domains/profiles/policies and writing the separate
// activation record). It never authorizes broker grants or guarded execution
// until ActivateTier1ActiveLedger commits a matching activation record.
func OpenActiveTier1UnactivatedSQLite(ctx context.Context, path, identityPath string) (*SQLiteStore, error) {
	return openActiveTier1SQLiteInternal(ctx, path, identityPath, "", false)
}

// OpenActiveTier1WriterSQLite opens the canonical v33 active ledger for the
// separately operated Tier 1 writer service, verifying lineage, exact v33
// catalog, activation record, and writer authority identity.
func OpenActiveTier1WriterSQLite(ctx context.Context, path, identityPath, expectedAuthorityID string) (*SQLiteStore, error) {
	return openActiveTier1SQLiteInternal(ctx, path, identityPath, expectedAuthorityID, true)
}

// ActivateTier1ActiveLedger writes the separate immutable activation record on
// an already-migrated v33 active runtime ledger inside one BEGIN IMMEDIATE
// transaction, cross-checking every owner identity against native_domain_bindings
// and every scope against broker_pool_profiles, broker_policy, broker_group_policy,
// and ledger metadata. Missing or mismatched inputs leave the ledger blocked.
func ActivateTier1ActiveLedger(ctx context.Context, path, identityPath string, spec Tier1ActivationSpec) (Tier1ActivationRecord, error) {
	if err := ValidateTier1ActivationSpec(spec); err != nil {
		return Tier1ActivationRecord{}, err
	}
	store, err := OpenActiveTier1UnactivatedSQLite(ctx, path, identityPath)
	if err != nil {
		return Tier1ActivationRecord{}, err
	}
	defer store.Close()

	if spec.LineageID != store.runtimeID {
		return Tier1ActivationRecord{}, ErrTier1NotActivated
	}
	rawPayload, payloadHash, err := canonicalTier1ActivationPayload(spec)
	if err != nil {
		return Tier1ActivationRecord{}, err
	}

	var out Tier1ActivationRecord
	err = store.transaction(ctx, func(tx *sql.Tx) error {
		if !preparedActiveTier1Schema(tx) {
			return ErrTier1NotActivated
		}
		// Check whether an activation record already exists.
		var existingPayload, existingHash string
		var existingSeq int64
		scanErr := tx.QueryRow("SELECT payload,payload_hash,record_sequence FROM tier1_active_activations WHERE id=1").Scan(&existingPayload, &existingHash, &existingSeq)
		if scanErr == nil {
			if existingPayload == rawPayload && existingHash == payloadHash {
				out = Tier1ActivationRecord{Spec: spec, PayloadHash: existingHash, RecordSequence: existingSeq}
				return nil
			}
			return ErrTier1NotActivated
		}
		if !errors.Is(scanErr, sql.ErrNoRows) {
			return scanErr
		}

		// Cross-check every configured owner against actual enrolled native_domain_bindings.
		config, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return ErrTier1NotActivated
		}
		hostBindings, err := sqliteHostBindings(tx, config)
		if err != nil {
			return ErrTier1NotActivated
		}
		for _, owner := range spec.Owners {
			if _, ok := config.Hosts[owner.Host]; !ok {
				return ErrTier1NotActivated
			}
			hb, ok := hostBindings[owner.Host]
			if !ok {
				return ErrTier1NotActivated
			}
			dom, err := nativeDomainRecord(tx, owner.DomainBindingSequence)
			if err != nil ||
				dom.Spec.Controller != spec.ControllerID ||
				dom.Spec.Host != owner.Host ||
				dom.Spec.HostBindingSequence != hb.Sequence ||
				dom.Spec.DomainID != owner.DomainID ||
				dom.Spec.PolicyDigest != owner.PolicyDigest ||
				dom.Spec.OwnerClientLeaf != owner.OwnerClientLeaf ||
				dom.Spec.OwnerServerLeaf != owner.OwnerServerLeaf {
				return ErrTier1NotActivated
			}
		}

		// Cross-check every fixed-pool scope against actual enrolled pool profiles,
		// broker policy, and shared group policy.
		profiles, err := sqliteBrokerPoolProfiles(tx)
		if err != nil {
			return ErrTier1NotActivated
		}
		policy, err := sqliteBrokerPolicy(tx)
		if err != nil || policy.Revision <= 0 {
			return ErrTier1NotActivated
		}
		groupsByID := make(map[string]ServerGroup, len(policy.Groups))
		for _, g := range policy.Groups {
			groupsByID[g.ID] = g
		}
		repoPools := make(map[string]map[string]bool, len(policy.Repositories))
		for _, r := range policy.Repositories {
			set := make(map[string]bool, len(r.Pools))
			for _, p := range r.Pools {
				set[p.ID] = true
			}
			repoPools[r.ID] = set
		}
		for _, sc := range spec.Scopes {
			poolCfg, ok := config.Pools[sc.PoolID]
			if !ok || !slices.Contains(poolCfg.Hosts, sc.Host) {
				return ErrTier1NotActivated
			}
			isDirDaemon := hostBindings[sc.Host].ServerVersion == nativeidentity.DirIncusVersion
			if isDirDaemon != (sc.StorageBackend == nativeidentity.DirStorageBackend) {
				return ErrTier1NotActivated
			}
			prof, ok := profiles[sc.PoolID]
			if !ok || prof.Authority != sc.Authority || prof.Repository != sc.RepositoryID {
				return ErrTier1NotActivated
			}
			if !repoPools[sc.RepositoryID][sc.PoolID] {
				return ErrTier1NotActivated
			}
			grp, ok := groupsByID[sc.GroupID]
			if !ok || grp.ParentID != "" || !slices.Contains(grp.Hosts, sc.Host) || !grp.includesPool(sc.RepositoryID, sc.PoolID) {
				return ErrTier1NotActivated
			}
		}

		for _, birth := range spec.BirthScopes {
			sc := birth.Scope
			grp, ok := groupsByID[sc.GroupID]
			if !ok || grp.ParentID != "" || !slices.Contains(grp.Hosts, sc.Host) || !grp.includesPool(sc.RepositoryID, sc.PoolID) ||
				!repoPools[sc.RepositoryID][sc.PoolID] || !slices.Contains(config.Pools[sc.PoolID].Hosts, sc.Host) ||
				hostBindings[sc.Host].Sequence != 0 || profiles[sc.PoolID].Sequence != 0 || verifyPreparedBirth(tx, spec.LineageID, birth) != nil {
				return ErrTier1NotActivated
			}
		}
		if len(spec.DirPreparationKeys) > 0 {
			if _, err := prepCatalog.check(tx, true); err != nil {
				return err
			}
		}
		now := store.now().UTC()
		if err := sqliteAudit(tx, tier1ActiveActivationAudit, spec.QualificationID, now); err != nil {
			return err
		}
		var seq int64
		if err := tx.QueryRow("SELECT max(sequence) FROM audit").Scan(&seq); err != nil {
			return err
		}
		if _, err := tx.Exec(
			`INSERT INTO tier1_active_activations(id,lineage_id,writer_authority_id,controller_id,qualification_id,payload,payload_hash,record_sequence)
 VALUES(1,?,?,?,?,?,?,?)`,
			spec.LineageID, spec.WriterAuthorityID, spec.ControllerID, spec.QualificationID, rawPayload, payloadHash, seq,
		); err != nil {
			return err
		}
		if _, err := tx.Exec(
			`INSERT INTO tier1_writer_authority(id,generation,authority_id,status,grants_paused,last_operation_seq,updated_at)
 VALUES(1,1,?,'active',0,?,?)`,
			spec.WriterAuthorityID, seq, now.Format(time.RFC3339Nano),
		); err != nil {
			return err
		}
		if err := releasePreparedStockRoutes(tx, spec, seq); err != nil {
			return err
		}
		out = Tier1ActivationRecord{Spec: spec, PayloadHash: payloadHash, RecordSequence: seq}
		return nil
	})
	if err != nil {
		return Tier1ActivationRecord{}, err
	}
	return out, nil
}

func (s *SQLiteStore) loadActiveTier1ActivationAndAuthorityTx(tx *sql.Tx, requireActiveStatus bool) (Tier1ActivationRecord, Tier1WriterAuthorityState, error) {
	if !s.ActiveTier1WriterBound() || !preparedActiveTier1Schema(tx) {
		return Tier1ActivationRecord{}, Tier1WriterAuthorityState{}, ErrTier1NotActivated
	}
	var lineageID, writerAuthID, controllerID, qualID, rawPayload, payloadHash string
	var seq int64
	if err := tx.QueryRow(`SELECT lineage_id,writer_authority_id,controller_id,qualification_id,payload,payload_hash,record_sequence
 FROM tier1_active_activations WHERE id=1`).Scan(&lineageID, &writerAuthID, &controllerID, &qualID, &rawPayload, &payloadHash, &seq); err != nil {
		return Tier1ActivationRecord{}, Tier1WriterAuthorityState{}, ErrTier1NotActivated
	}
	var spec Tier1ActivationSpec
	if json.Unmarshal([]byte(rawPayload), &spec) != nil || ValidateTier1ActivationSpec(spec) != nil {
		return Tier1ActivationRecord{}, Tier1WriterAuthorityState{}, ErrTier1NotActivated
	}
	if len(spec.DirPreparationKeys) > 0 {
		if ok, e := prepCatalog.check(tx, false); e != nil || !ok {
			return Tier1ActivationRecord{}, Tier1WriterAuthorityState{}, ErrTier1NotActivated
		}
	}
	canonicalRaw, canonicalHash, err := canonicalTier1ActivationPayload(spec)
	if err != nil || canonicalRaw != rawPayload || canonicalHash != payloadHash ||
		lineageID != s.runtimeID || spec.LineageID != s.runtimeID ||
		writerAuthID != spec.WriterAuthorityID || controllerID != spec.ControllerID || qualID != spec.QualificationID {
		return Tier1ActivationRecord{}, Tier1WriterAuthorityState{}, ErrTier1NotActivated
	}
	var auth Tier1WriterAuthorityState
	var pausedInt int
	var updatedStr string
	if err := tx.QueryRow(`SELECT generation,authority_id,status,grants_paused,last_operation_seq,updated_at
 FROM tier1_writer_authority WHERE id=1`).Scan(&auth.Generation, &auth.AuthorityID, &auth.Status, &pausedInt, &auth.LastOperationSeq, &updatedStr); err != nil {
		return Tier1ActivationRecord{}, Tier1WriterAuthorityState{}, ErrTier1NotActivated
	}
	updatedAt, err := time.Parse(time.RFC3339Nano, updatedStr)
	if err != nil || auth.Generation < 1 || !nonZeroDigest(auth.AuthorityID) {
		return Tier1ActivationRecord{}, Tier1WriterAuthorityState{}, ErrTier1NotActivated
	}
	auth.GrantsPaused = pausedInt == 1
	auth.UpdatedAt = updatedAt
	if s.writerAuthorityID != "" && auth.AuthorityID != s.writerAuthorityID {
		return Tier1ActivationRecord{}, Tier1WriterAuthorityState{}, ErrTier1WriterAuthority
	}
	if requireActiveStatus && auth.Status != "active" {
		return Tier1ActivationRecord{}, Tier1WriterAuthorityState{}, ErrTier1NotActivated
	}
	if err := applyEnrolledScopes(tx, &spec); err != nil {
		return Tier1ActivationRecord{}, Tier1WriterAuthorityState{}, err
	}
	if err := applyBirthPromotions(tx, &spec); err != nil {
		return Tier1ActivationRecord{}, Tier1WriterAuthorityState{}, err
	}
	return Tier1ActivationRecord{Spec: spec, PayloadHash: payloadHash, RecordSequence: seq}, auth, nil
}

// LookupTier1Activation reads the persisted activation and writer authority
// state in a physically read-only transaction.
func (s *SQLiteStore) LookupTier1Activation(ctx context.Context) (Tier1ActivationRecord, Tier1WriterAuthorityState, error) {
	if s == nil || ctx == nil || !s.ActiveTier1WriterBound() {
		return Tier1ActivationRecord{}, Tier1WriterAuthorityState{}, ErrTier1NotActivated
	}
	var act Tier1ActivationRecord
	var auth Tier1WriterAuthorityState
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		act, auth, err = s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
		return err
	})
	return act, auth, err
}

// requireBrokerAuthority enforces offline-only lineage on offline/legacy handles
// (never weakening offline guards) and requires an active v33 activation record
// plus active writer authority on dedicated Tier 1 writer handles.
func (s *SQLiteStore) requireBrokerAuthority(tx *sql.Tx) error {
	if s != nil && s.ActiveTier1WriterBound() {
		_, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		return err
	}
	return requireOfflineBroker(tx)
}

// CheckBrokerAuthority verifies offline-broker or active-Tier-1-writer
// authority on the current handle without mutating state.
func (s *SQLiteStore) CheckBrokerAuthority(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrBrokerGrant
	}
	if s.ActiveTier1WriterBound() {
		return s.readTransaction(ctx, func(tx *sql.Tx) error {
			_, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
			return err
		})
	}
	return s.CheckOfflineBroker(ctx)
}
