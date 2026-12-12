//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

var (
	ErrActiveScopeConflict = errors.New("active fleet scope changed or review digest mismatched")
	ErrActiveScopeBlocked  = errors.New("active fleet scope operation blocked by retained charges, memberships, or unverified evidence")
)

const activeScopeExpansionDDL = `CREATE TABLE tier1_active_scope_expansions (
 sequence INTEGER PRIMARY KEY NOT NULL REFERENCES audit(sequence),
 pool_id TEXT NOT NULL,
 action TEXT NOT NULL CHECK(action IN ('enroll_birth','enroll_fixed','detach')),
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=32768),
 payload_hash TEXT NOT NULL UNIQUE CHECK(length(payload_hash)=64),
 operation_id TEXT NOT NULL UNIQUE CHECK(length(operation_id)=64)
) STRICT`

var activeScopeExpansionCatalog = observationCatalog{table: "tier1_active_scope_expansions", ddl: []string{
	activeScopeExpansionDDL,
	`CREATE TRIGGER tier1_active_scope_expansions_immutable BEFORE UPDATE ON tier1_active_scope_expansions BEGIN SELECT RAISE(ABORT,'active scope expansion immutable'); END`,
	`CREATE TRIGGER tier1_active_scope_expansions_permanent BEFORE DELETE ON tier1_active_scope_expansions BEGIN SELECT RAISE(ABORT,'active scope expansion permanent'); END`,
}}

// ActiveFixedScope enrolls an already bound native domain and initial pool
// profile into the active writer's placement scope.
type ActiveFixedScope struct {
	Authority       StockProviderAuthority `json:"authority"`
	Owner           Tier1OwnerIdentityPin  `json:"owner"`
	ProfileSequence int64                  `json:"profile_sequence"`
	StorageBackend  string                 `json:"storage_backend,omitempty"`
}

// ActiveScopeEnrollment adds one host/repository/pool scope to an activated
// controller. Caps always start at zero; enabling capacity is a separate
// reviewed operation after a complete post-barrier inventory.
type ActiveScopeEnrollment struct {
	RecipeRevision     string            `json:"recipe_revision,omitempty"`
	Host               string            `json:"host"`
	GroupID            string            `json:"group_id"`
	RepositoryID       string            `json:"repository_id"`
	PoolID             string            `json:"pool_id"`
	RepositoryWeight   uint32            `json:"repository_weight,omitempty"`
	RepositoryPriority uint32            `json:"repository_priority,omitempty"`
	HostBudget         Resources         `json:"host_budget"`
	PoolBudget         Resources         `json:"pool_budget"`
	NewGroup           *ServerGroup      `json:"new_group,omitempty"`
	Birth              *Tier1BirthScope  `json:"birth,omitempty"`
	Fixed              *ActiveFixedScope `json:"fixed,omitempty"`
	Review             string            `json:"review_sha256"`
	Reason             string            `json:"reason"`
}

type ActiveScopeDetachment struct {
	Host         string `json:"host"`
	GroupID      string `json:"group_id"`
	RepositoryID string `json:"repository_id"`
	PoolID       string `json:"pool_id"`
	Revision     int64  `json:"revision"`
	Review       string `json:"review_sha256"`
	Reason       string `json:"reason"`
}

type ActiveScopeImpact struct {
	HostBudget         Resources `json:"host_budget"`
	RepositoryWeight   uint32    `json:"repository_weight"`
	RepositoryPriority uint32    `json:"repository_priority"`
	NewHost            bool      `json:"new_host"`
	NewRepository      bool      `json:"new_repository"`
	NewGroup           bool      `json:"new_group"`
	HostRemoved        bool      `json:"host_removed,omitempty"`
	RepositoryGone     bool      `json:"repository_removed,omitempty"`
	GroupLimits        Resources `json:"group_limits"`
	ChargedRunners     int64     `json:"charged_runners"`
	PolicyRevision     int64     `json:"policy_revision"`
	Generation         uint64    `json:"generation"`
	ReadinessReset     bool      `json:"readiness_reset"`
}

type ActiveScopeReview struct {
	Action     string            `json:"action"`
	Host       string            `json:"host"`
	GroupID    string            `json:"group_id"`
	Repository string            `json:"repository_id"`
	Pool       string            `json:"pool_id"`
	Review     string            `json:"review_sha256"`
	Impact     ActiveScopeImpact `json:"impact"`
	Blockers   []string          `json:"blockers"`
}

type ActiveScopeReceipt struct {
	OperationID   string `json:"operation_id"`
	Generation    uint64 `json:"generation"`
	AuditSequence int64  `json:"audit_sequence"`
	Action        string `json:"action"`
	Host          string `json:"host"`
	RepositoryID  string `json:"repository_id"`
	PoolID        string `json:"pool_id"`
	BirthReceipt  string `json:"birth_receipt_sha256,omitempty"`
}

type activeScopeExpansionRecord struct {
	Action     string                 `json:"action"`
	Enrollment *ActiveScopeEnrollment `json:"enrollment,omitempty"`
	Detachment *ActiveScopeDetachment `json:"detachment,omitempty"`
	Generation uint64                 `json:"generation"`
	RecordedAt time.Time              `json:"recorded_at"`
}

func checkActiveScopeExpansionCatalog(tx *sql.Tx, create bool) (bool, error) {
	return activeScopeExpansionCatalog.check(tx, create)
}

func activeScopeDigest(generation uint64, activationHash string, config Config, revision int64, kind string, payload any) string {
	raw, _ := json.Marshal(struct {
		Generation     uint64 `json:"generation"`
		ActivationHash string `json:"activation_hash"`
		ConfigRevision string `json:"config_revision"`
		Revision       int64  `json:"revision"`
		Kind           string `json:"kind"`
		Payload        any    `json:"payload"`
	}{generation, activationHash, PolicyRevision(config), revision, kind, payload})
	return evidenceDigest(append([]byte("tier1-active-scope-review/v2\x00"), raw...))
}

func (in *ActiveScopeEnrollment) normalize() {
	if in.RepositoryWeight == 0 {
		in.RepositoryWeight = 1
	}
}

func (in ActiveScopeEnrollment) unsigned() ActiveScopeEnrollment {
	in.Review = ""
	in.Reason = ""
	if in.NewGroup != nil {
		g := *in.NewGroup
		g.Hosts = slices.Clone(g.Hosts)
		g.Repositories = slices.Clone(g.Repositories)
		g.Pools = slices.Clone(g.Pools)
		g.ProfileLimits = cloneProfileLimits(g.ProfileLimits)
		in.NewGroup = &g
	}
	if in.Birth != nil {
		b := *in.Birth
		b.Execution.Profiles = slices.Clone(b.Execution.Profiles)
		in.Birth = &b
	}
	return in
}

func (in ActiveScopeDetachment) unsigned() ActiveScopeDetachment {
	in.Review = ""
	in.Reason = ""
	return in
}

func validActiveScopeEnrollment(in ActiveScopeEnrollment) bool {
	if in.RecipeRevision != "" && !nonZeroDigest(in.RecipeRevision) || !validHostID(in.Host) || !routeUUID(in.GroupID) || !routeUUID(in.RepositoryID) || !routeUUID(in.PoolID) ||
		!validStoredMagnitude(in.HostBudget) || !validStoredMagnitude(in.PoolBudget) ||
		in.HostBudget.CPU <= 0 || in.HostBudget.RAM <= 0 || in.HostBudget.Disk <= 0 || in.HostBudget.Runners <= 0 ||
		in.PoolBudget.CPU <= 0 || in.PoolBudget.RAM <= 0 || in.PoolBudget.Disk <= 0 || in.PoolBudget.Runners <= 0 ||
		(in.Birth == nil) == (in.Fixed == nil) {
		return false
	}
	if in.NewGroup != nil && (in.NewGroup.ID != in.GroupID || in.NewGroup.ParentID != "" || len(in.NewGroup.Hosts) > 1 ||
		len(in.NewGroup.Repositories) != 0 || len(in.NewGroup.Pools) != 0 ||
		len(in.NewGroup.Hosts) == 1 && in.NewGroup.Hosts[0] != in.Host) {
		return false
	}
	return true
}

func scopeAuthority(in ActiveScopeEnrollment) StockProviderAuthority {
	if in.Birth != nil {
		return in.Birth.Authority
	}
	if in.Fixed != nil {
		return in.Fixed.Authority
	}
	return StockProviderAuthority{}
}

func cloneProfileLimits(in map[string]int64) map[string]int64 {
	if in == nil {
		return nil
	}
	out := make(map[string]int64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func validateActiveBirthCandidate(tx *sql.Tx, lineage string, act Tier1ActivationSpec, b Tier1BirthScope) error {
	sc := b.Scope
	for _, existing := range act.Scopes {
		if existing.PoolID == sc.PoolID || existing.Authority.ClientFingerprint == b.Authority.ClientFingerprint {
			return ErrTier1NotActivated
		}
	}
	for _, existing := range act.BirthScopes {
		if existing.Scope.PoolID == sc.PoolID || existing.Authority.ClientFingerprint == b.Authority.ClientFingerprint {
			return ErrTier1NotActivated
		}
	}
	combined := act
	combined.Owners = fixedActivationOwners(act.Owners)
	combined.BirthScopes = append(slices.Clone(act.BirthScopes), b)
	roles := map[string]string{
		act.WriterAuthorityID:   "writer",
		act.GatewayClientLeaf:   "gateway",
		act.AllocatorClientLeaf: "allocator",
		act.OperatorClientLeaf:  "operator",
	}
	pools := map[string]bool{}
	stock := map[string]bool{}
	for _, sc := range act.Scopes {
		if slices.ContainsFunc(act.BirthScopes, func(b Tier1BirthScope) bool { return b.Scope.PoolID == sc.PoolID }) {
			continue
		}
		pools[sc.PoolID] = true
		stock[sc.Authority.ClientFingerprint] = true
	}
	if err := validateBirthRoles(combined, roles, pools, stock); err != nil {
		return fmt.Errorf("expanded birth roles: %w", ErrTier1NotActivated)
	}
	var occupied bool
	if err := tx.QueryRow(`SELECT
 EXISTS(SELECT 1 FROM broker_pool_profiles WHERE pool=:pool)
 OR EXISTS(SELECT 1 FROM tier1_dir_birth_enrollments WHERE pool=:pool)
 OR EXISTS(SELECT 1 FROM native_domain_bindings WHERE domain_id=:domain)
 OR EXISTS(SELECT 1 FROM inventory WHERE host=:host)
 OR EXISTS(SELECT 1 FROM host_binding_history_exclusions WHERE host=:host)`,
		sql.Named("pool", sc.PoolID), sql.Named("domain", sc.DomainID), sql.Named("host", sc.Host)).Scan(&occupied); err != nil || occupied {
		return fmt.Errorf("birth pool or host already occupied: %w", ErrTier1NotActivated)
	}
	var domainCollision bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM native_domain_bindings WHERE domain_id=?) OR EXISTS(SELECT 1 FROM dir_birth_native_domains WHERE domain_id=?)", sc.DomainID, sc.DomainID).Scan(&domainCollision); err != nil || domainCollision {
		return fmt.Errorf("birth domain already bound: %w", ErrTier1NotActivated)
	}
	siblingPromoted := false
	for _, other := range act.BirthScopes {
		if other.Scope.Host != sc.Host {
			continue
		}
		if _, ok, err := loadBirthPromotion(tx, other); err != nil {
			return err
		} else if ok {
			siblingPromoted = true
			break
		}
	}
	var bound bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM host_bindings WHERE host=?)", sc.Host).Scan(&bound); err != nil {
		return err
	}
	if bound != siblingPromoted {
		return fmt.Errorf("birth host binding state=%t sibling=%t: %w", bound, siblingPromoted, ErrTier1NotActivated)
	}
	return validateSiblingHistory(tx, act, b, siblingPromoted)
}

// A sibling enrolls a new pool and native principal, never a new identity for
// an existing allocation. Every reservation, including a released one, must
// still resolve to its commissioned generation on the same physical site.
// Generic inventory remains a blocker because it lacks that proof.
func validateSiblingHistory(tx *sql.Tx, spec Tier1ActivationSpec, candidate Tier1BirthScope, promoted bool) error {
	host := candidate.Scope.Host
	var hasReservations bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM reservations WHERE host=?)", host).Scan(&hasReservations); err != nil || !hasReservations {
		return err
	}
	if !promoted {
		return ErrTier1NotActivated
	}
	if exists, err := dirGenerationSchema(tx, false); err != nil || !exists {
		return ErrTier1NotActivated
	}
	rows, err := tx.Query(`SELECT r.request_key, r.pool, c.allocation_sha, c.writer_generation, l.request_key IS NOT NULL
        FROM reservations r LEFT JOIN guarded_dir_charges c USING(request_key)
        LEFT JOIN releases l USING(request_key) WHERE r.host=?`, host)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key, pool, digest string
		var generation uint64
		var released bool
		if rows.Scan(&key, &pool, &digest, &generation, &released) != nil || pool == candidate.Scope.PoolID || generation == 0 {
			return ErrTier1NotActivated
		}
		idx := slices.IndexFunc(spec.BirthScopes, func(b Tier1BirthScope) bool {
			return b.Scope.PoolID == pool && b.sameBirthSite(candidate)
		})
		if idx < 0 || spec.IsPoolDetached(pool) && !released {
			return ErrTier1NotActivated
		}
		sibling := spec.BirthScopes[idx]
		pin, _, err := readDirGeneration(tx.QueryRow("SELECT serial,allocation_sha,payload,payload_sha FROM guarded_dir_generations WHERE allocation_sha=?", digest))
		a := pin.Allocation
		if err != nil || !a.Staged() || a.Host != host || a.Controller != spec.ControllerID || a.BootID != sibling.BootID ||
			a.GARMPoolID != pool || a.RepositoryID != sibling.Scope.RepositoryID || a.GroupID != sibling.Scope.GroupID {
			return ErrTier1NotActivated
		}
		stock, err := readDirStockOrigin(tx, key, a)
		if err != nil || stock.Authority != sibling.Authority {
			return ErrTier1NotActivated
		}
		request, err := guardedDirCharge(tx, pin, generation)
		if err != nil || request.Key != key || request.Host != host || request.Pool != pool {
			return ErrTier1NotActivated
		}
	}
	return rows.Err()
}

func applyActiveScopeExpansions(tx *sql.Tx, spec *Tier1ActivationSpec) error {
	exists, err := checkActiveScopeExpansionCatalog(tx, false)
	if err != nil || !exists {
		return err
	}
	rows, err := tx.Query("SELECT sequence,pool_id,action,payload,payload_hash FROM tier1_active_scope_expansions ORDER BY sequence")
	if err != nil {
		return err
	}
	defer rows.Close()
	detached := map[string]bool{}
	for rows.Next() {
		var seq int64
		var pool, action, raw, hash string
		if err := rows.Scan(&seq, &pool, &action, &raw, &hash); err != nil {
			return err
		}
		var rec activeScopeExpansionRecord
		if len(raw) > 32768 || json.Unmarshal([]byte(raw), &rec) != nil || evidenceDigest([]byte(raw)) != hash ||
			rec.Action != action || !nativeAuditMatches(tx, seq, "active_scope_"+action, hash) {
			return ErrTier1NotActivated
		}
		canonical, err := json.Marshal(rec)
		if err != nil || string(canonical) != raw {
			return ErrTier1NotActivated
		}
		switch action {
		case "enroll_birth":
			b := rec.Enrollment
			if b == nil || b.Birth == nil || b.PoolID != pool || rec.Detachment != nil {
				return ErrTier1NotActivated
			}
			if err := verifyPreparedBirth(tx, spec.LineageID, *b.Birth); err != nil {
				return err
			}
			spec.BirthScopes = append(spec.BirthScopes, *b.Birth)
		case "enroll_fixed":
			f := rec.Enrollment
			if f == nil || f.Fixed == nil || f.PoolID != pool || rec.Detachment != nil {
				return ErrTier1NotActivated
			}
			if slices.ContainsFunc(spec.Scopes, func(sc Tier1ScopePin) bool { return sc.PoolID == pool }) ||
				slices.ContainsFunc(spec.BirthScopes, func(b Tier1BirthScope) bool { return b.Scope.PoolID == pool }) {
				return ErrTier1NotActivated
			}
			dom, err := nativeDomainRecord(tx, f.Fixed.Owner.DomainBindingSequence)
			if err != nil || dom.Spec.Controller != spec.ControllerID || dom.Spec.Host != f.Host || dom.Spec.DomainID != f.Fixed.Owner.DomainID ||
				dom.Spec.PolicyDigest != f.Fixed.Owner.PolicyDigest || dom.Spec.OwnerClientLeaf != f.Fixed.Owner.OwnerClientLeaf || dom.Spec.OwnerServerLeaf != f.Fixed.Owner.OwnerServerLeaf {
				return ErrTier1NotActivated
			}
			spec.Owners = append(spec.Owners, f.Fixed.Owner)
			spec.Scopes = append(spec.Scopes, Tier1ScopePin{GroupID: f.GroupID, RepositoryID: f.RepositoryID, PoolID: pool, Host: f.Host, Authority: f.Fixed.Authority, StorageBackend: f.Fixed.StorageBackend})
		case "detach":
			d := rec.Detachment
			if d == nil || d.PoolID != pool || rec.Enrollment != nil {
				return ErrTier1NotActivated
			}
			detached[pool] = true
			delete(spec.DirPreparationKeys, pool)
			spec.Detached = append(spec.Detached, FleetScopeIdentity{Host: d.Host, GroupID: d.GroupID, RepositoryID: d.RepositoryID, PoolID: pool})
		default:
			return ErrTier1NotActivated
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	spec.detachedPools = detached
	// Replay expands the original activation before deriving promoted owners.
	// Keep the same role, scope and distinct physical host checks as activation.
	return ValidateTier1ActivationSpec(*spec)
}

// fixedActivationOwners excludes birth-promoted pool owners, which
// validateBirthRoles already derives from the birth scope chain itself.
func fixedActivationOwners(owners []Tier1OwnerIdentityPin) []Tier1OwnerIdentityPin {
	var out []Tier1OwnerIdentityPin
	for _, o := range owners {
		if o.PoolID == "" {
			out = append(out, o)
		}
	}
	return out
}

func scopePoolChargedTx(tx *sql.Tx, pool string) (reservations, inventory, grants int, err error) {
	if err = tx.QueryRow("SELECT count(*) FROM reservations r LEFT JOIN releases x USING(request_key) WHERE r.pool=? AND x.request_key IS NULL", pool).Scan(&reservations); err != nil {
		return
	}
	if err = tx.QueryRow("SELECT count(*) FROM inventory WHERE pool=?", pool).Scan(&inventory); err != nil {
		return
	}
	grantsList, err := sqliteBrokerGrants(tx)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, g := range grantsList {
		if g.State == "unused" && g.Spec.Authority.PoolID == pool {
			grants++
		}
	}
	return
}

func dirLaneLiveForPoolTx(tx *sql.Tx, pool string) (bool, error) {
	exists, err := dirLaneTableExists(tx)
	if err != nil || !exists {
		return false, err
	}
	var live bool
	err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM guarded_dir_lane_reservations WHERE pool=? AND state!='released')", pool).Scan(&live)
	return live, err
}

func evaluateActiveScopeEnrollmentTx(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState, in ActiveScopeEnrollment) (ActiveScopeReview, error) {
	in.normalize()
	out := ActiveScopeReview{Action: "enroll", Host: in.Host, GroupID: in.GroupID, Repository: in.RepositoryID, Pool: in.PoolID}
	if !validActiveScopeEnrollment(in) || (act.Spec.ConcurrentDirPools && in.Fixed != nil) {
		return out, fmt.Errorf("enrollment candidate shape: %w", ErrDenied)
	}
	config, _, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return out, err
	}
	policy, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return out, err
	}
	authority := scopeAuthority(in)
	if authority.Controller != act.Spec.ControllerID || authority.PoolID != in.PoolID || act.Spec.IsPoolDetached(in.PoolID) {
		return out, fmt.Errorf("enrollment authority or detached pool: %w", ErrDenied)
	}
	for _, sc := range act.Spec.Scopes {
		if sc.PoolID == in.PoolID || sc.Authority.ClientFingerprint == authority.ClientFingerprint {
			return out, ErrActiveScopeConflict
		}
	}
	for _, b := range act.Spec.BirthScopes {
		if b.Scope.PoolID == in.PoolID || b.Authority.ClientFingerprint == authority.ClientFingerprint {
			return out, ErrActiveScopeConflict
		}
	}
	if _, exists := config.Pools[in.PoolID]; exists {
		return out, ErrActiveScopeConflict
	}
	if existing, exists := config.Hosts[in.Host]; exists {
		out.Impact.HostBudget = existing.Budget
	} else {
		out.Impact.HostBudget = in.HostBudget
		out.Impact.NewHost = true
		var withdrawn bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE kind IN ('host_draft_removed','host_decommissioned') AND request_key=?)", in.Host).Scan(&withdrawn); err != nil {
			return out, err
		}
		if withdrawn {
			return out, ErrActiveScopeBlocked
		}
	}
	groups, err := indexGroups(policy)
	if err != nil {
		return out, err
	}
	group, groupExists := groups.groups[in.GroupID]
	if !groupExists {
		if in.NewGroup == nil {
			return out, ErrGroupMembership
		}
		out.Impact.NewGroup = true
		group = *in.NewGroup
	} else if in.NewGroup != nil || group.ParentID != "" {
		return out, ErrActiveScopeConflict
	}
	if !out.Impact.NewHost && (!groupExists || !slices.Contains(group.Hosts, in.Host)) {
		allocated, err := groupEditAllocations(tx, config)
		if err != nil {
			return out, err
		}
		if allocated.Hosts[in.Host] != (Resources{}) {
			out.Blockers = append(out.Blockers, "This server has retained charges. Drain it and confirm authoritative release before joining another group.")
		}
	}
	out.Impact.GroupLimits = group.Limit
	repoIdx := slices.IndexFunc(policy.Repositories, func(r BrokerRepositoryPolicy) bool { return r.ID == in.RepositoryID })
	if repoIdx < 0 {
		out.Impact.NewRepository = true
		out.Impact.RepositoryWeight = in.RepositoryWeight
		out.Impact.RepositoryPriority = in.RepositoryPriority
	} else {
		repo := policy.Repositories[repoIdx]
		if slices.ContainsFunc(repo.Pools, func(p BrokerPoolPolicy) bool { return p.ID == in.PoolID }) {
			return out, ErrActiveScopeConflict
		}
		out.Impact.RepositoryWeight = repo.Weight
		out.Impact.RepositoryPriority = repo.Priority
		// A repository selection also owns future pools. Enrollment may
		// extend its commissioned outer group, never an operator's subgroup.
		for _, g := range policy.Groups {
			if !slices.Contains(g.Repositories, in.RepositoryID) {
				continue
			}
			if g.ParentID == "" && g.ID != in.GroupID {
				out.Blockers = append(out.Blockers, fmt.Sprintf("Commissioned group %q owns every pool in this repository. Request a recipe for that group.", g.Name))
			} else if g.ParentID != "" && (g.ParentID != in.GroupID || !slices.Contains(g.Hosts, in.Host)) {
				out.Blockers = append(out.Blockers, fmt.Sprintf("Scaling group %q selects this whole repository and cannot place the new pool. In Shared server groups, select the existing pools individually instead of the repository. Save the policy and review enrollment again.", g.Name))
			}
		}
	}
	if in.Birth != nil {
		b := *in.Birth
		if b.Scope.Host != in.Host || b.Scope.GroupID != in.GroupID || b.Scope.RepositoryID != in.RepositoryID || b.Scope.PoolID != in.PoolID ||
			b.Scope.Controller != act.Spec.ControllerID || b.Authority != authority || !b.valid(act.Spec.LineageID) {
			return out, fmt.Errorf("enrollment birth binding valid=%t: %w", b.valid(act.Spec.LineageID), ErrDenied)
		}
	}
	if in.Fixed != nil && in.Fixed.Owner.Host != in.Host {
		return out, ErrDenied
	}
	out.Impact.PolicyRevision = policy.Revision
	out.Impact.Generation = auth.Generation
	out.Impact.ReadinessReset = true
	out.Review = activeScopeDigest(auth.Generation, act.PayloadHash, config, policy.Revision, "enroll", in.unsigned())
	return out, nil
}

func (s *SQLiteStore) ReviewActiveScopeEnrollment(ctx context.Context, in ActiveScopeEnrollment) (ActiveScopeReview, error) {
	var out ActiveScopeReview
	if s == nil || ctx == nil || !s.ActiveTier1WriterBound() {
		return out, ErrTier1WriterAuthority
	}
	in.normalize()
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil {
			return err
		}
		var err2 error
		out, err2 = evaluateActiveScopeEnrollmentTx(tx, act, auth, in)
		return err2
	})
	return out, err
}

// EnrollActiveScope commits a reviewed host/repo/pool addition inside one
// BEGIN IMMEDIATE writer mutation. Observations are acquired by the caller
// before the transaction and revalidated under the write lock.
func (s *SQLiteStore) EnrollActiveScope(ctx context.Context, env Tier1WriterEnvelope, in ActiveScopeEnrollment, host dircommission.Observation, stock stockidentity.Observation, nativePolicy nativeapi.Policy) (ActiveScopeReceipt, bool, int64, error) {
	var out ActiveScopeReceipt
	if env.Role != Tier1RoleOperator {
		return out, false, 0, ErrTier1WriterAuthority
	}
	in.normalize()
	if !validActiveScopeEnrollment(in) || !validAdminText(in.Reason, 256) || !nonZeroDigest(in.Review) {
		return out, false, 0, fmt.Errorf("enrollment shape, reason, or review digest: %w", ErrDenied)
	}
	raw, err := json.Marshal(in)
	if err != nil || len(raw) > 16384 {
		return out, false, 0, ErrDenied
	}
	env.OpKind = "enroll_active_scope"
	env.RequestDigest = evidenceDigest(raw)
	resp, replay, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		now := s.now().UTC()
		review, err := evaluateActiveScopeEnrollmentTx(tx, act, auth, in)
		if err != nil {
			return nil, err
		}
		if review.Review != in.Review {
			return nil, ErrActiveScopeConflict
		}
		if len(review.Blockers) > 0 {
			return nil, ErrActiveScopeBlocked
		}
		if in.Birth != nil {
			b := *in.Birth
			if !host.Valid() || !stock.Valid() || !freshBirth(now, host.ObservedAt()) || !freshBirth(now, stock.ObservedAt()) ||
				b.Scope != host.Scope() || b.CommissionerSPKI != host.ServerSPKI() || b.BootID != host.BootID() ||
				b.SourceIdentity != stock.SourceIdentity() || b.PoolFingerprint != stock.Facts().Fingerprint() ||
				!b.matchesStock(stock) || !b.matchesPolicy(nativePolicy) {
				return nil, ErrTier1NotActivated
			}
		}
		config, wasReady, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return nil, err
		}
		oldPolicy, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return nil, err
		}
		prospective := config
		prospective.Hosts = make(map[string]Host, len(config.Hosts)+1)
		for id, h := range config.Hosts {
			prospective.Hosts[id] = h
		}
		prospective.Pools = make(map[string]Pool, len(config.Pools)+1)
		for id, p := range config.Pools {
			prospective.Pools[id] = p
		}
		if _, exists := prospective.Hosts[in.Host]; !exists {
			prospective.Hosts[in.Host] = Host{Budget: in.HostBudget, Mode: "disabled", Healthy: false, ObservedAt: now}
		}
		prospective.Pools[in.PoolID] = Pool{Budget: in.PoolBudget, Hosts: []string{in.Host}}
		if err := validateConfig(prospective); err != nil {
			return nil, err
		}
		next := oldPolicy
		next.Repositories = slices.Clone(oldPolicy.Repositories)
		next.Groups = slices.Clone(oldPolicy.Groups)
		repoIdx := slices.IndexFunc(next.Repositories, func(r BrokerRepositoryPolicy) bool { return r.ID == in.RepositoryID })
		if repoIdx < 0 {
			next.Repositories = append(next.Repositories, BrokerRepositoryPolicy{
				ID: in.RepositoryID, Priority: in.RepositoryPriority, Weight: in.RepositoryWeight, MaxRunners: 0,
				Pools: []BrokerPoolPolicy{{ID: in.PoolID, MaxRunners: 0, WarmIdle: 0}},
			})
		} else {
			next.Repositories[repoIdx].Pools = append(slices.Clone(next.Repositories[repoIdx].Pools), BrokerPoolPolicy{ID: in.PoolID, MaxRunners: 0, WarmIdle: 0})
		}
		if in.NewGroup != nil {
			g := *in.NewGroup
			g.Hosts = []string{in.Host}
			// Commissioning one route must not move any other repository pools.
			g.Repositories = []string{}
			g.Pools = []string{in.PoolID}
			g.ProfileLimits = cloneProfileLimits(in.NewGroup.ProfileLimits)
			next.Groups = append(next.Groups, g)
		} else {
			gi := slices.IndexFunc(next.Groups, func(g ServerGroup) bool { return g.ID == in.GroupID })
			if gi < 0 {
				return nil, ErrGroupMembership
			}
			g := next.Groups[gi]
			if !slices.Contains(g.Hosts, in.Host) {
				g.Hosts = append(slices.Clone(g.Hosts), in.Host)
			}
			if !g.includesPool(in.RepositoryID, in.PoolID) {
				g.Pools = append(slices.Clone(g.Pools), in.PoolID)
			}
			next.Groups[gi] = g
		}
		if err := ValidateBrokerPolicy(next); err != nil {
			return nil, err
		}
		if err := checkGroupEditForConfig(tx, oldPolicy, next, prospective, wasReady, now); err != nil {
			return nil, err
		}
		if err := writeActiveBrokerPolicyTx(tx, oldPolicy, next, now); err != nil {
			return nil, err
		}
		if err := storeConnectedHostConfig(tx, prospective); err != nil {
			return nil, err
		}
		if _, exists := config.Hosts[in.Host]; !exists {
			if err := recordFleetHostCeilingTx(tx, in.Host, in.HostBudget); err != nil {
				return nil, err
			}
		}
		action := "enroll_fixed"
		var birthReceipt string
		if in.Birth != nil {
			action = "enroll_birth"
			r := BrokerPoolProfileRequest{SourceIdentity: in.Birth.SourceIdentity, SizeProfile: in.Birth.SizeProfile, Authority: in.Birth.Authority, Execution: in.Birth.Execution, ExpectedResources: in.Birth.Resources}
			prepared, err := prepareDirBirthScopeTx(tx, s.runtimeID, now, host, stock, r, nativePolicy, in.Birth.BirthClientLeaf, &act.Spec)
			if err != nil {
				return nil, err
			}
			if prepared.ReceiptSHA256 != in.Birth.ReceiptSHA256 {
				return nil, ErrActiveScopeConflict
			}
			birthReceipt = prepared.ReceiptSHA256
		} else {
			if err := enrollFixedActiveScopeTx(tx, act.Spec, in); err != nil {
				return nil, err
			}
		}
		rec := activeScopeExpansionRecord{Action: action, Enrollment: &in, Generation: auth.Generation, RecordedAt: now}
		if err := insertActiveScopeExpansionTx(tx, in.PoolID, action, rec, env.OperationID, now); err != nil {
			return nil, err
		}
		// A committed expansion must be readable after a restart. Refuse
		// invalid role combinations and scope limits before recording success.
		if _, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true); err != nil {
			return nil, err
		}
		out = ActiveScopeReceipt{OperationID: env.OperationID, Generation: auth.Generation, Action: action, Host: in.Host, RepositoryID: in.RepositoryID, PoolID: in.PoolID, BirthReceipt: birthReceipt}
		return json.Marshal(out)
	})
	if err != nil {
		return ActiveScopeReceipt{}, false, 0, err
	}
	if err := json.Unmarshal(resp, &out); err != nil {
		return ActiveScopeReceipt{}, false, 0, ErrUncertain
	}
	out.AuditSequence = seq
	return out, replay, seq, nil
}

func recordFleetHostCeilingTx(tx *sql.Tx, host string, budget Resources) error {
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS fleet_commissioned_host_budgets (
		host TEXT PRIMARY KEY NOT NULL, budget BLOB NOT NULL) STRICT`); err != nil {
		return err
	}
	raw, err := json.Marshal(budget)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT OR IGNORE INTO fleet_commissioned_host_budgets VALUES(?,?)", host, raw)
	return err
}

func writeActiveBrokerPolicyTx(tx *sql.Tx, oldPolicy, next BrokerPolicy, now time.Time) error {
	if err := invalidateEditedRepositoryPauses(tx, oldPolicy, next); err != nil {
		return err
	}
	groups, err := json.Marshal(next.Groups)
	if err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE broker_group_policy SET document=? WHERE id=1", groups); err != nil {
		return err
	}
	body, err := json.Marshal(next.Repositories)
	if err != nil {
		return err
	}
	res, err := tx.Exec("UPDATE broker_policy SET revision=revision+1,document=? WHERE id=1 AND revision=?", body, oldPolicy.Revision)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrBrokerConflict
	}
	return sqliteAudit(tx, "advisory_broker_policy_replaced", "", now)
}

func enrollFixedActiveScopeTx(tx *sql.Tx, spec Tier1ActivationSpec, in ActiveScopeEnrollment) error {
	f := in.Fixed
	if f.Owner.Host != in.Host || f.Owner.PoolID != "" && f.Owner.PoolID != in.PoolID || f.Authority.PoolID != in.PoolID || f.Authority.Controller != spec.ControllerID {
		return ErrDenied
	}
	dom, err := nativeDomainRecord(tx, f.Owner.DomainBindingSequence)
	if err != nil || dom.Spec.Controller != spec.ControllerID || dom.Spec.Host != in.Host || dom.Spec.DomainID != f.Owner.DomainID ||
		dom.Spec.PolicyDigest != f.Owner.PolicyDigest || dom.Spec.OwnerClientLeaf != f.Owner.OwnerClientLeaf || dom.Spec.OwnerServerLeaf != f.Owner.OwnerServerLeaf {
		return ErrTier1NotActivated
	}
	profiles, err := sqliteBrokerPoolProfiles(tx)
	if err != nil {
		return err
	}
	profile, ok := profiles[in.PoolID]
	if !ok || profile.Sequence != f.ProfileSequence || profile.Previous != 0 || profile.Repository != in.RepositoryID || profile.Authority != f.Authority {
		return ErrBrokerProfile
	}
	return nil
}

func insertActiveScopeExpansionTx(tx *sql.Tx, pool, action string, rec activeScopeExpansionRecord, opID string, now time.Time) error {
	if _, err := checkActiveScopeExpansionCatalog(tx, true); err != nil {
		return err
	}
	raw, err := json.Marshal(rec)
	if err != nil || len(raw) > 32768 {
		return ErrDenied
	}
	hash := evidenceDigest(raw)
	if err := sqliteAudit(tx, "active_scope_"+action, hash, now); err != nil {
		return err
	}
	var seq int64
	if err := tx.QueryRow("SELECT last_insert_rowid()").Scan(&seq); err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO tier1_active_scope_expansions(sequence,pool_id,action,payload,payload_hash,operation_id)VALUES(?,?,?,?,?,?)", seq, pool, action, string(raw), hash, opID)
	return err
}

func checkActiveScopeDetachmentTx(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState, in ActiveScopeDetachment, now time.Time) (ActiveScopeReview, bool, bool, error) {
	out := ActiveScopeReview{Action: "detach", Host: in.Host, GroupID: in.GroupID, Repository: in.RepositoryID, Pool: in.PoolID, Blockers: []string{}}
	if !validHostID(in.Host) || !routeUUID(in.GroupID) || !routeUUID(in.RepositoryID) || !routeUUID(in.PoolID) || in.Revision < 0 {
		return out, false, false, ErrDenied
	}
	config, ready, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return out, false, false, err
	}
	policy, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return out, false, false, err
	}
	if policy.Revision != in.Revision {
		return out, false, false, ErrBrokerConflict
	}
	scIdx := slices.IndexFunc(act.Spec.Scopes, func(sc Tier1ScopePin) bool {
		return sc.Host == in.Host && sc.GroupID == in.GroupID && sc.RepositoryID == in.RepositoryID && sc.PoolID == in.PoolID
	})
	birthIdx := slices.IndexFunc(act.Spec.BirthScopes, func(b Tier1BirthScope) bool {
		return b.Scope.Host == in.Host && b.Scope.GroupID == in.GroupID && b.Scope.RepositoryID == in.RepositoryID && b.Scope.PoolID == in.PoolID
	})
	if (scIdx < 0 && birthIdx < 0) || act.Spec.IsPoolDetached(in.PoolID) {
		return out, false, false, ErrActiveScopeConflict
	}
	repoIdx := slices.IndexFunc(policy.Repositories, func(r BrokerRepositoryPolicy) bool { return r.ID == in.RepositoryID })
	if repoIdx < 0 || !slices.ContainsFunc(policy.Repositories[repoIdx].Pools, func(p BrokerPoolPolicy) bool { return p.ID == in.PoolID }) {
		out.Blockers = append(out.Blockers, "Pool is not linked under the expected repository.")
	} else {
		repo := policy.Repositories[repoIdx]
		pool := repo.Pools[slices.IndexFunc(repo.Pools, func(p BrokerPoolPolicy) bool { return p.ID == in.PoolID })]
		if repo.MaxRunners != 0 || pool.MaxRunners != 0 || pool.WarmIdle != 0 {
			out.Blockers = append(out.Blockers, "Pause the repository and set pool caps and warm idle to zero before detaching.")
		}
	}
	reservations, inventory, grants, err := scopePoolChargedTx(tx, in.PoolID)
	if err != nil {
		return out, false, false, err
	}
	if reservations > 0 {
		out.Blockers = append(out.Blockers, fmt.Sprintf("%d active or unknown reservation(s) remain charged on this pool.", reservations))
	}
	if inventory > 0 {
		out.Blockers = append(out.Blockers, fmt.Sprintf("%d live inventory resource(s) remain on this pool.", inventory))
	}
	if grants > 0 {
		out.Blockers = append(out.Blockers, fmt.Sprintf("%d unused grant(s) remain charged on this pool.", grants))
	}
	if prep, err := activePreparation(tx, in.PoolID); err != nil {
		return out, false, false, err
	} else if prep.ID != "" {
		out.Blockers = append(out.Blockers, "An unregistered preparation remains charged. Confirm signed withdrawal before detaching this pool.")
	}
	liveLane, err := dirLaneLiveForPoolTx(tx, in.PoolID)
	if err != nil {
		return out, false, false, err
	}
	if liveLane {
		out.Blockers = append(out.Blockers, "A guarded-dir lane reservation has not completed authoritative retirement and release.")
	}
	if !ready || !sqliteObservationsFresh(config, now) {
		out.Blockers = append(out.Blockers, "A fresh complete inventory reconciliation is required before detaching scope.")
	}
	// Use canonical charges, which include pre-grant lanes and avoid
	// counting inventory and reservations for the same runner twice.
	allocated, err := groupEditAllocations(tx, config)
	if err != nil {
		return out, false, false, err
	}
	out.Impact.ChargedRunners = allocated.Pools[in.PoolID].Runners
	removeRepo := repoIdx >= 0 && len(policy.Repositories[repoIdx].Pools) == 1
	out.Impact.RepositoryGone = removeRepo
	removeHost := true
	for id, p := range config.Pools {
		if id != in.PoolID && slices.Contains(p.Hosts, in.Host) {
			removeHost = false
			break
		}
	}
	if removeHost {
		host, ok := config.Hosts[in.Host]
		if !ok || len(config.Hosts) <= 1 {
			out.Blockers = append(out.Blockers, "Keep at least one configured server in the active fleet.")
		} else if host.Mode != "disabled" && host.Mode != "draining" {
			out.Blockers = append(out.Blockers, "Pause or drain the server before removing its last pool.")
		}
		if allocated.Hosts[in.Host] != (Resources{}) {
			out.Blockers = append(out.Blockers, "Retained charges remain on the server. Verify retirement and reconcile before removing its last pool.")
		}
	}
	if !removeHost && !hasSiblingGroupRoute(act.Spec, in) && allocated.Hosts[in.Host] != (Resources{}) {
		out.Blockers = append(out.Blockers, "Removing this server from its shared group changes how retained charges are counted. Drain the server and reconcile all its pools before detaching.")
	}
	if _, err := detachedScopeGroups(policy.Groups, in, act.Spec, removeHost, removeRepo); err != nil {
		out.Blockers = append(out.Blockers, "Move remaining group members to an eligible server before detaching this scope.")
	}
	out.Impact.HostBudget = config.Hosts[in.Host].Budget
	out.Impact.HostRemoved = removeHost
	out.Impact.PolicyRevision = policy.Revision
	out.Impact.Generation = auth.Generation
	out.Impact.ReadinessReset = true
	out.Review = activeScopeDigest(auth.Generation, act.PayloadHash, config, policy.Revision, "detach", struct {
		Change   ActiveScopeDetachment
		Blockers []string
	}{in.unsigned(), out.Blockers})
	return out, removeHost, removeRepo, nil
}

func (s *SQLiteStore) ReviewActiveScopeDetachment(ctx context.Context, in ActiveScopeDetachment) (ActiveScopeReview, error) {
	var out ActiveScopeReview
	if s == nil || ctx == nil || !s.ActiveTier1WriterBound() {
		return out, ErrTier1WriterAuthority
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil {
			return err
		}
		var err2 error
		out, _, _, err2 = checkActiveScopeDetachmentTx(tx, act, auth, in, s.now().UTC())
		return err2
	})
	return out, err
}

// DetachActiveScope removes a fully drained pool (and its unreferenced
// repository, group memberships, and host) from active placement while keeping
// every immutable profile, domain binding, job record, and audit entry.
func (s *SQLiteStore) DetachActiveScope(ctx context.Context, env Tier1WriterEnvelope, in ActiveScopeDetachment) (ActiveScopeReceipt, bool, int64, error) {
	var out ActiveScopeReceipt
	if env.Role != Tier1RoleOperator {
		return out, false, 0, ErrTier1WriterAuthority
	}
	if !validAdminText(in.Reason, 256) || !nonZeroDigest(in.Review) {
		return out, false, 0, ErrDenied
	}
	raw, err := json.Marshal(in)
	if err != nil || len(raw) > 8192 {
		return out, false, 0, ErrDenied
	}
	env.OpKind = "detach_active_scope"
	env.RequestDigest = evidenceDigest(raw)
	resp, replay, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		now := s.now().UTC()
		review, removeHost, removeRepo, err := checkActiveScopeDetachmentTx(tx, act, auth, in, s.now().UTC())
		if err != nil {
			return nil, err
		}
		if len(review.Blockers) > 0 {
			return nil, ErrActiveScopeBlocked
		}
		if review.Review != in.Review {
			return nil, ErrActiveScopeConflict
		}
		config, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return nil, err
		}
		oldPolicy, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return nil, err
		}
		next := oldPolicy
		next.Repositories = slices.Clone(oldPolicy.Repositories)
		next.Groups = slices.Clone(oldPolicy.Groups)
		repoIdx := slices.IndexFunc(next.Repositories, func(r BrokerRepositoryPolicy) bool { return r.ID == in.RepositoryID })
		if repoIdx < 0 {
			return nil, ErrActiveScopeConflict
		}
		repo := next.Repositories[repoIdx]
		pi := slices.IndexFunc(repo.Pools, func(p BrokerPoolPolicy) bool { return p.ID == in.PoolID })
		if pi < 0 {
			return nil, ErrActiveScopeConflict
		}
		repo.Pools = append(slices.Clone(repo.Pools[:pi]), repo.Pools[pi+1:]...)
		if removeRepo {
			if exists, err := hasRepositoryPauseLimits(tx); err != nil {
				return nil, err
			} else if exists {
				if _, err := tx.Exec("DELETE FROM repository_pause_limits WHERE repository_id=?", in.RepositoryID); err != nil {
					return nil, err
				}
			}
			next.Repositories = append(next.Repositories[:repoIdx], next.Repositories[repoIdx+1:]...)
		} else {
			next.Repositories[repoIdx] = repo
		}
		next.Groups, err = detachedScopeGroups(next.Groups, in, act.Spec, removeHost, removeRepo)
		if err != nil {
			return nil, err
		}
		if err := ValidateBrokerPolicy(next); err != nil {
			return nil, err
		}
		if err := checkGroupEdit(tx, oldPolicy, next, now); err != nil {
			return nil, err
		}
		if err := writeActiveBrokerPolicyTx(tx, oldPolicy, next, now); err != nil {
			return nil, err
		}
		delete(config.Pools, in.PoolID)
		if removeHost {
			if _, ok := config.Hosts[in.Host]; ok {
				if err := s.revokeAndTombstoneHostTx(ctx, tx, in.Host, in.Reason, false); err != nil {
					return nil, err
				}
			}
			delete(config.Hosts, in.Host)
			if exists, err := fleetHostBudgetTableExists(tx); err != nil {
				return nil, err
			} else if exists {
				if _, err := tx.Exec("DELETE FROM fleet_commissioned_host_budgets WHERE host=?", in.Host); err != nil {
					return nil, err
				}
			}
		}
		if err := storeConnectedHostConfig(tx, config); err != nil {
			return nil, err
		}
		rec := activeScopeExpansionRecord{Action: "detach", Detachment: &in, Generation: auth.Generation, RecordedAt: now}
		if err := insertActiveScopeExpansionTx(tx, in.PoolID, "detach", rec, env.OperationID, now); err != nil {
			return nil, err
		}
		out = ActiveScopeReceipt{OperationID: env.OperationID, Generation: auth.Generation, Action: "detach", Host: in.Host, RepositoryID: in.RepositoryID, PoolID: in.PoolID}
		return json.Marshal(out)
	})
	if err != nil {
		return ActiveScopeReceipt{}, false, 0, err
	}
	if err := json.Unmarshal(resp, &out); err != nil {
		return ActiveScopeReceipt{}, false, 0, ErrUncertain
	}
	out.AuditSequence = seq
	return out, replay, seq, nil
}

// A shared host may keep serving another outer group after losing its last
// route in this one. Check both promoted and prospective routes, ignoring
// detached identities preserved solely for their history.
func hasSiblingGroupRoute(spec Tier1ActivationSpec, in ActiveScopeDetachment) bool {
	sibling := func(host, group, pool string) bool {
		return host == in.Host && group == in.GroupID && pool != in.PoolID && !spec.IsPoolDetached(pool)
	}
	return slices.ContainsFunc(spec.Scopes, func(sc Tier1ScopePin) bool { return sibling(sc.Host, sc.GroupID, sc.PoolID) }) ||
		slices.ContainsFunc(spec.BirthScopes, func(b Tier1BirthScope) bool { return sibling(b.Scope.Host, b.Scope.GroupID, b.Scope.PoolID) })
}

// Removing a route must not revoke sibling placements or silently drop
// limits on unrelated members. A group with members needs a replacement
// host before its last server can be removed.
func detachedScopeGroups(groups []ServerGroup, in ActiveScopeDetachment, spec Tier1ActivationSpec, removeHost, removeRepo bool) ([]ServerGroup, error) {
	leaveGroup := !hasSiblingGroupRoute(spec, in)
	kept := make([]ServerGroup, 0, len(groups))
	dropped := map[string]bool{}
	for _, g := range groups {
		hadMembers := len(g.Pools)+len(g.Repositories) > 0
		if removeHost || leaveGroup && (g.ID == in.GroupID || g.ParentID == in.GroupID) {
			g.Hosts = removeString(g.Hosts, in.Host)
		}
		g.Pools = removeString(g.Pools, in.PoolID)
		if removeRepo {
			g.Repositories = removeString(g.Repositories, in.RepositoryID)
		}
		if len(g.Repositories)+len(g.Pools) == 0 && (hadMembers || len(g.Hosts) == 0) {
			dropped[g.ID] = true
			continue
		}
		if len(g.Hosts) == 0 {
			return nil, ErrActiveScopeBlocked
		}
		kept = append(kept, g)
	}
	for _, g := range kept {
		if dropped[g.ParentID] {
			return nil, ErrActiveScopeBlocked
		}
	}
	return kept, nil
}

func fleetHostBudgetTableExists(tx *sql.Tx) (bool, error) {
	var exists bool
	err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='fleet_commissioned_host_budgets')").Scan(&exists)
	return exists, err
}

func removeString(list []string, target string) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if v != target {
			out = append(out, v)
		}
	}
	return out
}
