//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// Tier1BirthScope authorizes reservation and physical birth of one original
// only. Its prospective owner fields are never native owner observations.
type Tier1BirthScope struct {
	Scope            dircommission.Scope    `json:"scope"`
	Authority        StockProviderAuthority `json:"authority"`
	BirthClientLeaf  string                 `json:"birth_client_leaf"`
	CommissionerSPKI string                 `json:"commissioner_spki_sha256"`
	SourceIdentity   string                 `json:"source_identity"`
	PoolFingerprint  string                 `json:"pool_fingerprint"`
	SizeProfile      string                 `json:"size_profile"`
	Resources        Resources              `json:"resources"`
	Execution        ExecutionImage         `json:"execution"`
	BootID           string                 `json:"boot_id"`
	ReceiptSHA256    string                 `json:"receipt_sha256"`
}

func (b Tier1BirthScope) digest(lineage string) string {
	b.ReceiptSHA256 = ""
	raw, _ := json.Marshal(b)
	return evidenceDigest(append([]byte("tier1-prospective-birth/v1\x00"+lineage+"\x00"), raw...))
}

func (spec Tier1ActivationSpec) PendingBirthScope(pool string) (Tier1BirthScope, bool) {
	if spec.IsPoolDetached(pool) {
		return Tier1BirthScope{}, false
	}
	for _, sc := range spec.Scopes {
		if sc.PoolID == pool {
			return Tier1BirthScope{}, false
		}
	}
	return spec.CommissionedBirthScope(pool)
}

// CommissionedBirthScope returns the original independently authorized
// identity even after promotion. A detached pool cannot initiate new work.
func (spec Tier1ActivationSpec) CommissionedBirthScope(pool string) (Tier1BirthScope, bool) {
	if spec.IsPoolDetached(pool) {
		return Tier1BirthScope{}, false
	}
	for _, b := range spec.BirthScopes {
		if b.Scope.PoolID == pool {
			return b, true
		}
	}
	return Tier1BirthScope{}, false
}

func (b Tier1BirthScope) valid(lineage string) bool {
	sc := b.Scope
	return sc.Valid() && b.BirthClientLeaf == sc.BirthClientLeaf && b.ReceiptSHA256 == b.digest(lineage) && routeUUID(b.BootID) && nonZeroDigest(b.CommissionerSPKI) &&
		nonZeroDigest(b.BirthClientLeaf) && b.BirthClientLeaf != sc.OwnerClientLeaf && b.BirthClientLeaf != sc.OwnerServerLeaf && nonZeroDigest(b.SourceIdentity) && nonZeroDigest(b.PoolFingerprint) &&
		b.Authority.Controller == sc.Controller && b.Authority.PoolID == sc.PoolID && bindingName(b.Authority.ProviderName) && nonZeroDigest(b.Authority.ClientFingerprint) &&
		profileName(b.SizeProfile) && b.Resources.CPU > 0 && b.Resources.CPU%1000 == 0 && b.Resources.RAM > 0 && b.Resources.Disk > 0 && b.Resources.Runners == 1 &&
		b.Execution.Name == "" && b.Execution.Controller == sc.Controller
}

// Pool daemons may share a measured host and boot. Every native principal
// and birth request is separately commissioned.
func (b Tier1BirthScope) sameBirthSite(other Tier1BirthScope) bool {
	a, c := b.Scope, other.Scope
	return b.BootID == other.BootID && a.Controller == c.Controller && a.Host == c.Host && a.HostIdentitySHA256 == c.HostIdentitySHA256 && a.OnboardingSHA256 == c.OnboardingSHA256
}

func validateBirthRoles(spec Tier1ActivationSpec, roles map[string]string, pools, stock map[string]bool) error {
	if len(spec.BirthScopes) == 0 {
		return nil
	}
	legacy := map[string]bool{}
	domains := map[string]bool{}
	for _, o := range spec.Owners {
		roles[o.OwnerClientLeaf] = "native"
		roles[o.OwnerServerLeaf] = "native"
		legacy[o.Host] = true
		domains[o.DomainID] = true
	}
	hosts := map[string]Tier1BirthScope{}
	keys := map[string]bool{}
	nativeKeys := map[string]bool{}
	epochs, scopes := map[string]bool{}, map[string]bool{}
	sites := map[string]bool{}
	for _, b := range spec.BirthScopes {
		sc := b.Scope
		if spec.ConcurrentDirPools {
			first := DirLaneIdentity{Controller: sc.Controller, GroupID: sc.GroupID, Host: sc.Host, Pool: sc.PoolID, Epoch: 1}
			if sc.RequestKey != first.AllocationID() {
				return ErrTier1NotActivated
			}
		}
		if !b.valid(spec.LineageID) || sc.Controller != spec.ControllerID || pools[sc.PoolID] || legacy[sc.Host] || keys[sc.RequestKey] {
			return ErrTier1NotActivated
		}
		leaves := []string{b.BirthClientLeaf, b.Authority.ClientFingerprint, sc.OwnerClientLeaf, sc.OwnerServerLeaf}
		if first, seen := hosts[sc.Host]; seen {
			if !first.sameBirthSite(b) {
				return ErrTier1NotActivated
			}
		} else {
			if sites[sc.HostIdentitySHA256] {
				return ErrTier1NotActivated
			}
			sites[sc.HostIdentitySHA256] = true
			hosts[sc.Host] = b
		}
		if domains[sc.DomainID] || nativeKeys[sc.NativeServerKey] || epochs[sc.OwnerIncarnation] || scopes[sc.OwnerScopeSHA256] {
			return ErrTier1NotActivated
		}
		domains[sc.DomainID] = true
		nativeKeys[sc.NativeServerKey] = true
		epochs[sc.OwnerIncarnation] = true
		scopes[sc.OwnerScopeSHA256] = true
		for _, leaf := range leaves {
			if roles[leaf] != "" || stock[leaf] {
				return ErrTier1NotActivated
			}
			roles[leaf] = "commissioned"
		}
		keys[sc.RequestKey] = true
		pools[sc.PoolID] = true
	}
	if len(legacy)+len(hosts) > 64 {
		return ErrTier1NotActivated
	}
	return nil
}

// The optional catalog must be complete. Historical v32/v33 ledgers without
// prospective enrollment never require these objects, or acquire them on read.
func birthReceiptCatalog(table string) observationCatalog {
	return observationCatalog{table, []string{
		"CREATE TABLE " + table + " (pool TEXT PRIMARY KEY NOT NULL, payload TEXT NOT NULL CHECK(length(payload)<=16384), receipt TEXT NOT NULL UNIQUE CHECK(length(receipt)=64), sequence INTEGER NOT NULL UNIQUE REFERENCES audit(sequence)) STRICT",
		"CREATE TRIGGER " + table + "_immutable BEFORE UPDATE ON " + table + " BEGIN SELECT RAISE(ABORT,'birth receipt immutable'); END",
		"CREATE TRIGGER " + table + "_permanent BEFORE DELETE ON " + table + " BEGIN SELECT RAISE(ABORT,'birth receipt permanent'); END",
	}}
}

const unpromotedBirthPools = " IN (SELECT pool FROM tier1_dir_birth_enrollments EXCEPT SELECT pool FROM tier1_dir_birth_promotions)"

var birthHoldTriggers = map[string]string{
	"birth_requires_real_owner_for_grant":     "CREATE TRIGGER birth_requires_real_owner_for_grant BEFORE INSERT ON broker_grants WHEN json_extract(NEW.payload,'$.authority.pool_id')" + unpromotedBirthPools + " BEGIN SELECT RAISE(ABORT,'prospective pool lacks physical owner'); END",
	"birth_requires_real_owner_for_placement": "CREATE TRIGGER birth_requires_real_owner_for_placement BEFORE INSERT ON reservations WHEN NEW.pool" + unpromotedBirthPools + " BEGIN SELECT RAISE(ABORT,'prospective pool lacks physical owner'); END",
}

func checkBirthCatalog(tx *sql.Tx, create bool) error {
	first := birthReceiptCatalog("tier1_dir_birth_enrollments")
	second := birthReceiptCatalog("tier1_dir_birth_promotions")
	hasFirst, err := first.check(tx, false)
	if err != nil {
		return err
	}
	hasSecond, err := second.check(tx, false)
	if err != nil {
		return err
	}
	if hasFirst != hasSecond || !hasFirst && !create {
		return ErrTier1NotActivated
	}
	if !hasFirst {
		for _, c := range []observationCatalog{first, second} {
			if _, err = c.check(tx, true); err != nil {
				return err
			}
		}
		for _, ddl := range birthHoldTriggers {
			if _, err = tx.Exec(ddl); err != nil {
				return err
			}
		}
	}
	for _, catalog := range []observationCatalog{scopedBirthDomains, scopedBirthEpochs} {
		ok, err := catalog.check(tx, create && !hasFirst)
		if err != nil || !ok {
			return ErrTier1NotActivated
		}
	}
	for name, want := range birthHoldTriggers {
		var actual string
		if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE type='trigger' AND name=?", name).Scan(&actual) != nil || actual != want {
			return ErrTier1NotActivated
		}
	}
	return nil
}

func verifyPreparedBirth(tx *sql.Tx, lineage string, b Tier1BirthScope) error {
	if !b.valid(lineage) || checkBirthCatalog(tx, false) != nil {
		return ErrTier1NotActivated
	}
	var raw, receipt string
	var seq int64
	err := tx.QueryRow("SELECT payload,receipt,sequence FROM tier1_dir_birth_enrollments WHERE pool=?", b.Scope.PoolID).Scan(&raw, &receipt, &seq)
	canonical, _ := json.Marshal(b)
	if err != nil || string(canonical) != raw || receipt != b.ReceiptSHA256 || !nativeAuditMatches(tx, seq, "dir_birth_prepared", receipt) {
		return ErrTier1NotActivated
	}
	return nil
}

func freshBirth(now, at time.Time) bool {
	return !at.IsZero() && !at.After(now) && now.Sub(at) <= 30*time.Second
}

func (b Tier1BirthScope) matchesStock(o stockidentity.Observation) bool {
	f := o.Facts()
	return o.Valid() && o.ControllerID() == b.Scope.Controller && o.SourceIdentity() == b.SourceIdentity && f.Fingerprint() == b.PoolFingerprint &&
		f.Pool == b.Scope.PoolID && f.Repository == b.Scope.RepositoryID && f.Provider == b.Authority.ProviderName && f.Flavor == b.Execution.Flavor && f.Image == b.Execution.Image && f.OSArch == b.Execution.Arch
}

func (b Tier1BirthScope) matchesPolicy(p nativeapi.Policy) bool {
	sc, e, r := b.Scope, b.Execution, b.Resources
	return p.GuardedDir() && p.Controller() == sc.Controller && p.Host() == sc.Host && p.DomainID() == sc.DomainID && p.Digest() == sc.PolicyDigest &&
		p.ValidateAllocation(nativeapi.Allocation{Controller: sc.Controller, Host: sc.Host, Pool: sc.PoolID, Name: "profile-validation", RequestKey: executionKey(ExecutionImage{Controller: sc.Controller, Name: "profile-validation"}, sc.PoolID), CPU: r.CPU, RAM: r.RAM, Disk: r.Disk, Runners: r.Runners, Flavor: e.Flavor, Image: e.Image, Fingerprint: e.Fingerprint, Type: e.Type, Arch: e.Arch, Profiles: e.Profiles}) == nil
}

// PrepareDirBirthScope records the original read-only commissioning exchange,
// current stock pool facts and saved profile on the same pre-migration ledger.
func (s *SQLiteStore) PrepareDirBirthScope(ctx context.Context, host dircommission.Observation, stock stockidentity.Observation, r BrokerPoolProfileRequest, policy nativeapi.Policy, birthClientLeaf string) (Tier1BirthScope, error) {
	if s == nil || s.ActiveTier1WriterBound() || !nonZeroDigest(s.runtimeID) || !host.Valid() || !stock.Valid() || r.ExpectedProfileSequence != 0 {
		return Tier1BirthScope{}, ErrTier1NotActivated
	}
	var b Tier1BirthScope
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		var err error
		b, err = prepareDirBirthScopeTx(tx, s.runtimeID, s.now().UTC(), host, stock, r, policy, birthClientLeaf, nil)
		return err
	})
	if err != nil {
		return Tier1BirthScope{}, err
	}
	return b, nil
}

// NewProspectiveBirthScope derives the exact canonical birth receipt candidate
// from fresh host and stock observations. It confers no authority until the
// store verifies and persists it inside a transaction.
func NewProspectiveBirthScope(lineage string, host dircommission.Observation, stock stockidentity.Observation, r BrokerPoolProfileRequest, resources Resources) Tier1BirthScope {
	b := Tier1BirthScope{Scope: host.Scope(), Authority: r.Authority, BirthClientLeaf: host.Scope().BirthClientLeaf, CommissionerSPKI: host.ServerSPKI(), SourceIdentity: r.SourceIdentity, PoolFingerprint: stock.Facts().Fingerprint(), SizeProfile: r.SizeProfile, Execution: r.Execution, BootID: host.BootID(), Resources: resources}
	b.Execution.Profiles = slices.Clone(r.Execution.Profiles)
	b.Resources.Runners = 1
	b.ReceiptSHA256 = b.digest(lineage)
	return b
}

func prepareDirBirthScopeTx(tx *sql.Tx, lineage string, now time.Time, host dircommission.Observation, stock stockidentity.Observation, r BrokerPoolProfileRequest, policy nativeapi.Policy, birthClientLeaf string, active *Tier1ActivationSpec) (Tier1BirthScope, error) {
	b := NewProspectiveBirthScope(lineage, host, stock, r, Resources{Runners: 1})
	config, _, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return Tier1BirthScope{}, err
	}
	if !slices.Contains(config.Pools[b.Scope.PoolID].Hosts, b.Scope.Host) || !freshBirth(now, host.ObservedAt()) || !freshBirth(now, stock.ObservedAt()) || !b.matchesStock(stock) {
		return Tier1BirthScope{}, fmt.Errorf("birth pool assignment, freshness, or stock identity: %w", ErrTier1NotActivated)
	}
	if err := tx.QueryRow("SELECT cpu,ram,disk FROM profiles WHERE name=?", r.SizeProfile).Scan(&b.Resources.CPU, &b.Resources.RAM, &b.Resources.Disk); err != nil {
		return Tier1BirthScope{}, ErrBrokerProfile
	}
	if retired, err := profileRetiredTx(tx, r.SizeProfile); err != nil || retired || r.ExpectedResources != (Resources{}) && r.ExpectedResources != b.Resources {
		return Tier1BirthScope{}, ErrBrokerProfile
	}
	b.ReceiptSHA256 = b.digest(lineage)
	if !b.valid(lineage) || !b.matchesPolicy(policy) {
		return Tier1BirthScope{}, fmt.Errorf("birth receipt validity or native policy: %w", ErrTier1NotActivated)
	}
	if err := checkBirthCatalog(tx, true); err != nil {
		return Tier1BirthScope{}, err
	}
	var receipt string
	err = tx.QueryRow("SELECT receipt FROM tier1_dir_birth_enrollments WHERE pool=?", b.Scope.PoolID).Scan(&receipt)
	if err == nil {
		return Tier1BirthScope{}, verifyPreparedBirth(tx, lineage, b)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Tier1BirthScope{}, err
	}
	prepared, err := readPreparedBirthRows(tx, lineage)
	if err != nil {
		return Tier1BirthScope{}, err
	}
	if len(prepared) >= 128 {
		return Tier1BirthScope{}, ErrTier1NotActivated
	}
	if active == nil {
		if validateBirthRoles(Tier1ActivationSpec{ControllerID: b.Scope.Controller, LineageID: lineage, BirthScopes: append(prepared, b)}, map[string]string{}, map[string]bool{}, map[string]bool{}) != nil {
			return Tier1BirthScope{}, ErrTier1NotActivated
		}
		var occupied bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM broker_pool_profiles WHERE pool=? UNION ALL SELECT 1 FROM native_domain_bindings WHERE host=? OR domain_id=? UNION ALL SELECT 1 FROM host_bindings WHERE host=? UNION ALL SELECT 1 FROM reservations WHERE host=? UNION ALL SELECT 1 FROM inventory WHERE host=? UNION ALL SELECT 1 FROM host_binding_history_exclusions WHERE host=?)", b.Scope.PoolID, b.Scope.Host, b.Scope.DomainID, b.Scope.Host, b.Scope.Host, b.Scope.Host, b.Scope.Host).Scan(&occupied); err != nil || occupied {
			return Tier1BirthScope{}, ErrTier1NotActivated
		}
	} else {
		if err := validateActiveBirthCandidate(tx, lineage, *active, b); err != nil {
			return Tier1BirthScope{}, err
		}
	}
	seq, err := nativeAuditSequence(tx, "dir_birth_prepared", b.ReceiptSHA256, now)
	if err != nil {
		return Tier1BirthScope{}, err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return Tier1BirthScope{}, err
	}
	_, err = tx.Exec("INSERT INTO tier1_dir_birth_enrollments(pool,payload,receipt,sequence)VALUES(?,?,?,?)", b.Scope.PoolID, string(raw), b.ReceiptSHA256, seq)
	return b, err
}

// Each promotion attaches a physically observed original to one prospective
// receipt. Its enrollment and profile revisions remain immutable.
type dirBirthPromotion struct {
	Prepared            string `json:"prepared"`
	Allocation          string `json:"allocation"`
	Route               string `json:"route"`
	DomainSequence      int64  `json:"domain_sequence"`
	ProfileSequence     int64  `json:"profile_sequence"`
	ReservationSequence int64  `json:"reservation_sequence"`
	Generation          uint64 `json:"generation"`
}

func loadBirthPromotion(tx *sql.Tx, b Tier1BirthScope) (dirBirthPromotion, bool, error) {
	var promotion dirBirthPromotion
	var raw, digest string
	var sequence int64
	err := tx.QueryRow("SELECT payload,receipt,sequence FROM tier1_dir_birth_promotions WHERE pool=?", b.Scope.PoolID).Scan(&raw, &digest, &sequence)
	if errors.Is(err, sql.ErrNoRows) {
		return promotion, false, nil
	}
	if err != nil || json.Unmarshal([]byte(raw), &promotion) != nil || evidenceDigest([]byte(raw)) != digest || !nativeAuditMatches(tx, sequence, "dir_birth_promoted", digest) {
		return promotion, false, ErrTier1NotActivated
	}
	canonical, _ := json.Marshal(promotion)
	if string(canonical) != raw || promotion.Prepared != b.ReceiptSHA256 || !nonZeroDigest(promotion.Allocation) || !nonZeroDigest(promotion.Route) || promotion.DomainSequence < 1 || promotion.ProfileSequence <= promotion.DomainSequence || promotion.ReservationSequence < 1 || promotion.Generation < 1 {
		return promotion, false, ErrTier1NotActivated
	}
	return promotion, true, nil
}

// Only the on-disk activation payload is hashed and replayed. This derived
// view adds real native authorities proven by the immutable promotion chain.
func applyBirthPromotions(tx *sql.Tx, spec *Tier1ActivationSpec) error {
	for _, b := range spec.BirthScopes {
		// applyEnrolledScopes has verified the original receipt and any
		// permanent renewal before deriving this effective scope.
		p, ok, err := loadBirthPromotion(tx, b)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		sc := b.Scope
		domain, err := nativeDomainRecord(tx, p.DomainSequence)
		if err != nil || domain.Spec.Controller != sc.Controller || domain.Spec.Host != sc.Host || domain.Spec.DomainID != sc.DomainID || domain.Spec.PolicyDigest != sc.PolicyDigest ||
			domain.Spec.OwnerClientLeaf != sc.OwnerClientLeaf || domain.Spec.OwnerServerLeaf != sc.OwnerServerLeaf {
			return ErrTier1NotActivated
		}
		var raw, fingerprint string
		if err := tx.QueryRow("SELECT payload,payload_hash FROM broker_pool_profiles WHERE record_sequence=? AND previous_sequence=0 AND pool=?", p.ProfileSequence, sc.PoolID).Scan(&raw, &fingerprint); err != nil {
			return ErrTier1NotActivated
		}
		var profile BrokerPoolProfile
		if json.Unmarshal([]byte(raw), &profile) != nil || !validBrokerProfile(profile) || profile.Sequence != p.ProfileSequence || profile.Previous != 0 || profile.Pool != sc.PoolID || profile.Repository != sc.RepositoryID ||
			profile.Authority != b.Authority || profile.Resources != b.Resources || profile.SourceIdentity != b.SourceIdentity || profile.PoolFingerprint != b.PoolFingerprint || profile.SizeProfile != b.SizeProfile ||
			!reflect.DeepEqual(profile.Execution, b.Execution) || !slices.Equal(profile.Domains, []BrokerProfileDomain{{Sequence: p.DomainSequence, HostBindingSequence: domain.Spec.HostBindingSequence, Host: sc.Host, DomainID: sc.DomainID, PolicyDigest: sc.PolicyDigest}}) {
			return ErrTier1NotActivated
		}
		canonical, hash, err := grantHash(profile)
		if err != nil || canonical != raw || hash != fingerprint || !nativeAuditMatches(tx, p.ProfileSequence, "broker_profile_recorded", sc.PoolID) {
			return ErrTier1NotActivated
		}
		spec.Owners = append(spec.Owners, Tier1OwnerIdentityPin{PoolID: sc.PoolID, Host: sc.Host, DomainBindingSequence: p.DomainSequence, DomainID: sc.DomainID, PolicyDigest: sc.PolicyDigest, OwnerClientLeaf: sc.OwnerClientLeaf, OwnerServerLeaf: sc.OwnerServerLeaf})
		spec.Scopes = append(spec.Scopes, Tier1ScopePin{GroupID: sc.GroupID, RepositoryID: sc.RepositoryID, PoolID: sc.PoolID, Host: sc.Host, Authority: b.Authority, StorageBackend: nativeidentity.DirStorageBackend})
	}
	return nil
}

func (b Tier1BirthScope) matchesOriginal(pin GuardedDirRoute, o nativeidentity.Observation, e nativeidentity.OwnerEpochObservation) bool {
	a, sc, actual, epoch := pin.Allocation, b.Scope, o.Record(), e.Record()
	return pin.ValidDeployed() && a.Staged() && pin.PreviousAllocationSHA == "" && a.ID == sc.RequestKey && a.Host == sc.Host && a.Controller == sc.Controller && a.GroupID == sc.GroupID &&
		a.GARMPoolID == sc.PoolID && a.RepositoryID == sc.RepositoryID && a.BootID == b.BootID && a.DomainID == sc.DomainID && a.PolicyDigest == sc.PolicyDigest &&
		a.OwnerIncarnation == sc.OwnerIncarnation && a.OwnerScopeSHA256 == sc.OwnerScopeSHA256 && a.NativeServerKey == sc.NativeServerKey && pin.MatchesOwnerEpoch(e) &&
		o.Valid() && actual.DomainID == sc.DomainID && actual.PolicyDigest == sc.PolicyDigest && actual.OwnerClientLeaf == sc.OwnerClientLeaf && actual.OwnerServerLeaf == sc.OwnerServerLeaf &&
		actual.NativeServerKey == sc.NativeServerKey && actual.NativeScope == a.NativeScope && actual.NativeOrigin == a.NativeOrigin && actual.NativeServerVersion == nativeidentity.DirIncusVersion &&
		epoch.OwnerClientLeaf == actual.OwnerClientLeaf && epoch.OwnerServerLeaf == actual.OwnerServerLeaf && epoch.NativeServerName == actual.NativeServerName
}

func (s *SQLiteStore) bindFirstBirthHost(tx *sql.Tx, host string, o nativeidentity.Observation, now time.Time) (HostBinding, error) {
	binding, err := ObservedNativeHostBinding(host, o)
	if err != nil {
		return HostBinding{}, err
	}
	var occupied bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM host_binding_history_exclusions WHERE host=? UNION ALL SELECT 1 FROM reservations WHERE host=? UNION ALL SELECT 1 FROM inventory WHERE host=? UNION ALL SELECT 1 FROM host_bindings WHERE host=?)`, host, host, host, host).Scan(&occupied)
	if err != nil || occupied {
		return HostBinding{}, ErrLegacyHostBinding
	}
	binding.Sequence, err = nativeAuditSequence(tx, "host_identity_bound", host, now)
	if err != nil {
		return HostBinding{}, err
	}
	_, err = tx.Exec("INSERT INTO host_bindings(host,server_key,origin,scope,server_name,server_version,bound_sequence,bound_at)VALUES(?,?,?,?,?,?,?,?)", host, binding.ServerKeyFingerprint, binding.OriginFingerprint, binding.ScopeFingerprint, binding.ServerName, binding.ServerVersion, binding.Sequence, binding.ObservedAt.UTC().Format(time.RFC3339Nano))
	return binding, err
}

// VerifyPromotedDirBirthRoute ties prospective dispatch to the exact first
// allocation durably promoted and enrolled by the writer. It does not issue a
// grant or replace any live owner, custody, fence, or placement check.
func (s *SQLiteStore) VerifyPromotedDirBirthRoute(ctx context.Context, route GuardedDirRoute, onboardingSHA string, repositoryID int64) error {
	a := route.Allocation
	if s == nil || ctx == nil || !s.ActiveTier1WriterBound() || !route.ValidDeployed() ||
		!a.Staged() || route.PreviousAllocationSHA != "" || !nonZeroDigest(onboardingSHA) || repositoryID <= 0 {
		return ErrGuardedDirLifecycle
	}
	raw, err := json.Marshal(route)
	if err != nil {
		return err
	}
	return s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Status != "active" || auth.GrantsPaused {
			return ErrGuardedDirLifecycle
		}
		b, ok := act.Spec.CommissionedBirthScope(a.GARMPoolID)
		if !ok || b.Scope.RequestKey != a.RequestKey || b.Scope.Host != a.Host || b.Scope.GroupID != a.GroupID ||
			b.Scope.Controller != a.Controller || b.Scope.RepositoryID != a.RepositoryID ||
			b.Scope.RepositoryNumericID != repositoryID || b.Scope.OnboardingSHA256 != onboardingSHA || b.BootID != a.BootID {
			return ErrGuardedDirLifecycle
		}
		proof, promoted, err := loadBirthPromotion(tx, b)
		if err != nil || !promoted || proof.Generation != auth.Generation || proof.Allocation != a.Digest() ||
			proof.Route != evidenceDigest(raw) || !guardedDirRouteMatches(act, route, "", nil) {
			return ErrGuardedDirLifecycle
		}
		current, _, err := latestDirGeneration(tx, a)
		if err != nil || current != route {
			return ErrGuardedDirLifecycle
		}
		return nil
	})
}

// PromoteDirBirthScope joins the separately authenticated stock and physical
// owner for the exact first reserved allocation. The caller verifies its
// independent physical fence and storage custody immediately before this call.
// Guarded dispatch requires a subsequent fresh owner challenge and durable
// generation enrollment even after these first native records have committed.
func (s *SQLiteStore) PromoteDirBirthScope(ctx context.Context, generation uint64, peer string, pin GuardedDirRoute, owner nativeidentity.Observation, epoch nativeidentity.OwnerEpochObservation, stock stockidentity.Observation, policy nativeapi.Policy) error {
	if s == nil || !s.ActiveTier1WriterBound() || generation == 0 || !nonZeroDigest(peer) {
		return ErrTier1WriterAuthority
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Generation != generation {
			return ErrTier1WriterAuthority
		}
		var b Tier1BirthScope
		for _, item := range act.Spec.BirthScopes {
			if item.Scope.PoolID == pin.Allocation.GARMPoolID {
				b = item
				break
			}
		}
		now := s.now().UTC()
		if b.BirthClientLeaf != peer || !b.matchesOriginal(pin, owner, epoch) || !b.matchesStock(stock) || !b.matchesPolicy(policy) ||
			!freshBirth(now, stock.ObservedAt()) || !freshBirth(now, owner.ObservedAt()) || !activeGrantOwnerFresh(tx, now, epoch) {
			return ErrGuardedDirLifecycle
		}
		rawRoute, err := json.Marshal(pin)
		if err != nil {
			return err
		}
		routeSHA := evidenceDigest(rawRoute)
		prev, promoted, err := loadBirthPromotion(tx, b)
		if err != nil {
			return err
		}
		if promoted {
			if prev.Allocation != pin.Allocation.Digest() || prev.Route != routeSHA || prev.Generation != generation {
				return ErrTier1OperationConflict
			}
			return nil
		}
		if auth.GrantsPaused {
			return ErrTier1GrantsPaused
		}
		sc := b.Scope
		row, err := scanDirLaneReservation(tx.QueryRow("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE request_key=?", sc.RequestKey))
		if err != nil || !row.Valid() || row.Epoch != 1 || row.Generation != generation || row.Controller != sc.Controller || row.Host != sc.Host || row.GroupID != sc.GroupID || row.Pool != sc.PoolID || row.RepositoryNumericID != sc.RepositoryNumericID || row.State != "reserved" {
			return ErrGuardedDirLifecycle
		}
		var size Resources
		if tx.QueryRow("SELECT cpu,ram,disk,runners FROM guarded_dir_lane_resources WHERE lane_id=?", row.LaneID).Scan(&size.CPU, &size.RAM, &size.Disk, &size.Runners) != nil || size != b.Resources || !DiskChargeCoversBacking(size.Disk, pin.Allocation.AllocatedBytes) {
			return ErrGuardedDirLifecycle
		}
		config, ready, _, _, err := sqliteMetadata(tx)
		if err != nil || !ready || !sqliteObservationsFresh(config, now) || !slices.Contains(config.Pools[sc.PoolID].Hosts, sc.Host) {
			return ErrReconciliation
		}
		var saved Resources
		saved.Runners = 1
		if err := tx.QueryRow("SELECT cpu,ram,disk FROM profiles WHERE name=?", b.SizeProfile).Scan(&saved.CPU, &saved.RAM, &saved.Disk); err != nil || saved != size {
			return ErrBrokerProfile
		}
		if retired, err := profileRetiredTx(tx, b.SizeProfile); err != nil || retired {
			return ErrBrokerProfile
		}
		sibling := false
		for _, other := range act.Spec.BirthScopes {
			if other.Scope.PoolID == sc.PoolID || other.Scope.Host != sc.Host {
				continue
			}
			_, promoted, err := loadBirthPromotion(tx, other)
			if err != nil {
				return err
			}
			if promoted {
				if !other.sameBirthSite(b) {
					return ErrTier1NotActivated
				}
				sibling = true
				break
			}
		}
		var host HostBinding
		var dom NativeDomainBinding
		if sibling {
			host, dom, err = recordScopedBirthDomain(tx, b, owner, now)
		} else {
			host, err = s.bindFirstBirthHost(tx, sc.Host, owner, now)
			if err == nil {
				dom, err = s.enrollNativeDomainTx(tx, NativeDomainSpec{Controller: sc.Controller, Host: sc.Host, HostBindingSequence: host.Sequence, DomainID: sc.DomainID, PolicyDigest: sc.PolicyDigest, OwnerClientLeaf: sc.OwnerClientLeaf, OwnerServerLeaf: sc.OwnerServerLeaf}, owner)
			}
		}
		if err != nil {
			return err
		}
		seq, err := nativeAuditSequence(tx, "broker_profile_recorded", sc.PoolID, now)
		if err != nil {
			return err
		}
		profile := BrokerPoolProfile{Sequence: seq, Pool: sc.PoolID, Repository: sc.RepositoryID, SourceIdentity: b.SourceIdentity, PoolFingerprint: b.PoolFingerprint, SizeProfile: b.SizeProfile, ObservedAt: stock.ObservedAt(), Authority: b.Authority, Resources: b.Resources, Execution: b.Execution, Domains: []BrokerProfileDomain{{Sequence: dom.Sequence, HostBindingSequence: host.Sequence, Host: sc.Host, DomainID: sc.DomainID, PolicyDigest: sc.PolicyDigest}}}
		if !validBrokerProfile(profile) {
			return ErrBrokerProfile
		}
		raw, digest, err := grantHash(profile)
		if err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO broker_pool_profiles(record_sequence,pool,previous_sequence,payload,payload_hash)VALUES(?,?,0,?,?)", seq, sc.PoolID, raw, digest); err != nil {
			return err
		}
		promotion := dirBirthPromotion{Prepared: b.ReceiptSHA256, Allocation: pin.Allocation.Digest(), Route: routeSHA, DomainSequence: dom.Sequence, ProfileSequence: seq, ReservationSequence: row.Sequence, Generation: generation}
		doc, err := json.Marshal(promotion)
		if err != nil {
			return err
		}
		id := evidenceDigest(doc)
		seq, err = nativeAuditSequence(tx, "dir_birth_promoted", id, now)
		if err != nil {
			return err
		}
		_, err = tx.Exec("INSERT INTO tier1_dir_birth_promotions(pool,payload,receipt,sequence)VALUES(?,?,?,?)", sc.PoolID, string(doc), id, seq)
		return err
	})
}

// PreparedDirBirthScopes returns the original public receipts for the same
// ledger, including after a client lost the registration acknowledgement.
func (s *SQLiteStore) PreparedDirBirthScopes(ctx context.Context) ([]Tier1BirthScope, error) {
	out := []Tier1BirthScope{}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var present bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE tbl_name IN ('tier1_dir_birth_enrollments','tier1_dir_birth_promotions'))").Scan(&present); err != nil || !present {
			return err
		}
		if err := checkBirthCatalog(tx, false); err != nil {
			return err
		}
		var readErr error
		out, readErr = readPreparedBirthRows(tx, s.runtimeID)
		return readErr
	})
	return out, err
}

func readPreparedBirthRows(tx *sql.Tx, lineage string) ([]Tier1BirthScope, error) {
	out := []Tier1BirthScope{}
	rows, err := tx.Query("SELECT payload FROM tier1_dir_birth_enrollments ORDER BY pool")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		var b Tier1BirthScope
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if len(out) >= 128 || json.Unmarshal([]byte(raw), &b) != nil || verifyPreparedBirth(tx, lineage, b) != nil {
			return nil, ErrTier1NotActivated
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
