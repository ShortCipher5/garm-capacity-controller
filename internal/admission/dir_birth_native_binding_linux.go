//go:build linux

package admission

import (
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// These additive records keep legacy original host/domain bindings permanent.
// A secondary daemon has an independent native scope on the same physical
// budget; a route cannot inherit another daemon's certificate or epoch.
var scopedBirthDomains = observationCatalog{"dir_birth_native_domains", []string{
	`CREATE TABLE dir_birth_native_domains (pool TEXT PRIMARY KEY NOT NULL REFERENCES tier1_dir_birth_enrollments(pool), host TEXT NOT NULL, native_key TEXT UNIQUE NOT NULL, domain_id TEXT UNIQUE NOT NULL, host_seq INTEGER UNIQUE NOT NULL REFERENCES audit(sequence), host_payload TEXT NOT NULL, host_sha TEXT UNIQUE NOT NULL, domain_seq INTEGER UNIQUE NOT NULL REFERENCES audit(sequence), domain_payload TEXT NOT NULL, domain_sha TEXT UNIQUE NOT NULL) STRICT`,
	`CREATE TRIGGER dir_birth_domain_immutable BEFORE UPDATE ON dir_birth_native_domains BEGIN SELECT RAISE(ABORT,'scoped native domain immutable'); END`,
	`CREATE TRIGGER dir_birth_domain_permanent BEFORE DELETE ON dir_birth_native_domains BEGIN SELECT RAISE(ABORT,'scoped native domain permanent'); END`,
}}
var scopedBirthEpochs = observationCatalog{"dir_birth_native_epochs", []string{
	`CREATE TABLE dir_birth_native_epochs (domain_binding_sequence INTEGER PRIMARY KEY NOT NULL REFERENCES dir_birth_native_domains(domain_seq),domain_id TEXT UNIQUE NOT NULL REFERENCES dir_birth_native_domains(domain_id),owner_scope_sha256 TEXT UNIQUE NOT NULL,owner_incarnation TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,payload_hash TEXT NOT NULL,record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)) STRICT`,
	`CREATE TRIGGER dir_birth_epoch_immutable BEFORE UPDATE ON dir_birth_native_epochs BEGIN SELECT RAISE(ABORT,'scoped native epoch immutable'); END`,
	`CREATE TRIGGER dir_birth_epoch_permanent BEFORE DELETE ON dir_birth_native_epochs BEGIN SELECT RAISE(ABORT,'scoped native epoch permanent'); END`,
}}

func hasScopedBirthDomains(tx *sql.Tx) (bool, error) {
	var found bool
	err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='dir_birth_native_domains' AND type='table')").Scan(&found)
	return found, err
}

func recordScopedBirthDomain(tx *sql.Tx, b Tier1BirthScope, o nativeidentity.Observation, now time.Time) (HostBinding, NativeDomainBinding, error) {
	sc := b.Scope
	host, err := ObservedNativeHostBinding(sc.Host, o)
	if err != nil {
		return host, NativeDomainBinding{}, err
	}
	var collisions bool
	err = tx.QueryRow(`SELECT EXISTS(
 SELECT 1 FROM host_bindings WHERE server_key=:key OR origin=:origin OR scope=:scope
 UNION ALL SELECT 1 FROM native_domain_bindings WHERE domain_id=:domain
 OR json_extract(payload,'$.spec.owner_client_leaf') IN (:client,:server)
 OR json_extract(payload,'$.spec.owner_server_leaf') IN (:client,:server)
 UNION ALL SELECT 1 FROM stock_provider_origins WHERE json_extract(payload,'$.authority.client_fingerprint') IN (:client,:server)
 UNION ALL SELECT 1 FROM original_preparations WHERE json_extract(payload,'$.source.client_fingerprint') IN (:client,:server)
 UNION ALL SELECT 1 FROM broker_pool_profiles WHERE json_extract(payload,'$.Authority.client_fingerprint') IN (:client,:server))`,
		sql.Named("key", host.ServerKeyFingerprint), sql.Named("origin", host.OriginFingerprint), sql.Named("scope", host.ScopeFingerprint),
		sql.Named("domain", sc.DomainID), sql.Named("client", sc.OwnerClientLeaf), sql.Named("server", sc.OwnerServerLeaf)).Scan(&collisions)

	if err != nil || collisions {
		return host, NativeDomainBinding{}, ErrHostBinding
	}
	host.Sequence, err = nativeAuditSequence(tx, "dir_birth_native_host_bound", sc.PoolID, now)
	if err != nil {
		return host, NativeDomainBinding{}, err
	}
	seq, err := nativeAuditSequence(tx, "dir_birth_native_domain_bound", sc.DomainID, now)
	if err != nil {
		return host, NativeDomainBinding{}, err
	}
	dom := NativeDomainBinding{Spec: NativeDomainSpec{Controller: sc.Controller, Host: sc.Host, HostBindingSequence: host.Sequence, DomainID: sc.DomainID, PolicyDigest: sc.PolicyDigest, OwnerClientLeaf: sc.OwnerClientLeaf, OwnerServerLeaf: sc.OwnerServerLeaf}, Sequence: seq, EnrolledAt: now}
	rawHost, h, err := nativeJSON(host)
	if err != nil {
		return host, dom, err
	}
	rawDomain, d, err := nativeJSON(dom)
	if err != nil {
		return host, dom, err
	}
	_, err = tx.Exec("INSERT INTO dir_birth_native_domains VALUES(?,?,?,?,?,?,?,?,?,?)", sc.PoolID, sc.Host, sc.NativeServerKey, sc.DomainID, host.Sequence, rawHost, h, seq, rawDomain, d)
	return host, dom, err
}

// OwnerForPool resolves the physical owner inside the exact activated route.
// A legacy unscoped owner is eligible only when the activation names its host
// and pool. New owner identities are always qualified by pool.
func (spec Tier1ActivationSpec) OwnerForPool(host, pool string) (Tier1OwnerIdentityPin, bool) {
	if spec.IsPoolDetached(pool) {
		return Tier1OwnerIdentityPin{}, false
	}
	valid := false
	for _, sc := range spec.Scopes {
		if sc.Host == host && sc.PoolID == pool {
			valid = true
			break
		}
	}
	if !valid {
		return Tier1OwnerIdentityPin{}, false
	}
	var selected Tier1OwnerIdentityPin
	for _, o := range spec.Owners {
		if o.Host != host || o.PoolID != "" && o.PoolID != pool {
			continue
		}
		if selected.Host != "" {
			return Tier1OwnerIdentityPin{}, false
		}
		selected = o
	}
	return selected, selected.Host != ""
}

const baseHostBindingSelect = "SELECT host,server_key,origin,scope,server_name,server_version,bound_sequence,bound_at FROM host_bindings "

func scopedNativeHost(tx *sql.Tx, predicate string, arg any) (HostBinding, error) {
	var b HostBinding
	var pool, host, nativeKey, raw, digest string
	var seq int64
	err := tx.QueryRow("SELECT pool,host,native_key,host_seq,host_payload,host_sha FROM dir_birth_native_domains WHERE "+predicate, arg).Scan(&pool, &host, &nativeKey, &seq, &raw, &digest)
	if err != nil {
		return b, err
	}
	if json.Unmarshal([]byte(raw), &b) != nil || !validHostBinding(b) || b.Sequence != seq || b.Host != host || b.ServerKeyFingerprint != nativeKey || !nativeAuditMatches(tx, seq, "dir_birth_native_host_bound", pool) {
		return HostBinding{}, ErrHostBinding
	}
	canonical, h, err := nativeJSON(b)
	if err != nil || canonical != raw || h != digest {
		return HostBinding{}, ErrHostBinding
	}
	return b, nil
}

func birthRouteHostBindingTx(tx *sql.Tx, pool, host string) (HostBinding, error) {
	present, err := hasScopedBirthDomains(tx)
	if err != nil {
		return HostBinding{}, err
	}
	if present {
		b, err := scopedNativeHost(tx, "pool=?", pool)
		if err == nil {
			if b.Host != host {
				return HostBinding{}, ErrHostBinding
			}
			return b, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return HostBinding{}, err
		}
	}
	return scanHostBinding(tx.QueryRow(baseHostBindingSelect+"WHERE host=?", host).Scan)
}

func exactNativeHostTx(tx *sql.Tx, host string, sequence int64) (HostBinding, error) {
	b, err := scanHostBinding(tx.QueryRow(baseHostBindingSelect+"WHERE host=? AND bound_sequence=?", host, sequence).Scan)
	if !errors.Is(err, sql.ErrNoRows) {
		return b, err
	}
	present, err := hasScopedBirthDomains(tx)
	if err != nil {
		return b, err
	}
	if !present {
		return b, sql.ErrNoRows
	}
	b, err = scopedNativeHost(tx, "host_seq=?", sequence)
	if err == nil && b.Host != host {
		return HostBinding{}, ErrHostBinding
	}
	return b, err
}

func nativeHostAuditMatches(tx *sql.Tx, b HostBinding) bool {
	if nativeAuditMatches(tx, b.Sequence, "host_identity_bound", b.Host) {
		return true
	}
	ok, err := hasScopedBirthDomains(tx)
	if err != nil || !ok {
		return false
	}
	known, err := scopedNativeHost(tx, "host_seq=?", b.Sequence)
	return err == nil && known.Matches(b)
}

func epochTableForDomain(tx *sql.Tx, seq int64) (string, error) {
	present, err := hasScopedBirthDomains(tx)
	if err != nil {
		return "", err
	}
	if present {
		var scoped bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM dir_birth_native_domains WHERE domain_seq=?)", seq).Scan(&scoped); err != nil {
			return "", err
		}
		if scoped {
			return scopedBirthEpochs.table, nil
		}
	}
	return "guarded_native_owner_epochs", nil
}

// poolNativeBindings overrides only the actual daemon for this pool. Physical
// inventory budgets remain keyed by the original host alias.
func poolNativeBindings(tx *sql.Tx, pool string, base map[string]HostBinding) (map[string]HostBinding, error) {
	exists, err := hasScopedBirthDomains(tx)
	if err != nil || !exists {
		return base, err
	}
	b, err := scopedNativeHost(tx, "pool=?", pool)
	if errors.Is(err, sql.ErrNoRows) {
		return base, nil
	}
	if err != nil {
		return nil, err
	}
	out := maps.Clone(base)
	if out[b.Host].Sequence == 0 {
		return nil, ErrHostBinding
	}
	out[b.Host] = b
	return out, nil
}
