//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

var (
	// ErrNativeOwnerFence indicates that the enrolled owner epoch is missing,
	// unavailable, stale, replaced or restored. All existing charges remain held.
	ErrNativeOwnerFence = errors.New("authoritative native owner epoch unavailable or replaced; retain charges")
	// ErrGuardedTier1JournalUpgrade refuses partial or drifted Tier 1 journal schemas.
	ErrGuardedTier1JournalUpgrade = errors.New("guarded Tier 1 journal requires a separately reviewed upgrade")
)

const guardedNativeOwnerEpochAudit = "guarded_native_owner_epoch_bound"

const sqliteGuardedOwnerEpochsTableSQL = `CREATE TABLE guarded_native_owner_epochs (
 domain_binding_sequence INTEGER PRIMARY KEY NOT NULL REFERENCES native_domain_bindings(record_sequence),
 domain_id TEXT UNIQUE NOT NULL REFERENCES native_domain_bindings(domain_id),
 owner_scope_sha256 TEXT NOT NULL CHECK(length(owner_scope_sha256)=64),
 owner_incarnation TEXT UNIQUE NOT NULL CHECK(length(owner_incarnation)=64),
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=4096),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)
) STRICT`
const sqliteGuardedOwnerEpochImmutableSQL = `CREATE TRIGGER guarded_native_owner_epoch_immutable
BEFORE UPDATE ON guarded_native_owner_epochs
BEGIN SELECT RAISE(ABORT,'guarded native owner epoch is immutable'); END`
const sqliteGuardedOwnerEpochPermanentSQL = `CREATE TRIGGER guarded_native_owner_epoch_permanent
BEFORE DELETE ON guarded_native_owner_epochs
BEGIN SELECT RAISE(ABORT,'guarded native owner epoch is permanent'); END`

const sqliteGuardedStockCreateIntentsTableSQL = `CREATE TABLE guarded_stock_create_intents (
 request_key TEXT PRIMARY KEY NOT NULL REFERENCES execution_plans(request_key),
 permit_id TEXT UNIQUE NOT NULL REFERENCES dispatches(permit_id),
 domain_binding_sequence INTEGER NOT NULL REFERENCES guarded_native_owner_epochs(domain_binding_sequence),
 owner_incarnation TEXT NOT NULL CHECK(length(owner_incarnation)=64),
 stock_source TEXT NOT NULL CHECK(length(stock_source)=64),
 stock_instance TEXT NOT NULL CHECK(length(stock_instance)=36),
 command_digest TEXT NOT NULL CHECK(length(command_digest)=64),
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=4096),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence),
 UNIQUE(stock_source,stock_instance)
) STRICT`
const sqliteGuardedStockCreateIntentImmutableSQL = `CREATE TRIGGER guarded_stock_create_intent_immutable
BEFORE UPDATE ON guarded_stock_create_intents
BEGIN SELECT RAISE(ABORT,'guarded stock create intent is immutable'); END`
const sqliteGuardedStockCreateIntentPermanentSQL = `CREATE TRIGGER guarded_stock_create_intent_permanent
BEFORE DELETE ON guarded_stock_create_intents
BEGIN SELECT RAISE(ABORT,'guarded stock create intent is permanent'); END`

const sqliteGuardedStockPhysicalBindingsTableSQL = `CREATE TABLE guarded_stock_physical_bindings (
 handle TEXT PRIMARY KEY NOT NULL REFERENCES offline_stock_create_handles(handle),
 permit_id TEXT UNIQUE NOT NULL REFERENCES guarded_stock_create_intents(permit_id),
 owner_incarnation TEXT NOT NULL CHECK(length(owner_incarnation)=64),
 resource_id TEXT NOT NULL CHECK(length(resource_id)=36),
 generation TEXT NOT NULL CHECK(length(generation)=36),
 storage_backend TEXT NOT NULL CHECK(storage_backend='zfs'),
 dataset TEXT NOT NULL CHECK(length(dataset)>0 AND length(dataset)<=240),
 dataset_guid TEXT NOT NULL CHECK(length(dataset_guid)>0 AND length(dataset_guid)<=32),
 pid_namespace_inode INTEGER NOT NULL CHECK(pid_namespace_inode>0),
 cgroup_inode INTEGER NOT NULL CHECK(cgroup_inode>0),
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=4096),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)
) STRICT`
const sqliteGuardedStockPhysicalBindingImmutableSQL = `CREATE TRIGGER guarded_stock_physical_binding_immutable
BEFORE UPDATE ON guarded_stock_physical_bindings
BEGIN SELECT RAISE(ABORT,'guarded stock physical binding is immutable'); END`
const sqliteGuardedStockPhysicalBindingPermanentSQL = `CREATE TRIGGER guarded_stock_physical_binding_permanent
BEFORE DELETE ON guarded_stock_physical_bindings
BEGIN SELECT RAISE(ABORT,'guarded stock physical binding is permanent'); END`

var sqliteGuardedTier1Objects = []struct {
	kind, name, table, sql string
}{
	{"table", "guarded_native_owner_epochs", "guarded_native_owner_epochs", sqliteGuardedOwnerEpochsTableSQL},
	{"trigger", "guarded_native_owner_epoch_immutable", "guarded_native_owner_epochs", sqliteGuardedOwnerEpochImmutableSQL},
	{"trigger", "guarded_native_owner_epoch_permanent", "guarded_native_owner_epochs", sqliteGuardedOwnerEpochPermanentSQL},
	{"table", "guarded_stock_create_intents", "guarded_stock_create_intents", sqliteGuardedStockCreateIntentsTableSQL},
	{"trigger", "guarded_stock_create_intent_immutable", "guarded_stock_create_intents", sqliteGuardedStockCreateIntentImmutableSQL},
	{"trigger", "guarded_stock_create_intent_permanent", "guarded_stock_create_intents", sqliteGuardedStockCreateIntentPermanentSQL},
	{"table", "guarded_stock_physical_bindings", "guarded_stock_physical_bindings", sqliteGuardedStockPhysicalBindingsTableSQL},
	{"trigger", "guarded_stock_physical_binding_immutable", "guarded_stock_physical_bindings", sqliteGuardedStockPhysicalBindingImmutableSQL},
	{"trigger", "guarded_stock_physical_binding_permanent", "guarded_stock_physical_bindings", sqliteGuardedStockPhysicalBindingPermanentSQL},
}

const sqliteGuardedTier1Schema = sqliteGuardedOwnerEpochsTableSQL + ";\n" +
	sqliteGuardedOwnerEpochImmutableSQL + ";\n" +
	sqliteGuardedOwnerEpochPermanentSQL + ";\n" +
	sqliteGuardedStockCreateIntentsTableSQL + ";\n" +
	sqliteGuardedStockCreateIntentImmutableSQL + ";\n" +
	sqliteGuardedStockCreateIntentPermanentSQL + ";\n" +
	sqliteGuardedStockPhysicalBindingsTableSQL + ";\n" +
	sqliteGuardedStockPhysicalBindingImmutableSQL + ";\n" +
	sqliteGuardedStockPhysicalBindingPermanentSQL

func guardedTier1CatalogExact(tx *sql.Tx) bool {
	if !stockHandleCatalogExact(tx) {
		return false
	}
	expected := map[string]int{}
	for _, object := range sqliteGuardedTier1Objects {
		expected[object.table]++
		var got string
		if err := tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE type=? AND name=? AND tbl_name=?", object.kind, object.name, object.table).Scan(&got); err != nil || got != object.sql {
			return false
		}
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

func preparedGuardedStockTier1(tx *sql.Tx) bool {
	if !preparedOfflineStockDispatch(tx) {
		return false
	}
	return guardedTier1CatalogExact(tx)
}

// PrepareGuardedStockTier1Journal explicitly prepares both the v2 stock handle
// journal and the additive Tier 1 owner-epoch and physical-binding tables
// without altering PRAGMA user_version or migrating existing tables in place.
func (s *SQLiteStore) PrepareGuardedStockTier1Journal(ctx context.Context) error {
	if s == nil || ctx == nil || ctx.Err() != nil || s.RuntimeLineageBound() {
		return ErrNativeOwnerFence
	}
	if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
		return err
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if !preparedOfflineStockDispatch(tx) {
			return ErrNativeOwnerFence
		}
		var existing int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM main.sqlite_schema
WHERE tbl_name IN ('guarded_native_owner_epochs','guarded_stock_create_intents','guarded_stock_physical_bindings')`).Scan(&existing); err != nil {
			return err
		}
		if existing != 0 {
			if preparedGuardedStockTier1(tx) {
				return nil
			}
			return ErrGuardedTier1JournalUpgrade
		}
		_, err := tx.Exec(sqliteGuardedTier1Schema)
		return err
	})
}

// CheckGuardedStockTier1Journal verifies in a physically read-only transaction
// that the exact v2 stock handle catalog and Tier 1 owner/physical tables exist.
func (s *SQLiteStore) CheckGuardedStockTier1Journal(ctx context.Context) error {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() {
		return ErrNativeOwnerFence
	}
	return s.readTransaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedGuardedTier1ForStore(tx) {
			return ErrNativeOwnerFence
		}
		return nil
	})
}

// OwnerCustodianPin optionally binds the enrolled owner epoch to an external
// writeranchor checkpoint custodian outside both local restore domains.
type OwnerCustodianPin struct {
	Authority string `json:"authority,omitempty"`
	Scope     string `json:"scope,omitempty"`
	Lineage   string `json:"lineage,omitempty"`
	Epoch     uint64 `json:"epoch,omitempty"`
}

func (p OwnerCustodianPin) empty() bool {
	return p == (OwnerCustodianPin{})
}

func (p OwnerCustodianPin) valid() bool {
	if p.empty() {
		return true
	}
	zero := strings.Repeat("0", 64)
	for _, d := range []string{p.Authority, p.Scope, p.Lineage} {
		if !bindingFingerprint(d) || d == zero {
			return false
		}
	}
	return p.Authority != p.Scope && p.Authority != p.Lineage && p.Scope != p.Lineage && p.Epoch > 0 && p.Epoch <= 1<<53-1
}

// NativeOwnerEpochBinding is the durable controller-side anchor of one live
// owner incarnation for an enrolled domain binding sequence. A restarted
// controller may reconnect to the same still-authoritative owner if and only if
// the live challenge response matches this exact binding; a replacement or
// restored owner never inherits write authority.
type NativeOwnerEpochBinding struct {
	DomainBindingSequence int64             `json:"domain_binding_sequence"`
	DomainID              string            `json:"domain_id"`
	PolicyDigest          string            `json:"policy_digest"`
	Host                  string            `json:"host"`
	HostBindingSequence   int64             `json:"host_binding_sequence"`
	OwnerClientLeaf       string            `json:"owner_client_leaf"`
	OwnerServerLeaf       string            `json:"owner_server_leaf"`
	NativeServerKey       string            `json:"native_server_key"`
	OwnerScopeSHA256      string            `json:"owner_scope_sha256"`
	OwnerIncarnation      string            `json:"owner_incarnation"`
	Custodian             OwnerCustodianPin `json:"custodian,omitempty"`
	BoundAt               time.Time         `json:"bound_at"`
}

func nativeOwnerEpochDigest(seq int64, raw string) string {
	return evidenceDigest([]byte("guarded-native-owner-epoch/v1\x00" + jsonInt64(seq) + "\x00" + raw))
}

func jsonInt64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func validOwnerEpochHash(v string) bool {
	return bindingFingerprint(v) && v != strings.Repeat("0", 64)
}

// BindOrVerifyNativeOwnerEpoch transactionally binds the first observed live
// owner epoch for domainBindingSequence, or verifies on controller reconnect
// that the live owner still holds the exact bound incarnation, scope, host
// binding and optional custodian pin. Any mismatch fails closed without
// altering existing bindings or releasing reservations.
func (s *SQLiteStore) BindOrVerifyNativeOwnerEpoch(ctx context.Context, domainBindingSequence int64, observation nativeidentity.OwnerEpochObservation, custodian ...OwnerCustodianPin) (NativeOwnerEpochBinding, error) {
	if len(custodian) > 1 {
		return NativeOwnerEpochBinding{}, ErrNativeOwnerFence
	}
	var pin OwnerCustodianPin
	if len(custodian) == 1 {
		pin = custodian[0]
	}
	return s.checkOrBindNativeOwnerEpoch(ctx, domainBindingSequence, observation, pin, nil)
}

// VerifyNativeOwnerEpoch checks the exact startup binding in a read-only
// transaction. Reconnect never reconstructs a missing binding.
func (s *SQLiteStore) VerifyNativeOwnerEpoch(ctx context.Context, expected NativeOwnerEpochBinding, observation nativeidentity.OwnerEpochObservation) error {
	_, err := s.checkOrBindNativeOwnerEpoch(ctx, expected.DomainBindingSequence, observation, expected.Custodian, &expected)
	return err
}

func (s *SQLiteStore) checkOrBindNativeOwnerEpoch(ctx context.Context, domainBindingSequence int64, observation nativeidentity.OwnerEpochObservation, pin OwnerCustodianPin, expected *NativeOwnerEpochBinding) (NativeOwnerEpochBinding, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() || domainBindingSequence <= 0 || !observation.Valid() || !pin.valid() {
		return NativeOwnerEpochBinding{}, ErrNativeOwnerFence
	}
	transact := s.transaction
	if expected != nil {
		transact = s.readTransaction
	}
	live := observation.Record()
	var out NativeOwnerEpochBinding
	err := transact(ctx, func(tx *sql.Tx) error {
		if !s.preparedGuardedTier1ForStore(tx) {
			return ErrNativeOwnerFence
		}
		now := s.now()
		if !nativeEvidenceFresh(tx, observation.ObservedAt(), now) {
			return ErrNativeOwnerFence
		}
		domain, err := nativeDomainRecord(tx, domainBindingSequence)
		if err != nil {
			return ErrNativeOwnerFence
		}
		spec := domain.Spec
		if spec.DomainID != live.DomainID || spec.PolicyDigest != live.PolicyDigest ||
			spec.OwnerClientLeaf != live.OwnerClientLeaf || spec.OwnerServerLeaf != live.OwnerServerLeaf {
			return ErrNativeOwnerFence
		}
		host, err := scanHostBinding(tx.QueryRow(`SELECT host,server_key,origin,scope,server_name,server_version,bound_sequence,bound_at
FROM host_bindings WHERE host=?`, spec.Host).Scan)
		if err != nil || host.Sequence != spec.HostBindingSequence || !nativeAuditMatches(tx, host.Sequence, "host_identity_bound", host.Host) {
			return ErrNativeOwnerFence
		}
		if !host.Matches(HostBinding{
			Host: spec.Host, ServerKeyFingerprint: live.NativeServerKey, OriginFingerprint: live.NativeOrigin,
			ScopeFingerprint: live.NativeScope, ServerName: live.NativeServerName, ServerVersion: live.NativeServerVersion,
		}) {
			return ErrNativeOwnerFence
		}

		existing, err := nativeOwnerEpochRecordTx(tx, domainBindingSequence)
		if err == nil {
			if (expected != nil && existing != *expected) || existing.DomainID != live.DomainID || existing.PolicyDigest != live.PolicyDigest ||
				existing.Host != spec.Host || existing.HostBindingSequence != spec.HostBindingSequence ||
				existing.OwnerClientLeaf != live.OwnerClientLeaf || existing.OwnerServerLeaf != live.OwnerServerLeaf ||
				existing.NativeServerKey != live.NativeServerKey || existing.OwnerScopeSHA256 != live.ScopeSHA256 ||
				existing.OwnerIncarnation != live.Incarnation || existing.Custodian != pin {
				return ErrNativeOwnerFence
			}
			out = existing
			return nil
		}
		if expected != nil || !errors.Is(err, sql.ErrNoRows) {
			return ErrNativeOwnerFence
		}
		auditKey := spec.DomainID + ":" + jsonInt64(domainBindingSequence)
		var seen bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE kind=? AND request_key=?)", guardedNativeOwnerEpochAudit, auditKey).Scan(&seen) != nil || seen {
			return ErrNativeOwnerFence
		}
		bound := NativeOwnerEpochBinding{
			DomainBindingSequence: domainBindingSequence,
			DomainID:              spec.DomainID,
			PolicyDigest:          spec.PolicyDigest,
			Host:                  spec.Host,
			HostBindingSequence:   spec.HostBindingSequence,
			OwnerClientLeaf:       spec.OwnerClientLeaf,
			OwnerServerLeaf:       spec.OwnerServerLeaf,
			NativeServerKey:       live.NativeServerKey,
			OwnerScopeSHA256:      live.ScopeSHA256,
			OwnerIncarnation:      live.Incarnation,
			Custodian:             pin,
			BoundAt:               now.UTC(),
		}
		raw, _, err := nativeJSON(bound)
		if err != nil {
			return ErrNativeOwnerFence
		}
		seq, err := nativeAuditSequence(tx, guardedNativeOwnerEpochAudit, auditKey, bound.BoundAt)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO guarded_native_owner_epochs
(domain_binding_sequence,domain_id,owner_scope_sha256,owner_incarnation,payload,payload_hash,record_sequence)
VALUES(?,?,?,?,?,?,?)`,
			domainBindingSequence, bound.DomainID, bound.OwnerScopeSHA256, bound.OwnerIncarnation,
			raw, nativeOwnerEpochDigest(domainBindingSequence, raw), seq); err != nil {
			return ErrNativeOwnerFence
		}
		out, err = nativeOwnerEpochRecordTx(tx, domainBindingSequence)
		return err
	})
	if err != nil {
		return NativeOwnerEpochBinding{}, err
	}
	return out, nil
}

// LookupNativeOwnerEpoch reads and re-validates the bound owner epoch in a
// physically read-only transaction.
func (s *SQLiteStore) LookupNativeOwnerEpoch(ctx context.Context, domainBindingSequence int64) (NativeOwnerEpochBinding, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() || domainBindingSequence <= 0 {
		return NativeOwnerEpochBinding{}, ErrNativeOwnerFence
	}
	var out NativeOwnerEpochBinding
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedGuardedTier1ForStore(tx) {
			return ErrNativeOwnerFence
		}
		var err error
		out, err = nativeOwnerEpochRecordTx(tx, domainBindingSequence)
		return err
	})
	if err != nil {
		return NativeOwnerEpochBinding{}, err
	}
	return out, nil
}

func nativeOwnerEpochRecordTx(tx *sql.Tx, domainBindingSequence int64) (NativeOwnerEpochBinding, error) {
	refuse := func() (NativeOwnerEpochBinding, error) { return NativeOwnerEpochBinding{}, ErrNativeOwnerFence }
	var domainID, scopeHash, incarnation, raw, digest string
	var seq int64
	err := tx.QueryRow(`SELECT domain_id,owner_scope_sha256,owner_incarnation,payload,payload_hash,record_sequence
FROM guarded_native_owner_epochs WHERE domain_binding_sequence=?`, domainBindingSequence).Scan(
		&domainID, &scopeHash, &incarnation, &raw, &digest, &seq)
	if errors.Is(err, sql.ErrNoRows) {
		return NativeOwnerEpochBinding{}, sql.ErrNoRows
	}
	if err != nil {
		return refuse()
	}
	var stored NativeOwnerEpochBinding
	if len(raw) == 0 || len(raw) > 4096 || json.Unmarshal([]byte(raw), &stored) != nil ||
		stored.DomainBindingSequence != domainBindingSequence || stored.DomainID != domainID ||
		stored.OwnerScopeSHA256 != scopeHash || stored.OwnerIncarnation != incarnation ||
		!validOwnerEpochHash(stored.DomainID) || !validOwnerEpochHash(stored.PolicyDigest) ||
		!validOwnerEpochHash(stored.OwnerClientLeaf) || !validOwnerEpochHash(stored.OwnerServerLeaf) ||
		!validOwnerEpochHash(stored.NativeServerKey) || !validOwnerEpochHash(stored.OwnerScopeSHA256) ||
		!validOwnerEpochHash(stored.OwnerIncarnation) || !stored.Custodian.valid() || stored.BoundAt.IsZero() {
		return refuse()
	}
	canonical, _, err := nativeJSON(stored)
	auditKey := stored.DomainID + ":" + jsonInt64(domainBindingSequence)
	if err != nil || canonical != raw || nativeOwnerEpochDigest(domainBindingSequence, canonical) != digest ||
		!nativeAuditMatches(tx, seq, guardedNativeOwnerEpochAudit, auditKey) {
		return refuse()
	}
	domain, err := nativeDomainRecord(tx, domainBindingSequence)
	if err != nil || domain.Spec.DomainID != stored.DomainID || domain.Spec.PolicyDigest != stored.PolicyDigest ||
		domain.Spec.Host != stored.Host || domain.Spec.HostBindingSequence != stored.HostBindingSequence ||
		domain.Spec.OwnerClientLeaf != stored.OwnerClientLeaf || domain.Spec.OwnerServerLeaf != stored.OwnerServerLeaf {
		return refuse()
	}
	host, err := scanHostBinding(tx.QueryRow(`SELECT host,server_key,origin,scope,server_name,server_version,bound_sequence,bound_at
FROM host_bindings WHERE host=?`, stored.Host).Scan)
	if err != nil || host.Sequence != stored.HostBindingSequence || host.ServerKeyFingerprint != stored.NativeServerKey {
		return refuse()
	}
	return stored, nil
}
