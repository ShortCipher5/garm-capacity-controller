package admission

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// ErrStockCreateHandle never asserts legacy absence or allows a name fallback.
var ErrStockCreateHandle = errors.New("original stock CREATE handle unavailable or conflicting")

// StockCreateHandleRecord is immutable original allocation lineage, not current
// resource identity, job quiescence, physical absence, or release authority.
// The caller must supply scope from independently authenticated local policy,
// not from upstream request fields; a handle alone never grants access.
type StockCreateHandleRecord struct {
	Handle              stockhandle.Handle `json:"-"`
	Authority           StockProviderAuthority
	PermitID            string
	RequestKey          string
	Host                string
	DomainID            string
	NativeName          string
	ResourceID          string
	CreateOperationID   string
	StartOperationID    string
	StockInstanceID     string
	StockSourceIdentity string
	HostBindingSequence int64
	RecordedAt          time.Time
}

const stockCreateHandleAudit = "offline_stock_create_handle_recorded"

// The private qualification schema is never automatically installed by a
// migration or any executable. It changes no canonical version or state.
// The v1 handle table and its triggers are byte-identical to their original
// definitions; the versioned identity receipt objects are additive.
const sqliteOfflineStockHandlesTableSQL = `CREATE TABLE offline_stock_create_handles (
 handle TEXT PRIMARY KEY NOT NULL CHECK(length(handle)=56),
 permit_id TEXT UNIQUE NOT NULL REFERENCES native_runner_bindings(permit_id),
 stock_source TEXT NOT NULL CHECK(length(stock_source)=64),
 stock_instance TEXT NOT NULL CHECK(length(stock_instance)=36),
 domain_id TEXT NOT NULL,
 resource_id TEXT NOT NULL CHECK(length(resource_id)=36),
 create_operation_id TEXT NOT NULL CHECK(length(create_operation_id)=36),
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=4096),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence),
 UNIQUE(stock_source,stock_instance),
 UNIQUE(domain_id,resource_id),
 UNIQUE(domain_id,create_operation_id)
) STRICT`
const sqliteOfflineStockHandleImmutableSQL = `CREATE TRIGGER offline_stock_create_handle_immutable
BEFORE UPDATE ON offline_stock_create_handles
BEGIN SELECT RAISE(ABORT,'stock create handle is immutable'); END`
const sqliteOfflineStockHandlePermanentSQL = `CREATE TRIGGER offline_stock_create_handle_permanent
BEFORE DELETE ON offline_stock_create_handles
BEGIN SELECT RAISE(ABORT,'stock create handle is permanent'); END`
const sqliteOfflineNativeIdentitiesTableSQL = `CREATE TABLE offline_native_identities (
 permit_id TEXT PRIMARY KEY NOT NULL REFERENCES native_runner_bindings(permit_id),
 start_step_claim_id TEXT UNIQUE NOT NULL,
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=4096),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)
) STRICT`
const sqliteOfflineNativeIdentityImmutableSQL = `CREATE TRIGGER offline_native_identity_immutable
BEFORE UPDATE ON offline_native_identities
BEGIN SELECT RAISE(ABORT,'native identity receipt is immutable'); END`
const sqliteOfflineNativeIdentityPermanentSQL = `CREATE TRIGGER offline_native_identity_permanent
BEFORE DELETE ON offline_native_identities
BEGIN SELECT RAISE(ABORT,'native identity receipt is permanent'); END`
const sqliteOfflineStockIdentityReceiptsTableSQL = `CREATE TABLE offline_stock_identity_receipts (
 handle TEXT PRIMARY KEY NOT NULL REFERENCES offline_stock_create_handles(handle),
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=4096),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)
) STRICT`
const sqliteOfflineStockIdentityReceiptImmutableSQL = `CREATE TRIGGER offline_stock_identity_receipt_immutable
BEFORE UPDATE ON offline_stock_identity_receipts
BEGIN SELECT RAISE(ABORT,'stock identity receipt is immutable'); END`
const sqliteOfflineStockIdentityReceiptPermanentSQL = `CREATE TRIGGER offline_stock_identity_receipt_permanent
BEFORE DELETE ON offline_stock_identity_receipts
BEGIN SELECT RAISE(ABORT,'stock identity receipt is permanent'); END`

var sqliteOfflineStockJournalObjects = []struct {
	kind, name, table, sql string
}{
	{"table", "offline_stock_create_handles", "offline_stock_create_handles", sqliteOfflineStockHandlesTableSQL},
	{"trigger", "offline_stock_create_handle_immutable", "offline_stock_create_handles", sqliteOfflineStockHandleImmutableSQL},
	{"trigger", "offline_stock_create_handle_permanent", "offline_stock_create_handles", sqliteOfflineStockHandlePermanentSQL},
	{"table", "offline_native_identities", "offline_native_identities", sqliteOfflineNativeIdentitiesTableSQL},
	{"trigger", "offline_native_identity_immutable", "offline_native_identities", sqliteOfflineNativeIdentityImmutableSQL},
	{"trigger", "offline_native_identity_permanent", "offline_native_identities", sqliteOfflineNativeIdentityPermanentSQL},
	{"table", "offline_stock_identity_receipts", "offline_stock_identity_receipts", sqliteOfflineStockIdentityReceiptsTableSQL},
	{"trigger", "offline_stock_identity_receipt_immutable", "offline_stock_identity_receipts", sqliteOfflineStockIdentityReceiptImmutableSQL},
	{"trigger", "offline_stock_identity_receipt_permanent", "offline_stock_identity_receipts", sqliteOfflineStockIdentityReceiptPermanentSQL},
}

const sqliteOfflineStockCreateHandleSchema = sqliteOfflineStockHandlesTableSQL + ";\n" +
	sqliteOfflineStockHandleImmutableSQL + ";\n" +
	sqliteOfflineStockHandlePermanentSQL + ";\n" +
	sqliteOfflineNativeIdentitiesTableSQL + ";\n" +
	sqliteOfflineNativeIdentityImmutableSQL + ";\n" +
	sqliteOfflineNativeIdentityPermanentSQL + ";\n" +
	sqliteOfflineStockIdentityReceiptsTableSQL + ";\n" +
	sqliteOfflineStockIdentityReceiptImmutableSQL + ";\n" +
	sqliteOfflineStockIdentityReceiptPermanentSQL

// ErrStockJournalUpgrade marks a pre-v2, partial or drifted journal. It is
// never auto-migrated: preserving installed v1 handles requires a separately
// reviewed upgrade, not an in-place schema rewrite.
var ErrStockJournalUpgrade = errors.New("stock create handle journal requires a separately reviewed upgrade")

// PrepareOfflineStockCreateHandleJournal explicitly installs the versioned
// offline handle journal on an offline ledger. No migration or executable
// installs it automatically; the protected stock CREATE boundary refuses to
// claim, dispatch or recover without it. Selection is explicit: an exact v2
// journal is a no-op, an absent journal is created clean, and any pre-v2,
// partial or drifted journal refuses instead of migrating in place.
func (s *SQLiteStore) PrepareOfflineStockCreateHandleJournal(ctx context.Context) error {
	if s == nil || ctx == nil || s.RuntimeLineageBound() {
		return ErrStockCreateHandle
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if requireOfflineBroker(tx) != nil {
			return ErrStockCreateHandle
		}
		var existing int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM main.sqlite_schema
WHERE tbl_name IN ('offline_stock_create_handles','offline_native_identities','offline_stock_identity_receipts')`).Scan(&existing); err != nil {
			return err
		}
		if existing != 0 {
			if preparedOfflineStockDispatch(tx) {
				return nil
			}
			return ErrStockJournalUpgrade
		}
		_, err := tx.Exec(sqliteOfflineStockCreateHandleSchema)
		return err
	})
}

// CheckOfflineStockCreateHandleJournal reports whether the exact private
// journal is present, using a physically read-only transaction. It creates
// nothing and substitutes for no writer-side recheck.
func (s *SQLiteStore) CheckOfflineStockCreateHandleJournal(ctx context.Context) error {
	if s == nil || ctx == nil || !s.permitsGuardedTier1Store() {
		return ErrStockCreateHandle
	}
	return s.readTransaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedStockDispatchForStore(tx) {
			return ErrStockCreateHandle
		}
		return nil
	})
}

// originalStockCreate derives only from checked protected source history and the
// durable original dispatch and owner receipts. It accepts no resource fields
// from a caller and does not read current stock or native inventory by name.
func originalStockCreate(tx *sql.Tx, permit, key string, authority StockProviderAuthority) (StockCreateHandleRecord, error) {
	refuse := func() (StockCreateHandleRecord, error) { return StockCreateHandleRecord{}, ErrStockCreateHandle }
	nonce, err := hex.DecodeString(permit)
	if err != nil || len(nonce) != 16 || hex.EncodeToString(nonce) != permit || !bindingFingerprint(key) || !bindingFingerprint(authority.ClientFingerprint) {
		return refuse()
	}
	env, envelopeDigest, err := nativeEnvelopeRecord(tx, permit)
	if err != nil || env.RequestKey != key || env.Controller != authority.Controller || env.Pool != authority.PoolID {
		return refuse()
	}
	dispatch, originalPermit, err := dispatchRecord(tx, env.RequestKey)
	if err != nil || originalPermit != permit || dispatch.State != "confirmed" || dispatch.OriginalPreparationSequence != 0 || dispatch.StockProviderSequence <= 0 || dispatch.HostBindingSequence != env.HostBindingSequence {
		return refuse()
	}
	plan, err := executionPlanRecord(tx, key)
	if err != nil {
		return refuse()
	}
	domain, err := nativeDomainRecord(tx, env.DomainBindingSequence)
	if err != nil || domain.Spec.HostBindingSequence != env.HostBindingSequence || !nativeEnvelopeMatchesPlan(env, plan, domain) {
		return refuse()
	}
	var originRaw string
	var originSequence int64
	err = tx.QueryRow("SELECT payload,record_sequence FROM stock_provider_origins WHERE request_key=?", key).Scan(&originRaw, &originSequence)
	var origin stockProviderOrigin
	if err != nil || originSequence != dispatch.StockProviderSequence || json.Unmarshal([]byte(originRaw), &origin) != nil || origin.Authority != authority || checkStockProviderOrigin(tx, plan, &origin) != nil {
		return refuse()
	}

	runner, err := nativeRunnerBinding(tx, permit)
	if err != nil || !stockCreateHandleUUID(runner.Instance.ID) || runner.EnvelopeDigest != envelopeDigest || runner.ResourceID != dispatch.ResourceID {
		return refuse()
	}
	boot, _, err := nativeBootstrapPlan(tx, permit)
	if err != nil || boot.ResourceID != runner.ResourceID {
		return refuse()
	}
	verified, err := nativeBootstrapReceipt(tx, permit)
	if err != nil || verified.Record.Outcome != "verified" || verified.Record.ResourceID != runner.ResourceID {
		return refuse()
	}
	created, err := stockCreateHandleStep(tx, permit, NativeCreateStopped, runner.ResourceID)
	if err != nil || created.Record.OperationID != boot.CreateOperationID || created.Record.StepClaimID != boot.CreateStepClaimID {
		return refuse()
	}
	started, err := stockCreateHandleStep(tx, permit, NativeStart, runner.ResourceID)
	if err != nil || started.Record.OperationID != dispatch.OperationID || created.Record.OperationID == started.Record.OperationID || verified.ObservedAt.Before(created.ObservedAt) || started.ObservedAt.Before(verified.ObservedAt) {
		return refuse()
	}
	var cancelled bool
	err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM cancellations WHERE request_key=?)", key).Scan(&cancelled)
	if err != nil || cancelled {
		return refuse()
	}
	return StockCreateHandleRecord{
		Authority: authority, PermitID: permit, RequestKey: key, Host: env.Host,
		DomainID: env.DomainID, NativeName: env.NativeName, ResourceID: runner.ResourceID,
		CreateOperationID: created.Record.OperationID, StartOperationID: started.Record.OperationID,
		StockInstanceID: runner.Instance.ID, StockSourceIdentity: runner.StockSourceIdentity,
		HostBindingSequence: env.HostBindingSequence,
	}, nil
}

func stockCreateHandleStep(tx *sql.Tx, permit, step, resource string) (NativeOperationReceipt, error) {
	claim, err := nativeOperationByStep(tx, permit, step)
	if err != nil {
		return NativeOperationReceipt{}, ErrStockCreateHandle
	}
	accepted, err := nativeReceiptRecord(tx, claim.ID, "accepted")
	if err != nil {
		return NativeOperationReceipt{}, ErrStockCreateHandle
	}
	success, err := nativeReceiptRecord(tx, claim.ID, "succeeded")
	if err != nil || accepted.Record.OperationID != success.Record.OperationID || success.Record.ResourceID != resource || !stockCreateHandleUUID(resource) || !stockCreateHandleUUID(accepted.Record.OperationID) || success.ObservedAt.Before(accepted.ObservedAt) {
		return NativeOperationReceipt{}, ErrStockCreateHandle
	}
	return success, nil
}

// RecordStockCreateHandle appends the mapping only from the actual in-memory
// dispatch permit, after original CREATE and exact START were confirmed. This
// experimental primitive is offline-only; no installed executable calls it.
func (s *SQLiteStore) RecordStockCreateHandle(ctx context.Context, authority StockProviderAuthority, permit DispatchPermit) (StockCreateHandleRecord, error) {
	if s == nil || ctx == nil || !s.permitsGuardedTier1Store() {
		return StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	var out StockCreateHandleRecord
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		return s.recordOfflineStockCreateHandleTx(tx, authority, permit, false, &out)
	})
	if err != nil {
		return StockCreateHandleRecord{}, err
	}
	return out, nil
}

// recordOfflineStockCreateHandleTx retains the private offline-only evidence
// checks. out is never returned to the caller before its transaction commits.
func (s *SQLiteStore) recordOfflineStockCreateHandleTx(tx *sql.Tx, authority StockProviderAuthority, permit DispatchPermit, existingOnly bool, out *StockCreateHandleRecord) error {
	// The caller may have checked the catalog before native work. Recheck
	// inside the actual writer transaction so drift cannot commit an unprotected
	// handle or leave a dispatch confirmation without its original handle.
	if !s.preparedStockDispatchForStore(tx) {
		return ErrStockCreateHandle
	}
	facts, err := originalStockCreate(tx, permit.id, permit.key, authority)
	if err != nil {
		return err
	}
	// Do not originate (or return an issuance replay for) an already
	// retiring/released allocation. Its previously issued lookup remains
	// history and conveys no current disposition.
	var terminal bool
	if tx.QueryRow(`SELECT NOT EXISTS(SELECT 1 FROM reservations WHERE request_key=? AND state IN ('creating','idle','running'))
OR EXISTS(SELECT 1 FROM releases WHERE request_key=?)
OR EXISTS(SELECT 1 FROM retirement_intents WHERE request_key=?)
OR EXISTS(SELECT 1 FROM native_retirement_intents WHERE permit_id=?)
OR EXISTS(SELECT 1 FROM audit WHERE kind='deleting_marked' AND request_key=?)`, permit.key, permit.key, permit.key, permit.id, permit.key).Scan(&terminal) != nil || terminal {
		return ErrStockCreateHandle
	}
	var existing string
	err = tx.QueryRow("SELECT handle FROM offline_stock_create_handles WHERE permit_id=?", permit.id).Scan(&existing)
	if err == nil {
		h, err := stockhandle.Parse(existing)
		if err != nil {
			return ErrStockCreateHandle
		}
		*out, err = stockCreateHandleRecord(tx, authority, h)
		if err != nil {
			return err
		}
		// A committed handle and its versioned identity receipt are one atomic
		// pair; a missing or drifted receipt refuses the whole lookup.
		_, err = stockIdentityReceiptRecord(tx, permit.id, h)
		return err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if existingOnly {
		return ErrStockCreateHandle
	}
	var previous bool
	if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE kind=? AND request_key=?)", stockCreateHandleAudit, permit.id).Scan(&previous) != nil || previous {
		return ErrStockCreateHandle
	}
	facts.Handle, err = stockhandle.New()
	if err != nil {
		return err
	}
	facts.RecordedAt = s.now().UTC()
	raw, _, err := nativeJSON(facts)
	if err != nil {
		return err
	}
	sequence, err := nativeAuditSequence(tx, stockCreateHandleAudit, permit.id, facts.RecordedAt)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO offline_stock_create_handles
(handle,permit_id,stock_source,stock_instance,domain_id,resource_id,create_operation_id,payload,payload_hash,record_sequence)
VALUES(?,?,?,?,?,?,?,?,?,?)`, facts.Handle.String(), permit.id, facts.StockSourceIdentity, facts.StockInstanceID, facts.DomainID, facts.ResourceID, facts.CreateOperationID, raw, stockCreateHandleDigest(facts.Handle, raw), sequence)
	if err != nil {
		return err
	}
	// The versioned identity receipt commits atomically with the original
	// result. Without the durable owner-attested incarnation receipt there is
	// no handle at all; the charge is retained by the caller's rollback.
	identity, err := nativeIdentityReceiptRecord(tx, permit.id)
	if err != nil {
		return err
	}
	receipt := StockIdentityReceipt{Handle: facts.Handle, Record: identity.Record, RecordedAt: facts.RecordedAt}
	receiptRaw, _, err := nativeJSON(receipt)
	if err != nil {
		return err
	}
	receiptSequence, err := nativeAuditSequence(tx, stockIdentityReceiptAudit, permit.id, facts.RecordedAt)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO offline_stock_identity_receipts
(handle,payload,payload_hash,record_sequence) VALUES(?,?,?,?)`, facts.Handle.String(), receiptRaw, stockIdentityReceiptDigest(facts.Handle, receiptRaw), receiptSequence); err != nil {
		return err
	}
	*out, err = stockCreateHandleRecord(tx, authority, facts.Handle)
	return err
}

// LookupStockCreateHandle uses a physically read-only transaction and repeats
// all original evidence and scope checks; it never examines today's runner name.
func (s *SQLiteStore) LookupStockCreateHandle(ctx context.Context, authority StockProviderAuthority, handle stockhandle.Handle) (StockCreateHandleRecord, error) {
	if s == nil || ctx == nil || !s.permitsGuardedTier1Store() || handle.String() == "" {
		return StockCreateHandleRecord{}, ErrStockCreateHandle
	}
	var out StockCreateHandleRecord
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if s.requireBrokerAuthority(tx) != nil {
			return ErrStockCreateHandle
		}
		if !s.preparedStockDispatchForStore(tx) &&
			(s.RuntimeLineageBound() || !stockHandleHistoricalV1CatalogExact(tx)) {
			return ErrStockCreateHandle
		}
		var err error
		out, err = stockCreateHandleRecord(tx, authority, handle)
		return err
	})
	if err != nil {
		return StockCreateHandleRecord{}, err
	}
	return out, nil
}

// stockHandleHistoricalV1CatalogExact recognizes only the untouched original
// journal for a read-only offline lookup. Partial v2 and changed v1 catalogs
// cannot use this path. No writer or physical identity reader calls it.
func stockHandleHistoricalV1CatalogExact(tx *sql.Tx) bool {
	const table = "offline_stock_create_handles"
	expected := 0
	for _, object := range sqliteOfflineStockJournalObjects {
		if object.table != table {
			continue
		}
		expected++
		var got string
		if err := tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE type=? AND name=? AND tbl_name=?",
			object.kind, object.name, object.table).Scan(&got); err != nil || got != object.sql {
			return false
		}
	}
	var objects, newer int
	if tx.QueryRow(`SELECT COUNT(*) FROM main.sqlite_schema
WHERE tbl_name=? AND (type!='index' OR sql IS NOT NULL)`, table).Scan(&objects) != nil || expected != 3 || objects != expected {
		return false
	}
	return tx.QueryRow(`SELECT COUNT(*) FROM main.sqlite_schema
WHERE name IN ('offline_native_identities','offline_stock_identity_receipts') OR
tbl_name IN ('offline_native_identities','offline_stock_identity_receipts')`).Scan(&newer) == nil && newer == 0
}

func stockCreateHandleRecord(tx *sql.Tx, authority StockProviderAuthority, handle stockhandle.Handle) (StockCreateHandleRecord, error) {
	refuse := func() (StockCreateHandleRecord, error) { return StockCreateHandleRecord{}, ErrStockCreateHandle }
	if handle.String() == "" {
		return refuse()
	}
	var permit, source, instance, domain, resource, create, raw, digest string
	var sequence int64
	err := tx.QueryRow(`SELECT permit_id,stock_source,stock_instance,domain_id,resource_id,create_operation_id,payload,payload_hash,record_sequence
FROM offline_stock_create_handles WHERE handle=?`, handle.String()).Scan(&permit, &source, &instance, &domain, &resource, &create, &raw, &digest, &sequence)
	if err != nil {
		return refuse()
	}
	var stored StockCreateHandleRecord
	if len(raw) == 0 || len(raw) > 4096 || json.Unmarshal([]byte(raw), &stored) != nil || stored.Authority != authority || stored.PermitID != permit || stored.StockSourceIdentity != source || stored.StockInstanceID != instance || stored.DomainID != domain || stored.ResourceID != resource || stored.CreateOperationID != create || stored.RecordedAt.IsZero() || !nativeAuditMatches(tx, sequence, stockCreateHandleAudit, permit) {
		return refuse()
	}
	canonical, _, err := nativeJSON(stored)
	if err != nil || canonical != raw || stockCreateHandleDigest(handle, canonical) != digest {
		return refuse()
	}
	var count int
	var recorded string
	if tx.QueryRow("SELECT count(*),MAX(recorded_at) FROM audit WHERE kind=? AND request_key=?", stockCreateHandleAudit, permit).Scan(&count, &recorded) != nil || count != 1 || recorded != stored.RecordedAt.UTC().Format(time.RFC3339Nano) {
		return refuse()
	}
	facts, err := originalStockCreate(tx, permit, stored.RequestKey, authority)
	if err != nil {
		return refuse()
	}
	facts.RecordedAt = stored.RecordedAt
	rebuilt, _, err := nativeJSON(facts)
	if err != nil || rebuilt != canonical {
		return refuse()
	}
	facts.Handle = handle
	return facts, nil
}

func stockCreateHandleDigest(handle stockhandle.Handle, raw string) string {
	return evidenceDigest([]byte("stock-create-handle/v1\x00" + handle.String() + "\x00" + raw))
}

// Native resources and stock instance rows must not use the nil UUID even
// though the older dispatch validation accepts its canonical syntax.
func stockCreateHandleUUID(value string) bool {
	return value != "00000000-0000-0000-0000-000000000000" && validOperationID(value)
}
