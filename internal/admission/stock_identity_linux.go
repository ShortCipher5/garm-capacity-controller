//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// ErrStockIdentityReceipt never distinguishes a missing receipt from drift.
var ErrStockIdentityReceipt = errors.New("original stock identity receipt unavailable or conflicting")

const nativeIdentityAudit = "offline_native_identity_recorded"
const stockIdentityReceiptAudit = "offline_stock_identity_receipt_recorded"

// NativeIdentityReceipt is the durable owner-attested original-incarnation
// receipt: exact CREATE and START claims and operation IDs, the physical
// instance UUID, the root-disk generation read on both sides of the held
// PID/cgroup observation, and the bracketed dataset GUID. It is not DELETE
// authority, job quiescence, physical absence or release permission.
type NativeIdentityReceipt struct {
	Record          nativeidentity.IdentityRecord
	OwnerServerLeaf string
	ObservedAt      time.Time
}

// StockIdentityReceipt is the versioned identity evidence committed atomically
// with the original CREATE result. Recovery returns exactly this evidence; it
// is never rebuilt from a name, labels or a current provider listing.
type StockIdentityReceipt struct {
	Handle     stockhandle.Handle `json:"-"`
	Record     nativeidentity.IdentityRecord
	RecordedAt time.Time
}

func stockIdentityReceiptDigest(handle stockhandle.Handle, raw string) string {
	return evidenceDigest([]byte("stock-identity-receipt/v2\x00" + handle.String() + "\x00" + raw))
}

// RecordNativeIdentity accepts only a controller-origin live pinned read of
// the owner's held incarnation receipt, after the exact CREATE and START
// terminal receipts, the stopped quota and the runner binding are durable.
// Recording evidence never returns dispatch or release authority.
func (s *SQLiteStore) RecordNativeIdentity(ctx context.Context, observation nativeidentity.IdentityObservation) error {
	if s == nil || ctx == nil || !observation.Valid() {
		return ErrStockIdentityReceipt
	}
	r := observation.Record()
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedStockDispatchForStore(tx) {
			return ErrStockIdentityReceipt
		}
		claim, e := nativeOperationRecord(tx, r.StartStepClaimID)
		if e != nil {
			return e
		}
		envelope, _, e := nativeEnvelopeRecord(tx, claim.PermitID)
		if e != nil {
			return e
		}
		binding, e := nativeDomainRecord(tx, envelope.DomainBindingSequence)
		if e != nil {
			return e
		}
		if claim.Step != NativeStart || observation.OwnerServerLeaf() != binding.Spec.OwnerServerLeaf ||
			r.PermitID != claim.PermitID || r.EnvelopeDigest != claim.EnvelopeDigest || r.ParentClaimID != claim.ParentClaimID ||
			r.DomainID != envelope.DomainID || r.PolicyDigest != envelope.PolicyDigest || r.NativeName != envelope.NativeName ||
			observation.ObservedAt().Before(claim.ClaimedAt) || !nativeEvidenceFresh(tx, observation.ObservedAt(), s.now()) {
			return ErrStockIdentityReceipt
		}
		create, e := nativeOperationByStep(tx, claim.PermitID, NativeCreateStopped)
		if e != nil || create.ID != r.CreateStepClaimID {
			return ErrStockIdentityReceipt
		}
		created, e := nativeReceiptRecord(tx, create.ID, "succeeded")
		if e != nil || created.Record.OperationID != r.CreateOperationID || created.Record.ResourceID != r.ResourceID {
			return ErrStockIdentityReceipt
		}
		started, e := nativeReceiptRecord(tx, claim.ID, "succeeded")
		if e != nil || started.Record.OperationID != r.StartOperationID || started.Record.ResourceID != r.ResourceID ||
			observation.ObservedAt().Before(started.ObservedAt) {
			return ErrStockIdentityReceipt
		}
		quota, e := nativeQuotaRecord(tx, create.ID)
		if e != nil || quota.Record.ResourceID != r.ResourceID || quota.Record.DatasetGUID != r.DatasetGUID {
			return ErrStockIdentityReceipt
		}
		runner, e := nativeRunnerBinding(tx, claim.PermitID)
		if e != nil || runner.ResourceID != r.ResourceID {
			return ErrStockIdentityReceipt
		}
		old, e := nativeIdentityReceiptRecord(tx, claim.PermitID)
		if e == nil {
			if old.Record != r {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		var historical bool
		if e := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE kind=? AND request_key=?)", nativeIdentityAudit, claim.PermitID).Scan(&historical); e != nil {
			return e
		}
		if historical {
			return ErrStockIdentityReceipt
		}
		out := NativeIdentityReceipt{Record: r, OwnerServerLeaf: observation.OwnerServerLeaf(), ObservedAt: observation.ObservedAt()}
		raw, hash, e := nativeJSON(out)
		if e != nil {
			return e
		}
		seq, e := nativeAuditSequence(tx, nativeIdentityAudit, claim.PermitID, s.now())
		if e != nil {
			return e
		}
		_, e = tx.Exec("INSERT INTO offline_native_identities(permit_id,start_step_claim_id,payload,payload_hash,record_sequence) VALUES(?,?,?,?,?)", claim.PermitID, r.StartStepClaimID, raw, hash, seq)
		return e
	})
}

// nativeIdentityReceiptRecord re-derives the durable incarnation receipt from
// the stored payload and the full protected parent chain. Any drift refuses.
func nativeIdentityReceiptRecord(tx *sql.Tx, permit string) (NativeIdentityReceipt, error) {
	refuse := func() (NativeIdentityReceipt, error) { return NativeIdentityReceipt{}, ErrStockIdentityReceipt }
	var raw, hash string
	var seq int64
	if e := tx.QueryRow("SELECT payload,payload_hash,record_sequence FROM offline_native_identities WHERE permit_id=?", permit).Scan(&raw, &hash, &seq); e != nil {
		return NativeIdentityReceipt{}, e
	}
	var stored NativeIdentityReceipt
	if len(raw) == 0 || len(raw) > 4096 || json.Unmarshal([]byte(raw), &stored) != nil || !stored.Record.Valid() || stored.Record.PermitID != permit || stored.OwnerServerLeaf == "" || stored.ObservedAt.IsZero() {
		return refuse()
	}
	canonical, digest, e := nativeJSON(stored)
	if e != nil || canonical != raw || digest != hash || !nativeAuditMatches(tx, seq, nativeIdentityAudit, permit) {
		return refuse()
	}
	r := stored.Record
	claim, e := nativeOperationRecord(tx, r.StartStepClaimID)
	if e != nil || claim.Step != NativeStart || claim.PermitID != permit {
		return refuse()
	}
	envelope, envelopeDigest, e := nativeEnvelopeRecord(tx, permit)
	if e != nil || envelopeDigest != r.EnvelopeDigest {
		return refuse()
	}
	binding, e := nativeDomainRecord(tx, envelope.DomainBindingSequence)
	if e != nil || binding.Spec.OwnerServerLeaf != stored.OwnerServerLeaf {
		return refuse()
	}
	create, e := nativeOperationByStep(tx, permit, NativeCreateStopped)
	if e != nil || create.ID != r.CreateStepClaimID {
		return refuse()
	}
	created, e := nativeReceiptRecord(tx, create.ID, "succeeded")
	if e != nil || created.Record.OperationID != r.CreateOperationID || created.Record.ResourceID != r.ResourceID {
		return refuse()
	}
	started, e := nativeReceiptRecord(tx, claim.ID, "succeeded")
	if e != nil || started.Record.OperationID != r.StartOperationID || started.Record.ResourceID != r.ResourceID || stored.ObservedAt.Before(started.ObservedAt) {
		return refuse()
	}
	quota, e := nativeQuotaRecord(tx, create.ID)
	if e != nil || quota.Record.ResourceID != r.ResourceID || quota.Record.DatasetGUID != r.DatasetGUID {
		return refuse()
	}
	runner, e := nativeRunnerBinding(tx, permit)
	if e != nil || runner.ResourceID != r.ResourceID {
		return refuse()
	}
	if r.ParentClaimID != claim.ParentClaimID || r.DomainID != envelope.DomainID || r.PolicyDigest != envelope.PolicyDigest || r.NativeName != envelope.NativeName {
		return refuse()
	}
	return stored, nil
}

// stockIdentityReceiptRecord re-derives the versioned receipt committed with
// the original handle. The handle binding, payload hash, audit marker and the
// full parent chain must all agree.
func stockIdentityReceiptRecord(tx *sql.Tx, permit string, handle stockhandle.Handle) (StockIdentityReceipt, error) {
	refuse := func() (StockIdentityReceipt, error) { return StockIdentityReceipt{}, ErrStockIdentityReceipt }
	if handle.String() == "" {
		return refuse()
	}
	var raw, hash string
	var seq int64
	if e := tx.QueryRow("SELECT payload,payload_hash,record_sequence FROM offline_stock_identity_receipts WHERE handle=?", handle.String()).Scan(&raw, &hash, &seq); e != nil {
		return StockIdentityReceipt{}, e
	}
	var stored StockIdentityReceipt
	if len(raw) == 0 || len(raw) > 4096 || json.Unmarshal([]byte(raw), &stored) != nil || !stored.Record.Valid() || stored.RecordedAt.IsZero() {
		return refuse()
	}
	canonical, _, e := nativeJSON(stored)
	if e != nil || canonical != raw || stockIdentityReceiptDigest(handle, canonical) != hash || !nativeAuditMatches(tx, seq, stockIdentityReceiptAudit, permit) {
		return refuse()
	}
	var count int
	var recorded string
	if tx.QueryRow("SELECT count(*),MAX(recorded_at) FROM audit WHERE kind=? AND request_key=?", stockIdentityReceiptAudit, permit).Scan(&count, &recorded) != nil || count != 1 || recorded != stored.RecordedAt.UTC().Format(time.RFC3339Nano) {
		return refuse()
	}
	identity, e := nativeIdentityReceiptRecord(tx, permit)
	if e != nil || identity.Record != stored.Record {
		return refuse()
	}
	stored.Handle = handle
	return stored, nil
}

// confirmedOfflineStockCreateLineage checks the same committed v2 history for
// recovery and later observations. It proves durable ledger consistency, not
// current liveness, physical absence, writer exclusion or release authority.
func confirmedOfflineStockCreateLineage(tx *sql.Tx, authority StockProviderAuthority, handle stockhandle.Handle) (StockCreateHandleRecord, StockIdentityReceipt, error) {
	refuse := func() (StockCreateHandleRecord, StockIdentityReceipt, error) {
		return StockCreateHandleRecord{}, StockIdentityReceipt{}, ErrStockIdentityReceipt
	}
	if !stockHandleCatalogExact(tx) {
		return refuse()
	}
	record, err := stockCreateHandleRecord(tx, authority, handle)
	if err != nil {
		return refuse()
	}
	dispatch, permit, err := dispatchRecord(tx, record.RequestKey)
	if err != nil || permit != record.PermitID || dispatch.State != "confirmed" ||
		dispatch.OriginalPreparationSequence != 0 || dispatch.StockProviderSequence <= 0 ||
		dispatch.HostBindingSequence != record.HostBindingSequence ||
		dispatch.OperationID != record.StartOperationID || dispatch.ResourceID != record.ResourceID {
		return refuse()
	}
	var cancelled bool
	if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM cancellations WHERE request_key=?)", record.RequestKey).Scan(&cancelled) != nil || cancelled {
		return refuse()
	}
	receipt, err := stockIdentityReceiptRecord(tx, record.PermitID, handle)
	if err != nil || !receipt.RecordedAt.Equal(record.RecordedAt) {
		return refuse()
	}
	var handleSequence, identitySequence int64
	if tx.QueryRow("SELECT record_sequence FROM offline_stock_create_handles WHERE handle=?", handle.String()).Scan(&handleSequence) != nil ||
		tx.QueryRow("SELECT record_sequence FROM offline_stock_identity_receipts WHERE handle=?", handle.String()).Scan(&identitySequence) != nil ||
		handleSequence <= 0 || identitySequence <= handleSequence {
		return refuse()
	}
	// Count all markers, not just the well-formed subset. A duplicate or
	// contradictory marker must never disappear behind the matching filter.
	var count int
	var confirmationSequence int64
	var recordedAt string
	if tx.QueryRow(`SELECT COUNT(*),COALESCE(MAX(sequence),0),COALESCE(MAX(recorded_at),'')
FROM audit WHERE kind=? AND request_key=?`, offlineStockConfirmationAudit, permit).Scan(&count, &confirmationSequence, &recordedAt) != nil ||
		count != 1 || confirmationSequence <= identitySequence || recordedAt != record.RecordedAt.UTC().Format(time.RFC3339Nano) {
		return refuse()
	}
	return record, receipt, nil
}

// LookupStockIdentityReceipt is the authorized recovery read for the exact
// versioned identity evidence committed with the original result. It is
// physically read-only, verifies the exact journal schema and immutability
// guards, repeats every original-evidence and scope check, and never rebuilds
// identity from a name, labels or a current provider listing.
func (s *SQLiteStore) LookupStockIdentityReceipt(ctx context.Context, authority StockProviderAuthority, handle stockhandle.Handle) (StockIdentityReceipt, error) {
	if s == nil || ctx == nil || !s.permitsGuardedTier1Store() || handle.String() == "" {
		return StockIdentityReceipt{}, ErrStockIdentityReceipt
	}
	var out StockIdentityReceipt
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		_, receipt, err := confirmedOfflineStockCreateLineage(tx, authority, handle)
		out = receipt
		return err
	})
	if err != nil {
		return StockIdentityReceipt{}, err
	}
	return out, nil
}
