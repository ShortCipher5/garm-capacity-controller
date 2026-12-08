//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeretained"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// ErrStockRelease identifies missing, unverified, mismatched or stale
// retirement evidence. Every mismatch fails closed: the reservation stays
// charged and no tombstone is written.
var ErrStockRelease = errors.New("original stock runner release evidence unavailable or conflicting")

const stockReleaseAudit = "released_original_stock_runner"

// stockReleaseEvidence is the durable, independently verifiable retirement
// result retained inside the release tombstone: the exact original handle and
// incarnation from the versioned identity receipt, joined to the verified
// retained diagnostics of the exact canonical DELETE.
type stockReleaseEvidence struct {
	Handle      string
	ResourceID  string
	Generation  string
	DatasetGUID string
	Diagnostics nativeretained.Descriptor
}

// ReleaseOriginalStockRunner frees exactly one charged slot after the exact
// original runner and its storage are proven retired. ONE BEGIN IMMEDIATE
// transaction re-derives the original handle and versioned identity receipt,
// the complete canonical retirement chain (root-fenced intent, STOP and DELETE
// terminal successes) and the verified retained diagnostics, checks the
// hold/cancel state, and writes the immutable tombstone that removes the
// charge from all budget accounting. An API 404 or a database tombstone alone
// is never physical absence: the retained diagnostics join kernel-held
// namespace termination, instance absence and root storage accounting to the
// exact DELETE receipt. Any mismatch fails closed with the full charge
// retained. An already-released identity is refused; LookupRelease returns the
// durable tombstone, so retries, restart or a stale writer can never
// double-credit capacity.
func (s *SQLiteStore) ReleaseOriginalStockRunner(ctx context.Context, authority StockProviderAuthority, handle stockhandle.Handle, diagnostics nativeretained.Observation) (Release, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || s.RuntimeLineageBound() || handle.String() == "" || !diagnostics.Valid() {
		return Release{}, ErrStockRelease
	}
	d := diagnostics.Record()
	if nativeretained.ValidateDescriptor(d) != nil {
		return Release{}, ErrStockRelease
	}
	var result Release
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		if !preparedOfflineStockDispatch(tx) {
			return ErrStockRelease
		}
		config, ready, epoch, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		if !ready || epoch == int64(1<<63-1) || !sqliteObservationsFresh(config, s.now()) {
			return ErrReconciliation
		}
		record, receipt, err := confirmedOfflineStockCreateLineage(tx, authority, handle)
		if err != nil || !matchesStockReleaseOwner(tx, record, d.Owner) {
			return ErrStockRelease
		}
		// The complete canonical retirement chain, re-derived: the root-fenced
		// intent (which pins the terminal job and exact incarnation), then STOP
		// and DELETE terminal successes, all matching the versioned receipt's
		// instance and storage identity.
		intent, _, err := nativeRetirementIntent(tx, record.PermitID)
		if err != nil || intent.RequestKey != record.RequestKey || intent.NativeName != record.NativeName ||
			intent.DomainID != record.DomainID || intent.ResourceID != receipt.Record.ResourceID || intent.DatasetGUID != receipt.Record.DatasetGUID {
			return ErrStockRelease
		}
		stop, err := nativeRetirementClaimByStep(tx, record.PermitID, NativeRetireStop)
		if err != nil {
			return ErrStockRelease
		}
		if _, err := nativeRetirementReceipt(tx, stop.ID, "succeeded"); err != nil {
			return ErrStockRelease
		}
		deleted, err := nativeRetirementClaimByStep(tx, record.PermitID, NativeRetireDelete)
		if err != nil {
			return ErrStockRelease
		}
		deleteReceipt, err := nativeRetirementReceipt(tx, deleted.ID, "succeeded")
		if err != nil {
			return ErrStockRelease
		}
		// The diagnostics must be the verified retained observation of THIS
		// exact DELETE: same claim, operation, incarnation and storage.
		if d.Delete != deleteReceipt.Record || d.Delete.ResourceID != receipt.Record.ResourceID || d.Delete.DatasetGUID != receipt.Record.DatasetGUID {
			return ErrStockRelease
		}
		// The retained observations must be current at the release boundary,
		// never a stale or replayed diagnostic captured before the DELETE.
		now := s.now()
		if !stockReleaseObservationsFresh(d, diagnostics.ObservedAt(), now, config.MaxObservationAge) {
			return ErrStockRelease
		}
		if d.IssuedAt.Before(deleteReceipt.ObservedAt) || diagnostics.ObservedAt().Before(deleteReceipt.ObservedAt) {
			return ErrStockRelease
		}
		// Hold/cancel state: the exact reservation is still charged, never
		// cancelled, never already released, and not currently inventoried.
		if _, err := releaseRecord(tx, record.RequestKey); err == nil {
			return ErrDenied
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var cancelled bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM cancellations WHERE request_key=?)", record.RequestKey).Scan(&cancelled) != nil || cancelled {
			return ErrStockRelease
		}
		plan, err := executionPlanRecord(tx, record.RequestKey)
		if err != nil {
			return ErrStockRelease
		}
		reservations, err := sqliteReservations(tx)
		if err != nil {
			return err
		}
		reservation, ok := reservations[record.RequestKey]
		if !ok || reservation.Request != plan.Request || (reservation.State != "creating" && reservation.State != "idle" && reservation.State != "running") {
			return ErrStockRelease
		}
		var inventoried int
		if tx.QueryRow("SELECT COUNT(*) FROM inventory WHERE reservation_key=?", record.RequestKey).Scan(&inventoried) != nil || inventoried != 0 {
			return ErrStockRelease
		}
		evidence := stockReleaseEvidence{Handle: handle.String(), ResourceID: receipt.Record.ResourceID, Generation: receipt.Record.Generation, DatasetGUID: receipt.Record.DatasetGUID, Diagnostics: d}
		encoded, err := json.Marshal(evidence)
		if err != nil || len(encoded) == 0 || len(encoded) > 16384 {
			return ErrStockRelease
		}
		at := s.now().UTC()
		if at.IsZero() || at.Before(now) || !diagnostics.Valid() ||
			!stockReleaseObservationsFresh(d, diagnostics.ObservedAt(), at, config.MaxObservationAge) {
			return ErrStockRelease
		}
		if !sqliteObservationsFresh(config, at) {
			return ErrReconciliation
		}
		if _, err := tx.Exec("INSERT INTO releases(request_key,pool,host,cpu,ram,disk,runners,absence_digest,record,released_at) VALUES(?,?,?,?,?,?,?,?,?,?)", record.RequestKey, plan.Request.Pool, plan.Request.Host, plan.Request.Resources.CPU, plan.Request.Resources.RAM, plan.Request.Resources.Disk, plan.Request.Resources.Runners, evidenceDigest(encoded), encoded, at.Format(time.RFC3339Nano)); err != nil {
			return err
		}
		if err := sqliteAudit(tx, stockReleaseAudit, record.RequestKey, at); err != nil {
			return err
		}
		result = Release{Request: plan.Request, AbsenceDigest: evidenceDigest(encoded), ReleasedAt: at}
		return nil
	})
	if err != nil {
		return Release{}, err
	}
	return result, nil
}

// stockReleaseObservationsFresh applies the configured horizon at both the
// initial evidence check and the final write timestamp. Age equal to the
// horizon remains admissible, as in the existing reconciliation check.
func stockReleaseObservationsFresh(d nativeretained.Descriptor, verifiedAt, now time.Time, maxAge time.Duration) bool {
	for _, at := range [...]time.Time{d.IssuedAt, d.NamespaceObservedAt, d.InstanceObservedAt, d.StorageObservedAt, verifiedAt} {
		if at.IsZero() || at.After(now) || now.Sub(at) > maxAge {
			return false
		}
	}
	return true
}

// matchesStockReleaseOwner joins the live TLS-verified owner descriptor to
// the original enrollment, not the caller's expected descriptor. Observe
// already verifies that the peer leaf is exactly the descriptor's server
// leaf. Enrollment pins roles and the native daemon identity, not an HTTPS
// address. An address or runner name alone never proves this association.
func matchesStockReleaseOwner(tx *sql.Tx, record StockCreateHandleRecord, owner nativeidentity.Descriptor) bool {
	envelope, _, err := nativeEnvelopeRecord(tx, record.PermitID)
	if err != nil || envelope.DomainID != record.DomainID || envelope.Host != record.Host || envelope.HostBindingSequence != record.HostBindingSequence {
		return false
	}
	domain, err := nativeDomainRecord(tx, envelope.DomainBindingSequence)
	if err != nil {
		return false
	}
	spec := domain.Spec
	if spec.Host != record.Host || spec.HostBindingSequence != record.HostBindingSequence ||
		spec.DomainID != envelope.DomainID || spec.PolicyDigest != envelope.PolicyDigest ||
		spec.DomainID != owner.DomainID || spec.PolicyDigest != owner.PolicyDigest ||
		spec.OwnerClientLeaf != owner.OwnerClientLeaf || spec.OwnerServerLeaf != owner.OwnerServerLeaf {
		return false
	}
	host, err := scanHostBinding(tx.QueryRow(`SELECT host,server_key,origin,scope,server_name,server_version,bound_sequence,bound_at
FROM host_bindings WHERE host=?`, spec.Host).Scan)
	if err != nil || host.Sequence != spec.HostBindingSequence || !nativeAuditMatches(tx, host.Sequence, "host_identity_bound", host.Host) {
		return false
	}
	return host.Matches(HostBinding{
		Host: spec.Host, ServerKeyFingerprint: owner.NativeServerKey, OriginFingerprint: owner.NativeOrigin,
		ScopeFingerprint: owner.NativeScope, ServerName: owner.NativeServerName, ServerVersion: owner.NativeServerVersion,
	})
}
