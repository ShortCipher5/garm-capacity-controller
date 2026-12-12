//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeretained"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

var (
	// ErrUnqualifiedStorageBackend refuses physical retirement release for any
	// storage backend other than explicitly supported "zfs".
	ErrUnqualifiedStorageBackend = errors.New("storage backend unqualified for one-time slot release")
	// ErrStockAlreadyReleased refuses duplicate release attempts so replayed or
	// stale proof can never release a second slot or another reservation.
	ErrStockAlreadyReleased = errors.New("original stock runner slot already released; duplicate release refused")
)

const guardedStockReleaseAudit = "released_guarded_original_stock_runner"

type guardedStockReleaseEvidence struct {
	Version          string                                 `json:"version"`
	Handle           string                                 `json:"handle"`
	RequestKey       string                                 `json:"request_key"`
	PermitID         string                                 `json:"permit_id"`
	GroupID          string                                 `json:"group_id,omitempty"`
	OwnerIncarnation string                                 `json:"owner_incarnation"`
	OwnerScopeSHA256 string                                 `json:"owner_scope_sha256"`
	ResourceID       string                                 `json:"resource_id"`
	Generation       string                                 `json:"generation"`
	StorageBackend   string                                 `json:"storage_backend"`
	Dataset          string                                 `json:"dataset"`
	DatasetGUID      string                                 `json:"dataset_guid"`
	PIDNamespaceIno  uint64                                 `json:"pid_namespace_inode"`
	CgroupIno        uint64                                 `json:"cgroup_inode"`
	Proof            nativeretained.PhysicalProofDescriptor `json:"proof"`
}

type GuardedStockReleaseResult struct {
	Release          Release
	Handle           stockhandle.Handle
	RequestKey       string
	PermitID         string
	GroupID          string
	OwnerIncarnation string
}

// ReleaseGuardedOriginalStockRunner frees at most ONE charged slot for the
// exact (request_key, incarnation, owner, group) tuple inside a single
// BEGIN IMMEDIATE transaction after verifying authenticated ZFS physical
// retirement proof (held cgroup removal, held PID-namespace termination,
// post-DELETE 404 absence, and ZFS dataset/GUID absence with Freeing==0).
// Duplicate, stale, or mismatched proof never releases a second slot or any
// other reservation.
func (s *SQLiteStore) ReleaseGuardedOriginalStockRunner(ctx context.Context, authority StockProviderAuthority, handle stockhandle.Handle, proof nativeretained.PhysicalProofObservation, expectedGroupID ...string) (GuardedStockReleaseResult, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() || handle.String() == "" || len(expectedGroupID) > 1 {
		return GuardedStockReleaseResult{}, ErrStockRelease
	}
	if !proof.Valid() {
		return GuardedStockReleaseResult{}, ErrStockRelease
	}
	d := proof.Record()
	if d.StorageBackend != "zfs" || d.Original.StorageBackend != "zfs" {
		return GuardedStockReleaseResult{}, ErrUnqualifiedStorageBackend
	}
	if err := nativeretained.ValidatePhysicalProofDescriptor(d); err != nil {
		if errors.Is(err, nativeretained.ErrUnqualifiedBackend) {
			return GuardedStockReleaseResult{}, ErrUnqualifiedStorageBackend
		}
		return GuardedStockReleaseResult{}, ErrStockRelease
	}
	wantGroup := ""
	if len(expectedGroupID) == 1 {
		wantGroup = expectedGroupID[0]
	}

	var out GuardedStockReleaseResult
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		var activation Tier1ActivationRecord
		var activeAuthority Tier1WriterAuthorityState
		if s.ActiveTier1WriterBound() {
			// The proof was fetched outside SQLite. Check the pinned writer's
			// current authority inside the same transaction as the release,
			// so a completed fence or handover wins over an in-flight proof.
			if s.WriterAuthorityID() == "" {
				return ErrTier1WriterAuthority
			}
			var err error
			activation, activeAuthority, err = s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
			if err != nil {
				return err
			}
		} else if !s.preparedGuardedTier1ForStore(tx) {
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
		physical, err := guardedStockPhysicalBindingTx(tx, authority, handle)
		if err != nil {
			return ErrStockRelease
		}
		if physical.StorageBackend != "zfs" {
			return ErrUnqualifiedStorageBackend
		}
		epochBinding, err := nativeOwnerEpochRecordTx(tx, physical.DomainBindingSequence)
		if err != nil {
			return ErrNativeOwnerFence
		}
		if d.OwnerIncarnation != epochBinding.OwnerIncarnation ||
			d.OwnerScopeSHA256 != epochBinding.OwnerScopeSHA256 ||
			physical.OwnerIncarnation != epochBinding.OwnerIncarnation ||
			physical.OwnerScopeSHA256 != epochBinding.OwnerScopeSHA256 {
			return ErrNativeOwnerFence
		}

		// Match every immutable original physical identifier.
		if d.Original.PermitID != physical.PermitID ||
			d.Original.DomainID != physical.DomainID ||
			d.Original.PolicyDigest != physical.PolicyDigest ||
			d.Original.NativeName != physical.NativeName ||
			d.Original.CreateStepClaimID != physical.CreateStepClaimID ||
			d.Original.CreateOperationID != physical.CreateOperationID ||
			d.Original.StartStepClaimID != physical.StartStepClaimID ||
			d.Original.StartOperationID != physical.StartOperationID ||
			d.Original.ResourceID != physical.ResourceID ||
			d.Original.Generation != physical.Generation ||
			d.Original.Dataset != physical.Dataset ||
			d.Original.DatasetGUID != physical.DatasetGUID ||
			d.Original.PIDNamespaceInode != physical.PIDNamespaceInode ||
			d.Original.CgroupInode != physical.CgroupInode ||
			d.Original.IdentityRecord() != receipt.Record ||
			!d.CgroupRemoved || d.CgroupInode != physical.CgroupInode ||
			!d.NamespaceTerminated || d.NamespaceInode != physical.PIDNamespaceInode ||
			!d.InstanceAbsent || !d.DatasetIdentityAbsent || d.PoolFreeingBytes != 0 {
			return ErrStockRelease
		}

		// Verify complete root-fence + retirement STOP/DELETE chain.
		fence, err := nativeRootFence(tx, record.PermitID)
		if err != nil || fence.Journal.ResourceID != physical.ResourceID {
			return ErrStockRelease
		}
		intent, _, err := nativeRetirementIntent(tx, record.PermitID)
		if err != nil || intent.RequestKey != record.RequestKey || intent.NativeName != record.NativeName ||
			intent.DomainID != record.DomainID || intent.ResourceID != physical.ResourceID ||
			intent.Dataset != physical.Dataset || intent.DatasetGUID != physical.DatasetGUID {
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
		if err != nil || d.Delete != deleteReceipt.Record ||
			d.Delete.ResourceID != physical.ResourceID || d.Delete.Dataset != physical.Dataset ||
			d.Delete.DatasetGUID != physical.DatasetGUID {
			return ErrStockRelease
		}

		now := s.now()
		if !guardedPhysicalProofFresh(d, proof.ObservedAt(), deleteReceipt.ObservedAt, now, config.MaxObservationAge) {
			return ErrStockRelease
		}

		// Refuse duplicate release before touching reservations or writing anything.
		if _, err := releaseRecord(tx, record.RequestKey); err == nil {
			return ErrStockAlreadyReleased
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var auditReleased bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE kind IN (?,?) AND request_key=?)",
			stockReleaseAudit, guardedStockReleaseAudit, record.RequestKey).Scan(&auditReleased) != nil || auditReleased {
			return ErrStockAlreadyReleased
		}
		var cancelled bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM cancellations WHERE request_key=?)", record.RequestKey).Scan(&cancelled) != nil || cancelled {
			return ErrStockRelease
		}

		plan, err := executionPlanRecord(tx, record.RequestKey)
		if err != nil || plan.Request.Host != physical.Host || plan.Request.Pool != authority.PoolID {
			return ErrStockRelease
		}
		policy, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return ErrStockRelease
		}
		groups, err := indexGroups(policy)
		if err != nil {
			return ErrStockRelease
		}
		groupID := groups.byPool[plan.Request.Pool]
		if len(policy.Groups) > 0 && (groupID == "" || !groups.hasHost(groupID, plan.Request.Host)) {
			return ErrStockRelease
		}
		if wantGroup != "" && groupID != wantGroup {
			return ErrStockRelease
		}
		if s.ActiveTier1WriterBound() {
			shared, err := s.readSharedAdmission(tx, policy, Allocations{})
			if err != nil {
				return ErrStockRelease
			}
			approved := false
			for _, scope := range activation.Spec.Scopes {
				if scope.Authority == authority && scope.Host == physical.Host && scope.GroupID == groupID &&
					shared.matchesTier1Scope(scope) && shared.profiles[scope.PoolID].SourceIdentity == physical.StockSourceIdentity {
					approved = true
					break
				}
			}
			if !approved {
				return ErrStockRelease
			}
		}

		reservations, err := sqliteReservations(tx)
		if err != nil {
			return err
		}
		reservation, ok := reservations[record.RequestKey]
		if !ok || reservation.Request != plan.Request || reservation.Request.Resources.Runners != 1 ||
			(reservation.State != "creating" && reservation.State != "idle" && reservation.State != "running") {
			return ErrStockRelease
		}
		var inventoried int
		if tx.QueryRow("SELECT COUNT(*) FROM inventory WHERE reservation_key=?", record.RequestKey).Scan(&inventoried) != nil || inventoried != 0 {
			return ErrStockRelease
		}

		evidence := guardedStockReleaseEvidence{
			Version:          "guarded-stock-release/v1",
			Handle:           handle.String(),
			RequestKey:       record.RequestKey,
			PermitID:         record.PermitID,
			GroupID:          groupID,
			OwnerIncarnation: physical.OwnerIncarnation,
			OwnerScopeSHA256: physical.OwnerScopeSHA256,
			ResourceID:       physical.ResourceID,
			Generation:       physical.Generation,
			StorageBackend:   "zfs",
			Dataset:          physical.Dataset,
			DatasetGUID:      physical.DatasetGUID,
			PIDNamespaceIno:  physical.PIDNamespaceInode,
			CgroupIno:        physical.CgroupInode,
			Proof:            d,
		}
		encoded, err := json.Marshal(evidence)
		if err != nil || len(encoded) == 0 || len(encoded) > 16384 {
			return ErrStockRelease
		}
		at := s.now().UTC()
		if at.IsZero() || at.Before(now) || !proof.Valid() ||
			!guardedPhysicalProofFresh(d, proof.ObservedAt(), deleteReceipt.ObservedAt, at, config.MaxObservationAge) {
			return ErrStockRelease
		}
		if !sqliteObservationsFresh(config, at) {
			return ErrReconciliation
		}
		digest := evidenceDigest(encoded)
		if _, err := tx.Exec(`INSERT INTO releases
(request_key,pool,host,cpu,ram,disk,runners,absence_digest,record,released_at)
VALUES(?,?,?,?,?,?,?,?,?,?)`,
			record.RequestKey, plan.Request.Pool, plan.Request.Host,
			plan.Request.Resources.CPU, plan.Request.Resources.RAM, plan.Request.Resources.Disk, plan.Request.Resources.Runners,
			digest, encoded, at.Format(time.RFC3339Nano)); err != nil {
			return err
		}
		if err := sqliteAudit(tx, guardedStockReleaseAudit, record.RequestKey, at); err != nil {
			return err
		}
		if s.ActiveTier1WriterBound() {
			var auditSeq int64
			if err := tx.QueryRow("SELECT max(sequence) FROM audit").Scan(&auditSeq); err != nil {
				return err
			}
			gen := activeAuthority.Generation
			releaseOpID := evidenceDigest([]byte("tier1-active-release-op/v1\x00" + record.RequestKey + "\x00" + digest))
			activePayload := string(encoded)
			if len(activePayload) > 8192 {
				compact, mErr := json.Marshal(map[string]any{
					"handle":            handle.String(),
					"request_key":       record.RequestKey,
					"permit_id":         record.PermitID,
					"group_id":          groupID,
					"owner_incarnation": physical.OwnerIncarnation,
					"resource_id":       physical.ResourceID,
					"dataset_guid":      physical.DatasetGUID,
					"proof_digest":      digest,
					"writer_generation": gen,
					"operation_id":      releaseOpID,
				})
				if mErr != nil {
					return ErrStockRelease
				}
				activePayload = string(compact)
			}
			activeHash := evidenceDigest([]byte("tier1-active-release/v1\x00" + handle.String() + "\x00" + activePayload))
			if _, err := tx.Exec(
				`INSERT INTO tier1_active_releases(
 handle,request_key,permit_id,owner_incarnation,owner_scope_sha256,group_id,
 writer_generation,operation_id,proof_digest,payload,payload_hash,record_sequence
) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
				handle.String(), record.RequestKey, record.PermitID, physical.OwnerIncarnation, physical.OwnerScopeSHA256, groupID,
				gen, releaseOpID, digest, activePayload, activeHash, auditSeq,
			); err != nil {
				return err
			}
		}
		out = GuardedStockReleaseResult{
			Release:          Release{Request: plan.Request, AbsenceDigest: digest, ReleasedAt: at},
			Handle:           handle,
			RequestKey:       record.RequestKey,
			PermitID:         record.PermitID,
			GroupID:          groupID,
			OwnerIncarnation: physical.OwnerIncarnation,
		}
		return nil
	})
	if err != nil {
		return GuardedStockReleaseResult{}, err
	}
	return out, nil
}

func guardedPhysicalProofFresh(d nativeretained.PhysicalProofDescriptor, observedAt, deleteObservedAt, now time.Time, maxAge time.Duration) bool {
	if observedAt.Before(deleteObservedAt) || d.IssuedAt.Before(deleteObservedAt) {
		return false
	}
	for _, ts := range [...]time.Time{
		d.IssuedAt, d.CgroupObservedAt, d.NamespaceObservedAt,
		d.InstanceObservedAt, d.DatasetObservedAt, d.StorageObservedAt, observedAt,
	} {
		if ts.IsZero() || ts.After(now) || now.Sub(ts) > maxAge {
			return false
		}
	}
	return true
}

// LookupGuardedOriginalStockRelease reads and verifies an already-committed
// one-time guarded release tombstone for (authority, handle) in a read-only
// transaction so lost-ACK DeleteInstance retries can converge idempotently
// without ever releasing a second slot. The internal read can still find an
// exact tombstone during fencing; it cannot authorize or create a new release.
func (s *SQLiteStore) LookupGuardedOriginalStockRelease(ctx context.Context, authority StockProviderAuthority, handle stockhandle.Handle) (GuardedStockReleaseResult, bool, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() || handle.String() == "" {
		return GuardedStockReleaseResult{}, false, ErrStockRelease
	}
	var out GuardedStockReleaseResult
	var found bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedGuardedTier1ForStore(tx) {
			return ErrStockRelease
		}
		physical, err := guardedStockPhysicalBindingTx(tx, authority, handle)
		if err != nil {
			return ErrStockRelease
		}
		rel, err := releaseRecord(tx, physical.RequestKey)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return ErrStockRelease
		}
		var raw []byte
		if err := tx.QueryRow("SELECT record FROM releases WHERE request_key=?", physical.RequestKey).Scan(&raw); err != nil {
			return ErrStockRelease
		}
		var ev guardedStockReleaseEvidence
		if evidenceDigest(raw) != rel.AbsenceDigest || json.Unmarshal(raw, &ev) != nil || ev.Version != "guarded-stock-release/v1" ||
			ev.Handle != handle.String() || ev.RequestKey != physical.RequestKey ||
			ev.PermitID != physical.PermitID || ev.OwnerIncarnation != physical.OwnerIncarnation || ev.OwnerScopeSHA256 != physical.OwnerScopeSHA256 ||
			ev.ResourceID != physical.ResourceID || ev.Generation != physical.Generation ||
			ev.StorageBackend != "zfs" || ev.Dataset != physical.Dataset ||
			ev.DatasetGUID != physical.DatasetGUID || ev.PIDNamespaceIno != physical.PIDNamespaceInode ||
			ev.CgroupIno != physical.CgroupInode {
			return ErrStockRelease
		}
		plan, err := executionPlanRecord(tx, physical.RequestKey)
		if err != nil || rel.Request != plan.Request || plan.Request.Host != physical.Host || plan.Request.Pool != authority.PoolID {
			return ErrStockRelease
		}
		if s.ActiveTier1WriterBound() {
			var proofDigest, operationID, payload, payloadHash string
			var seq, generation int64
			err := tx.QueryRow(`SELECT proof_digest,operation_id,payload,payload_hash,record_sequence,writer_generation
 FROM tier1_active_releases WHERE handle=? AND request_key=? AND permit_id=? AND owner_incarnation=? AND owner_scope_sha256=? AND group_id=?`,
				handle.String(), physical.RequestKey, physical.PermitID, physical.OwnerIncarnation, physical.OwnerScopeSHA256, ev.GroupID).
				Scan(&proofDigest, &operationID, &payload, &payloadHash, &seq, &generation)
			if err != nil || generation < 1 || proofDigest != rel.AbsenceDigest ||
				operationID != evidenceDigest([]byte("tier1-active-release-op/v1\x00"+physical.RequestKey+"\x00"+proofDigest)) ||
				payloadHash != evidenceDigest([]byte("tier1-active-release/v1\x00"+handle.String()+"\x00"+payload)) ||
				!nativeAuditMatches(tx, seq, guardedStockReleaseAudit, physical.RequestKey) {
				return ErrStockRelease
			}
		}
		found = true
		out = GuardedStockReleaseResult{
			Release:          rel,
			Handle:           handle,
			RequestKey:       physical.RequestKey,
			PermitID:         physical.PermitID,
			GroupID:          ev.GroupID,
			OwnerIncarnation: ev.OwnerIncarnation,
		}
		return nil
	})
	if err != nil {
		return GuardedStockReleaseResult{}, false, err
	}
	return out, found, nil
}
