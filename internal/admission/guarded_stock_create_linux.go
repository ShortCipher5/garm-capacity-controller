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

var (
	// ErrGuardedStockCreate refuses missing, conflicting, or unverified guarded
	// stock CREATE intents or physical bindings while preserving charges.
	ErrGuardedStockCreate = errors.New("guarded stock CREATE binding unavailable or conflicting; retain charge")
	// ErrGuardedStockCreateUnresolved indicates an in-flight guarded CREATE
	// cannot be reconciled to an authenticated running physical runner. The
	// reservation remains charged and blocked against second CREATEs.
	ErrGuardedStockCreateUnresolved = errors.New("guarded stock CREATE unresolved; retain charge and do not retry CREATE")
)

const (
	guardedStockCreateIntentAudit    = "guarded_stock_create_intent_bound"
	guardedStockPhysicalBindingAudit = "guarded_stock_physical_binding_recorded"
)

// GuardedStockCreateIntent is persisted BEFORE POST /v1/native/executions so an
// interrupted CREATE or lost ACK is durably tied to the exact request_key,
// permit_id, enrolled owner incarnation, and GARM runner row.
type GuardedStockCreateIntent struct {
	RequestKey            string                 `json:"request_key"`
	PermitID              string                 `json:"permit_id"`
	DomainBindingSequence int64                  `json:"domain_binding_sequence"`
	DomainID              string                 `json:"domain_id"`
	Host                  string                 `json:"host"`
	HostBindingSequence   int64                  `json:"host_binding_sequence"`
	NativeName            string                 `json:"native_name"`
	OwnerIncarnation      string                 `json:"owner_incarnation"`
	OwnerScopeSHA256      string                 `json:"owner_scope_sha256"`
	Authority             StockProviderAuthority `json:"authority"`
	StockSourceIdentity   string                 `json:"stock_source_identity"`
	StockInstanceID       string                 `json:"stock_instance_id"`
	RunnerID              int64                  `json:"runner_id"`
	CommandDigest         string                 `json:"command_digest"`
	EnvelopeDigest        string                 `json:"envelope_digest"`
	BoundAt               time.Time              `json:"bound_at"`
}

// GuardedStockPhysicalBinding commits atomically with StockCreateHandleRecord
// and StockIdentityReceipt, binding the opaque handle to the original Incus
// UUID, root-disk generation, ZFS dataset + GUID, and held PID-namespace and
// cgroup kernel object inodes under the exact owner incarnation.
type GuardedStockPhysicalBinding struct {
	Handle                stockhandle.Handle     `json:"-"`
	Authority             StockProviderAuthority `json:"authority"`
	RequestKey            string                 `json:"request_key"`
	PermitID              string                 `json:"permit_id"`
	DomainBindingSequence int64                  `json:"domain_binding_sequence"`
	DomainID              string                 `json:"domain_id"`
	PolicyDigest          string                 `json:"policy_digest"`
	Host                  string                 `json:"host"`
	HostBindingSequence   int64                  `json:"host_binding_sequence"`
	NativeName            string                 `json:"native_name"`
	OwnerIncarnation      string                 `json:"owner_incarnation"`
	OwnerScopeSHA256      string                 `json:"owner_scope_sha256"`
	StockSourceIdentity   string                 `json:"stock_source_identity"`
	StockInstanceID       string                 `json:"stock_instance_id"`
	RunnerID              int64                  `json:"runner_id"`
	CreateStepClaimID     string                 `json:"create_step_claim_id"`
	CreateOperationID     string                 `json:"create_operation_id"`
	StartStepClaimID      string                 `json:"start_step_claim_id"`
	StartOperationID      string                 `json:"start_operation_id"`
	ResourceID            string                 `json:"resource_id"`
	Generation            string                 `json:"generation"`
	StorageBackend        string                 `json:"storage_backend"`
	Dataset               string                 `json:"dataset"`
	DatasetGUID           string                 `json:"dataset_guid"`
	PIDNamespaceInode     uint64                 `json:"pid_namespace_inode"`
	CgroupInode           uint64                 `json:"cgroup_inode"`
	RecordedAt            time.Time              `json:"recorded_at"`
}

// MatchesCurrentIncarnation joins a fresh owner read to every physical
// coordinate of the original binding, including the accepted CREATE and START.
func (b GuardedStockPhysicalBinding) MatchesCurrentIncarnation(r nativeidentity.CurrentIncarnationRecord) bool {
	return r.Valid() && r.PermitID == b.PermitID && r.DomainID == b.DomainID && r.PolicyDigest == b.PolicyDigest &&
		r.OwnerIncarnation == b.OwnerIncarnation && r.OwnerScopeSHA256 == b.OwnerScopeSHA256 && r.NativeName == b.NativeName &&
		r.CreateOperationID == b.CreateOperationID && r.StartOperationID == b.StartOperationID &&
		r.ResourceID == b.ResourceID && r.Generation == b.Generation && r.StorageBackend == b.StorageBackend &&
		r.Dataset == b.Dataset && r.DatasetGUID == b.DatasetGUID && r.PIDNamespaceInode == b.PIDNamespaceInode && r.CgroupInode == b.CgroupInode
}

// GuardedStockCreateRecord joins the durable handle, identity receipt, pre-CREATE
// intent, and physical kernel/storage binding for one original runner.
type GuardedStockCreateRecord struct {
	Handle   StockCreateHandleRecord
	Identity StockIdentityReceipt
	Intent   GuardedStockCreateIntent
	Physical GuardedStockPhysicalBinding
}

// GuardedDispatchOutcome carries both the canonical dispatch receipt and the
// live physical-identity observation into the atomic confirmation commit.
type GuardedDispatchOutcome struct {
	Receipt  DispatchReceipt
	Physical nativeidentity.PhysicalIdentityObservation
}

type GuardedStockCreateAttempt uint8

const (
	GuardedStockCreateAbsent GuardedStockCreateAttempt = iota
	GuardedStockCreateCommitted
	GuardedStockCreateInFlight
	GuardedStockCreateBlocked
)

func guardedStockCreateIntentDigest(requestKey, raw string) string {
	return evidenceDigest([]byte("guarded-stock-create-intent/v1\x00" + requestKey + "\x00" + raw))
}

func guardedStockPhysicalBindingDigest(handle stockhandle.Handle, raw string) string {
	return evidenceDigest([]byte("guarded-stock-physical-binding/v1\x00" + handle.String() + "\x00" + raw))
}

func validKernelInode(v uint64) bool {
	return v > 0 && v <= 1<<63-1
}

// BindGuardedStockCreateIntent persists the durable operation/request identity
// BEFORE POST /v1/native/executions is sent to the execution owner.
func (s *SQLiteStore) BindGuardedStockCreateIntent(ctx context.Context, permit DispatchPermit, domainBindingSequence int64, authority StockProviderAuthority, commandDigest, stockSourceIdentity, stockInstanceID string, runnerID int64) (GuardedStockCreateIntent, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() ||
		permit.key == "" || permit.id == "" || domainBindingSequence <= 0 ||
		!bindingFingerprint(commandDigest) || !bindingFingerprint(stockSourceIdentity) ||
		!stockCreateHandleUUID(stockInstanceID) || runnerID <= 0 {
		return GuardedStockCreateIntent{}, ErrGuardedStockCreate
	}
	var out GuardedStockCreateIntent
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedGuardedTier1ForStore(tx) {
			return ErrGuardedStockCreate
		}
		epoch, err := nativeOwnerEpochRecordTx(tx, domainBindingSequence)
		if err != nil {
			return ErrNativeOwnerFence
		}
		plan, err := executionPlanRecord(tx, permit.key)
		if err != nil || plan.Request.Host != epoch.Host || plan.HostBindingSequence != epoch.HostBindingSequence {
			return ErrGuardedStockCreate
		}
		origin := stockProviderOrigin{Authority: authority, CommandDigest: commandDigest}
		if err := checkStockProviderOrigin(tx, plan, &origin); err != nil {
			return ErrGuardedStockCreate
		}
		dispatch, originalPermit, err := dispatchRecord(tx, permit.key)
		if err != nil || originalPermit != permit.id || dispatch.State != "intent" ||
			dispatch.OriginalPreparationSequence != 0 || dispatch.StockProviderSequence <= 0 ||
			dispatch.HostBindingSequence != epoch.HostBindingSequence {
			return ErrGuardedStockCreate
		}
		env, envDigest, err := nativeEnvelopeRecord(tx, permit.id)
		if err != nil || env.RequestKey != permit.key || env.DomainBindingSequence != domainBindingSequence ||
			env.DomainID != epoch.DomainID || env.Host != epoch.Host || env.HostBindingSequence != epoch.HostBindingSequence {
			return ErrGuardedStockCreate
		}
		existing, err := guardedStockCreateIntentTx(tx, permit.key)
		if err == nil {
			if existing.PermitID != permit.id || existing.DomainBindingSequence != domainBindingSequence ||
				existing.OwnerIncarnation != epoch.OwnerIncarnation || existing.OwnerScopeSHA256 != epoch.OwnerScopeSHA256 ||
				existing.Authority != authority || existing.StockSourceIdentity != stockSourceIdentity ||
				existing.StockInstanceID != stockInstanceID || existing.RunnerID != runnerID ||
				existing.CommandDigest != commandDigest || existing.EnvelopeDigest != envDigest {
				return ErrConflict
			}
			out = existing
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return ErrGuardedStockCreate
		}
		var collision bool
		if tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM guarded_stock_create_intents WHERE stock_source=? AND stock_instance=?)
OR EXISTS(SELECT 1 FROM offline_stock_create_handles WHERE stock_source=? AND stock_instance=?)
OR EXISTS(SELECT 1 FROM audit WHERE kind=? AND request_key=?)`,
			stockSourceIdentity, stockInstanceID, stockSourceIdentity, stockInstanceID,
			guardedStockCreateIntentAudit, permit.key).Scan(&collision) != nil || collision {
			return ErrGuardedStockCreate
		}
		now := s.now().UTC()
		intent := GuardedStockCreateIntent{
			RequestKey:            permit.key,
			PermitID:              permit.id,
			DomainBindingSequence: domainBindingSequence,
			DomainID:              epoch.DomainID,
			Host:                  epoch.Host,
			HostBindingSequence:   epoch.HostBindingSequence,
			NativeName:            env.NativeName,
			OwnerIncarnation:      epoch.OwnerIncarnation,
			OwnerScopeSHA256:      epoch.OwnerScopeSHA256,
			Authority:             authority,
			StockSourceIdentity:   stockSourceIdentity,
			StockInstanceID:       stockInstanceID,
			RunnerID:              runnerID,
			CommandDigest:         commandDigest,
			EnvelopeDigest:        envDigest,
			BoundAt:               now,
		}
		raw, _, err := nativeJSON(intent)
		if err != nil || len(raw) > 4096 {
			return ErrGuardedStockCreate
		}
		seq, err := nativeAuditSequence(tx, guardedStockCreateIntentAudit, permit.key, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO guarded_stock_create_intents
(request_key,permit_id,domain_binding_sequence,owner_incarnation,stock_source,stock_instance,command_digest,payload,payload_hash,record_sequence)
VALUES(?,?,?,?,?,?,?,?,?,?)`,
			permit.key, permit.id, domainBindingSequence, intent.OwnerIncarnation,
			intent.StockSourceIdentity, intent.StockInstanceID, intent.CommandDigest,
			raw, guardedStockCreateIntentDigest(permit.key, raw), seq); err != nil {
			return ErrGuardedStockCreate
		}
		out, err = guardedStockCreateIntentTx(tx, permit.key)
		return err
	})
	if err != nil {
		return GuardedStockCreateIntent{}, err
	}
	return out, nil
}

func guardedStockCreateIntentTx(tx *sql.Tx, requestKey string) (GuardedStockCreateIntent, error) {
	refuse := func() (GuardedStockCreateIntent, error) { return GuardedStockCreateIntent{}, ErrGuardedStockCreate }
	var permit, ownerIncarnation, stockSource, stockInstance, commandDigest, raw, digest string
	var domainSeq, seq int64
	err := tx.QueryRow(`SELECT permit_id,domain_binding_sequence,owner_incarnation,stock_source,stock_instance,command_digest,payload,payload_hash,record_sequence
FROM guarded_stock_create_intents WHERE request_key=?`, requestKey).Scan(
		&permit, &domainSeq, &ownerIncarnation, &stockSource, &stockInstance, &commandDigest, &raw, &digest, &seq)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return GuardedStockCreateIntent{}, sql.ErrNoRows
		}
		return refuse()
	}
	var stored GuardedStockCreateIntent
	if len(raw) == 0 || len(raw) > 4096 || json.Unmarshal([]byte(raw), &stored) != nil ||
		stored.RequestKey != requestKey || stored.PermitID != permit || stored.DomainBindingSequence != domainSeq ||
		stored.OwnerIncarnation != ownerIncarnation || !validOwnerEpochHash(stored.OwnerIncarnation) ||
		!validOwnerEpochHash(stored.OwnerScopeSHA256) || stored.StockSourceIdentity != stockSource ||
		stored.StockInstanceID != stockInstance || !stockCreateHandleUUID(stored.StockInstanceID) ||
		stored.RunnerID <= 0 || stored.CommandDigest != commandDigest || stored.BoundAt.IsZero() ||
		!nativeAuditMatches(tx, seq, guardedStockCreateIntentAudit, requestKey) {
		return refuse()
	}
	canonical, _, err := nativeJSON(stored)
	if err != nil || canonical != raw || guardedStockCreateIntentDigest(requestKey, canonical) != digest {
		return refuse()
	}
	epoch, err := nativeOwnerEpochRecordTx(tx, domainSeq)
	if err != nil || epoch.DomainID != stored.DomainID || epoch.Host != stored.Host ||
		epoch.HostBindingSequence != stored.HostBindingSequence ||
		epoch.OwnerIncarnation != stored.OwnerIncarnation || epoch.OwnerScopeSHA256 != stored.OwnerScopeSHA256 {
		return refuse()
	}
	env, envDigest, err := nativeEnvelopeRecord(tx, permit)
	if err != nil || env.RequestKey != requestKey || env.DomainBindingSequence != domainSeq ||
		env.NativeName != stored.NativeName || envDigest != stored.EnvelopeDigest {
		return refuse()
	}
	return stored, nil
}

func (s *SQLiteStore) recordGuardedStockPhysicalBindingTx(tx *sql.Tx, authority StockProviderAuthority, handleRecord StockCreateHandleRecord, observation nativeidentity.PhysicalIdentityObservation, existingOnly bool, out *GuardedStockPhysicalBinding) error {
	if !s.preparedGuardedTier1ForStore(tx) || handleRecord.Handle.String() == "" || handleRecord.Authority != authority {
		return ErrGuardedStockCreate
	}
	intent, err := guardedStockCreateIntentTx(tx, handleRecord.RequestKey)
	if err != nil || intent.PermitID != handleRecord.PermitID || intent.Authority != authority ||
		intent.StockSourceIdentity != handleRecord.StockSourceIdentity || intent.StockInstanceID != handleRecord.StockInstanceID {
		return ErrGuardedStockCreate
	}
	confirmedHandle, identityReceipt, err := confirmedOfflineStockCreateLineage(tx, authority, handleRecord.Handle)
	if err != nil || confirmedHandle != handleRecord {
		return ErrGuardedStockCreate
	}
	runner, err := nativeRunnerBinding(tx, handleRecord.PermitID)
	if err != nil || runner.StockSourceIdentity != intent.StockSourceIdentity ||
		runner.Instance.ID != intent.StockInstanceID || runner.Runner.RunnerID != intent.RunnerID ||
		runner.ResourceID != handleRecord.ResourceID {
		return ErrGuardedStockCreate
	}
	existing, err := guardedStockPhysicalBindingTx(tx, authority, handleRecord.Handle)
	if err == nil {
		if observation.Valid() {
			r := observation.Record()
			if existing.OwnerIncarnation != r.OwnerIncarnation || existing.OwnerScopeSHA256 != r.OwnerScopeSHA256 ||
				existing.ResourceID != r.ResourceID || existing.Generation != r.Generation ||
				existing.StorageBackend != r.StorageBackend || existing.Dataset != r.Dataset ||
				existing.DatasetGUID != r.DatasetGUID || existing.PIDNamespaceInode != r.PIDNamespaceInode ||
				existing.CgroupInode != r.CgroupInode {
				return ErrConflict
			}
		}
		*out = existing
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) || existingOnly || !observation.Valid() {
		return ErrGuardedStockCreate
	}
	now := s.now()
	if !nativeEvidenceFresh(tx, observation.ObservedAt(), now) {
		return ErrGuardedStockCreate
	}
	domain, err := nativeDomainRecord(tx, intent.DomainBindingSequence)
	if err != nil || observation.OwnerServerLeaf() != domain.Spec.OwnerServerLeaf {
		return ErrGuardedStockCreate
	}
	r := observation.Record()
	if !r.Valid() || !validKernelInode(r.PIDNamespaceInode) || !validKernelInode(r.CgroupInode) ||
		r.IdentityRecord() != identityReceipt.Record ||
		r.PermitID != handleRecord.PermitID || r.DomainID != intent.DomainID ||
		r.PolicyDigest != domain.Spec.PolicyDigest || r.NativeName != handleRecord.NativeName ||
		r.OwnerIncarnation != intent.OwnerIncarnation || r.OwnerScopeSHA256 != intent.OwnerScopeSHA256 ||
		r.ResourceID != handleRecord.ResourceID || r.CreateOperationID != handleRecord.CreateOperationID ||
		r.StartOperationID != handleRecord.StartOperationID {
		return ErrGuardedStockCreate
	}
	quota, err := nativeQuotaRecord(tx, r.CreateStepClaimID)
	if err != nil || quota.Record.Backend != "zfs" || quota.Record.Dataset != r.Dataset ||
		quota.Record.DatasetGUID != r.DatasetGUID || quota.Record.ResourceID != r.ResourceID {
		return ErrGuardedStockCreate
	}
	var seen bool
	if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE kind=? AND request_key=?)",
		guardedStockPhysicalBindingAudit, handleRecord.PermitID).Scan(&seen) != nil || seen {
		return ErrGuardedStockCreate
	}
	binding := GuardedStockPhysicalBinding{
		Handle:                handleRecord.Handle,
		Authority:             authority,
		RequestKey:            handleRecord.RequestKey,
		PermitID:              handleRecord.PermitID,
		DomainBindingSequence: intent.DomainBindingSequence,
		DomainID:              intent.DomainID,
		PolicyDigest:          r.PolicyDigest,
		Host:                  intent.Host,
		HostBindingSequence:   intent.HostBindingSequence,
		NativeName:            handleRecord.NativeName,
		OwnerIncarnation:      intent.OwnerIncarnation,
		OwnerScopeSHA256:      intent.OwnerScopeSHA256,
		StockSourceIdentity:   intent.StockSourceIdentity,
		StockInstanceID:       intent.StockInstanceID,
		RunnerID:              intent.RunnerID,
		CreateStepClaimID:     r.CreateStepClaimID,
		CreateOperationID:     r.CreateOperationID,
		StartStepClaimID:      r.StartStepClaimID,
		StartOperationID:      r.StartOperationID,
		ResourceID:            r.ResourceID,
		Generation:            r.Generation,
		StorageBackend:        r.StorageBackend,
		Dataset:               r.Dataset,
		DatasetGUID:           r.DatasetGUID,
		PIDNamespaceInode:     r.PIDNamespaceInode,
		CgroupInode:           r.CgroupInode,
		RecordedAt:            handleRecord.RecordedAt.UTC(),
	}
	raw, _, err := nativeJSON(binding)
	if err != nil || len(raw) > 4096 {
		return ErrGuardedStockCreate
	}
	seq, err := nativeAuditSequence(tx, guardedStockPhysicalBindingAudit, handleRecord.PermitID, binding.RecordedAt)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO guarded_stock_physical_bindings
(handle,permit_id,owner_incarnation,resource_id,generation,storage_backend,dataset,dataset_guid,pid_namespace_inode,cgroup_inode,payload,payload_hash,record_sequence)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		handleRecord.Handle.String(), binding.PermitID, binding.OwnerIncarnation,
		binding.ResourceID, binding.Generation, binding.StorageBackend,
		binding.Dataset, binding.DatasetGUID, int64(binding.PIDNamespaceInode), int64(binding.CgroupInode),
		raw, guardedStockPhysicalBindingDigest(handleRecord.Handle, raw), seq); err != nil {
		return ErrGuardedStockCreate
	}
	*out, err = guardedStockPhysicalBindingTx(tx, authority, handleRecord.Handle)
	return err
}

func guardedStockPhysicalBindingTx(tx *sql.Tx, authority StockProviderAuthority, handle stockhandle.Handle) (GuardedStockPhysicalBinding, error) {
	refuse := func() (GuardedStockPhysicalBinding, error) {
		return GuardedStockPhysicalBinding{}, ErrGuardedStockCreate
	}
	if handle.String() == "" {
		return refuse()
	}
	var permit, ownerIncarnation, resourceID, generation, backend, dataset, datasetGUID, raw, digest string
	var pidnsIno, cgroupIno, seq int64
	err := tx.QueryRow(`SELECT permit_id,owner_incarnation,resource_id,generation,storage_backend,dataset,dataset_guid,pid_namespace_inode,cgroup_inode,payload,payload_hash,record_sequence
FROM guarded_stock_physical_bindings WHERE handle=?`, handle.String()).Scan(
		&permit, &ownerIncarnation, &resourceID, &generation, &backend, &dataset, &datasetGUID, &pidnsIno, &cgroupIno, &raw, &digest, &seq)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return GuardedStockPhysicalBinding{}, sql.ErrNoRows
		}
		return refuse()
	}
	if pidnsIno <= 0 || cgroupIno <= 0 {
		return refuse()
	}
	var stored GuardedStockPhysicalBinding
	if len(raw) == 0 || len(raw) > 4096 || json.Unmarshal([]byte(raw), &stored) != nil ||
		stored.Authority != authority || stored.PermitID != permit || stored.OwnerIncarnation != ownerIncarnation ||
		stored.ResourceID != resourceID || stored.Generation != generation || stored.StorageBackend != "zfs" ||
		backend != "zfs" || stored.Dataset != dataset || stored.DatasetGUID != datasetGUID ||
		stored.PIDNamespaceInode != uint64(pidnsIno) || stored.CgroupInode != uint64(cgroupIno) ||
		stored.RecordedAt.IsZero() || !nativeAuditMatches(tx, seq, guardedStockPhysicalBindingAudit, permit) {
		return refuse()
	}
	canonical, _, err := nativeJSON(stored)
	if err != nil || canonical != raw || guardedStockPhysicalBindingDigest(handle, canonical) != digest {
		return refuse()
	}
	handleRecord, identityReceipt, err := confirmedOfflineStockCreateLineage(tx, authority, handle)
	if err != nil || handleRecord.PermitID != permit || handleRecord.RequestKey != stored.RequestKey ||
		handleRecord.ResourceID != stored.ResourceID || handleRecord.CreateOperationID != stored.CreateOperationID ||
		handleRecord.StartOperationID != stored.StartOperationID || !handleRecord.RecordedAt.Equal(stored.RecordedAt) {
		return refuse()
	}
	intent, err := guardedStockCreateIntentTx(tx, stored.RequestKey)
	if err != nil || intent.PermitID != permit || intent.OwnerIncarnation != stored.OwnerIncarnation ||
		intent.OwnerScopeSHA256 != stored.OwnerScopeSHA256 || intent.StockSourceIdentity != stored.StockSourceIdentity ||
		intent.StockInstanceID != stored.StockInstanceID || intent.RunnerID != stored.RunnerID {
		return refuse()
	}
	if identityReceipt.Record.Generation != stored.Generation || identityReceipt.Record.DatasetGUID != stored.DatasetGUID ||
		identityReceipt.Record.CreateStepClaimID != stored.CreateStepClaimID || identityReceipt.Record.StartStepClaimID != stored.StartStepClaimID {
		return refuse()
	}
	stored.Handle = handle
	return stored, nil
}

func (s *SQLiteStore) confirmGuardedStockCreateTx(tx *sql.Tx, authority StockProviderAuthority, permit DispatchPermit, receipt DispatchReceipt, physicalObs nativeidentity.PhysicalIdentityObservation, allowUnknownRecovery bool) (GuardedStockCreateRecord, error) {
	if !s.preparedGuardedTier1ForStore(tx) || receipt.State != "confirmed" || !validDispatchOutcome(permit, receipt) {
		return GuardedStockCreateRecord{}, ErrGuardedStockCreate
	}
	intent, err := guardedStockCreateIntentTx(tx, permit.key)
	if err != nil || intent.PermitID != permit.id || intent.Authority != authority {
		return GuardedStockCreateRecord{}, ErrGuardedStockCreate
	}
	current, id, err := dispatchRecord(tx, permit.key)
	if err != nil || id != permit.id {
		return GuardedStockCreateRecord{}, ErrGuardedStockCreate
	}
	var markers, boundMarkers int
	if err := tx.QueryRow(`SELECT COUNT(*),
COALESCE(SUM(CASE WHEN mark.sequence>initial.sequence AND mark.recorded_at=initial.recorded_at THEN 1 ELSE 0 END),0)
FROM audit AS mark
LEFT JOIN offline_stock_create_handles AS h ON h.permit_id=mark.request_key
LEFT JOIN audit AS initial ON initial.sequence=h.record_sequence
WHERE mark.kind=? AND mark.request_key=?`, offlineStockConfirmationAudit, permit.id).Scan(&markers, &boundMarkers); err != nil {
		return GuardedStockCreateRecord{}, err
	}

	var handle StockCreateHandleRecord
	var physical GuardedStockPhysicalBinding
	switch current.State {
	case "intent", "unknown":
		if current.State == "unknown" && !allowUnknownRecovery {
			return GuardedStockCreateRecord{}, ErrGuardedStockCreate
		}
		var priorHandle bool
		if markers != 0 || tx.QueryRow("SELECT EXISTS(SELECT 1 FROM offline_stock_create_handles WHERE permit_id=?)", permit.id).Scan(&priorHandle) != nil || priorHandle {
			return GuardedStockCreateRecord{}, ErrGuardedStockCreate
		}
		if err := s.recordDispatchOutcomeTx(tx, permit, receipt); err != nil {
			return GuardedStockCreateRecord{}, err
		}
		if err := s.recordOfflineStockCreateHandleTx(tx, authority, permit, false, &handle); err != nil {
			return GuardedStockCreateRecord{}, err
		}
		if err := sqliteAudit(tx, offlineStockConfirmationAudit, permit.id, handle.RecordedAt); err != nil {
			return GuardedStockCreateRecord{}, err
		}
		if err := s.recordGuardedStockPhysicalBindingTx(tx, authority, handle, physicalObs, false, &physical); err != nil {
			return GuardedStockCreateRecord{}, err
		}
	case "confirmed":
		if markers != 1 || boundMarkers != 1 || current.OperationID != receipt.OperationID || current.ResourceID != receipt.ResourceID {
			return GuardedStockCreateRecord{}, ErrGuardedStockCreate
		}
		if err := s.recordOfflineStockCreateHandleTx(tx, authority, permit, true, &handle); err != nil {
			return GuardedStockCreateRecord{}, err
		}
		if err := s.recordGuardedStockPhysicalBindingTx(tx, authority, handle, physicalObs, true, &physical); err != nil {
			return GuardedStockCreateRecord{}, err
		}
	default:
		return GuardedStockCreateRecord{}, ErrGuardedStockCreate
	}
	confirmedHandle, identityReceipt, err := confirmedOfflineStockCreateLineage(tx, authority, handle.Handle)
	if err != nil {
		return GuardedStockCreateRecord{}, err
	}
	return GuardedStockCreateRecord{
		Handle:   confirmedHandle,
		Identity: identityReceipt,
		Intent:   intent,
		Physical: physical,
	}, nil
}

// ExecuteGuardedStockDispatch claims the one-shot dispatch permit over a Tier 1
// prepared journal, runs the guarded callback once, and atomically commits the
// confirmation, opaque handle, versioned identity receipt, and physical
// kernel/storage binding. Any uncertainty preserves a charged, blocked state.
func (s *SQLiteStore) ExecuteGuardedStockDispatch(ctx context.Context, plan ExecutionPlan, binding HostBinding, authority StockProviderAuthority, commandDigest string, execute func(context.Context, DispatchPermit) (GuardedDispatchOutcome, error)) (GuardedStockCreateRecord, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() || execute == nil {
		return GuardedStockCreateRecord{}, ErrGuardedStockCreate
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return GuardedStockCreateRecord{}, ErrGuardedStockCreate
	}
	origin := stockProviderOrigin{Authority: authority, CommandDigest: commandDigest}
	if !validStockOrigin(origin, PlacementRequest{Execution: plan.Execution, Pool: plan.Request.Pool}) {
		return GuardedStockCreateRecord{}, ErrStockProviderOrigin
	}
	if !validHostBinding(binding) || binding.Sequence <= 0 || binding.Host != plan.Request.Host || plan.HostBindingSequence != binding.Sequence {
		return GuardedStockCreateRecord{}, ErrHostBinding
	}
	if err := s.CheckGuardedStockTier1Journal(ctx); err != nil {
		return GuardedStockCreateRecord{}, err
	}
	permit, err := s.claimDispatchMode(ctx, plan.Request, &binding, &plan, nil, &origin, true)
	if err != nil {
		return GuardedStockCreateRecord{}, err
	}
	outcome, executionErr := func() (out GuardedDispatchOutcome, err error) {
		defer func() {
			if recover() != nil {
				err = ErrDispatchUnknown
			}
		}()
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return out, context.DeadlineExceeded
		}
		return execute(ctx, *permit)
	}()

	persist, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if executionErr != nil || outcome.Receipt.State != "confirmed" || !outcome.Physical.Valid() {
		fallback := outcome.Receipt
		fallback.State = "unknown"
		if !validOperationID(fallback.OperationID) {
			fallback.OperationID = ""
		}
		if !validDispatchIdentity(fallback.ResourceID) {
			fallback.ResourceID = ""
		}
		_ = s.RecordDispatchOutcome(persist, *permit, fallback)
		return GuardedStockCreateRecord{}, ErrDispatchUnknown
	}
	var committed GuardedStockCreateRecord
	confirmErr := s.transaction(persist, func(tx *sql.Tx) error {
		var err error
		committed, err = s.confirmGuardedStockCreateTx(tx, authority, *permit, outcome.Receipt, outcome.Physical, false)
		return err
	})
	if confirmErr != nil {
		fallback := DispatchReceipt{State: "unknown", OperationID: outcome.Receipt.OperationID, ResourceID: outcome.Receipt.ResourceID}
		if !validOperationID(fallback.OperationID) {
			fallback.OperationID = ""
		}
		if !validDispatchIdentity(fallback.ResourceID) {
			fallback.ResourceID = ""
		}
		_ = s.RecordDispatchOutcome(persist, *permit, fallback)
		return GuardedStockCreateRecord{}, ErrDispatchUnknown
	}
	persistDeadline, _ := persist.Deadline()
	if persist.Err() != nil || !time.Now().Before(persistDeadline) || ctx.Err() != nil || committed.Handle.Handle.String() == "" {
		return GuardedStockCreateRecord{}, ErrDispatchUnknown
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return GuardedStockCreateRecord{}, ErrDispatchUnknown
	}
	return committed, nil
}

// ClassifyGuardedStockCreate inspects durable Tier 1 ledger state in a
// read-only transaction to distinguish a fresh first CREATE from a committed,
// in-flight recoverable, or permanently blocked attempt without any host call.
func (s *SQLiteStore) ClassifyGuardedStockCreate(ctx context.Context, key string, authority StockProviderAuthority, commandDigest string) (GuardedStockCreateAttempt, GuardedStockCreateRecord, GuardedStockCreateIntent, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() ||
		!bindingFingerprint(key) || !bindingFingerprint(commandDigest) {
		return GuardedStockCreateBlocked, GuardedStockCreateRecord{}, GuardedStockCreateIntent{}, ErrGuardedStockCreate
	}
	origin := stockProviderOrigin{Authority: authority, CommandDigest: commandDigest}
	attempt := GuardedStockCreateBlocked
	var record GuardedStockCreateRecord
	var intent GuardedStockCreateIntent
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedGuardedTier1ForStore(tx) {
			return ErrGuardedStockCreate
		}
		var cancelled bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM cancellations WHERE request_key=?)", key).Scan(&cancelled) != nil {
			return ErrGuardedStockCreate
		}
		if cancelled {
			return nil
		}
		plan, err := executionPlanRecord(tx, key)
		if errors.Is(err, sql.ErrNoRows) {
			var extra bool
			if tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM reservations WHERE request_key=?)
OR EXISTS(SELECT 1 FROM dispatches WHERE reservation_key=?)
OR EXISTS(SELECT 1 FROM stock_provider_origins WHERE request_key=?)
OR EXISTS(SELECT 1 FROM guarded_stock_create_intents WHERE request_key=?)`, key, key, key, key).Scan(&extra) != nil {
				return ErrGuardedStockCreate
			}
			if !extra {
				attempt = GuardedStockCreateAbsent
			}
			return nil
		}
		if err != nil || checkStockProviderOrigin(tx, plan, &origin) != nil {
			return nil
		}
		dispatch, permit, err := dispatchRecord(tx, key)
		if errors.Is(err, sql.ErrNoRows) {
			attempt = GuardedStockCreateAbsent
			return nil
		}
		if err != nil || dispatch.OriginalPreparationSequence != 0 || dispatch.StockProviderSequence <= 0 {
			return nil
		}
		storedIntent, err := guardedStockCreateIntentTx(tx, key)
		if err != nil {
			return nil
		}
		if storedIntent.PermitID != permit || storedIntent.Authority != authority || storedIntent.CommandDigest != commandDigest {
			return nil
		}
		switch dispatch.State {
		case "confirmed":
			var handle StockCreateHandleRecord
			if err := s.recordOfflineStockCreateHandleTx(tx, authority, DispatchPermit{key: key, id: permit}, true, &handle); err != nil {
				return nil
			}
			confirmedHandle, identityReceipt, err := confirmedOfflineStockCreateLineage(tx, authority, handle.Handle)
			if err != nil {
				return nil
			}
			physical, err := guardedStockPhysicalBindingTx(tx, authority, handle.Handle)
			if err != nil {
				return nil
			}
			attempt = GuardedStockCreateCommitted
			record = GuardedStockCreateRecord{Handle: confirmedHandle, Identity: identityReceipt, Intent: storedIntent, Physical: physical}
		case "intent", "unknown":
			attempt = GuardedStockCreateInFlight
			intent = storedIntent
		}
		return nil
	})
	if err != nil {
		return GuardedStockCreateBlocked, GuardedStockCreateRecord{}, GuardedStockCreateIntent{}, err
	}
	return attempt, record, intent, nil
}

// ConfirmRecoveredGuardedStockCreate finalizes a previously interrupted guarded
// CREATE after a reconnected controller has reconciled all read-only step and
// physical-incarnation receipts from the SAME live owner incarnation. It never
// creates a new permit or issues any host mutation.
func (s *SQLiteStore) ConfirmRecoveredGuardedStockCreate(ctx context.Context, plan ExecutionPlan, binding HostBinding, authority StockProviderAuthority, commandDigest string, physical nativeidentity.PhysicalIdentityObservation, current nativeidentity.CurrentIncarnationObservation) (GuardedStockCreateRecord, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() || !physical.Valid() || !current.Valid() {
		return GuardedStockCreateRecord{}, ErrGuardedStockCreate
	}
	origin := stockProviderOrigin{Authority: authority, CommandDigest: commandDigest}
	if !validStockOrigin(origin, PlacementRequest{Execution: plan.Execution, Pool: plan.Request.Pool}) {
		return GuardedStockCreateRecord{}, ErrStockProviderOrigin
	}
	if !validHostBinding(binding) || binding.Sequence <= 0 || binding.Host != plan.Request.Host || plan.HostBindingSequence != binding.Sequence {
		return GuardedStockCreateRecord{}, ErrHostBinding
	}
	r := physical.Record()
	var out GuardedStockCreateRecord
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedGuardedTier1ForStore(tx) {
			return ErrGuardedStockCreate
		}
		storedPlan, err := executionPlanRecord(tx, plan.Request.Key)
		if err != nil {
			return ErrGuardedStockCreate
		}
		a, errA := json.Marshal(storedPlan)
		b, errB := json.Marshal(plan)
		if errA != nil || errB != nil || string(a) != string(b) {
			return ErrGuardedStockCreate
		}
		if err := checkStockProviderOrigin(tx, storedPlan, &origin); err != nil {
			return ErrGuardedStockCreate
		}
		intent, err := guardedStockCreateIntentTx(tx, plan.Request.Key)
		if err != nil || intent.Authority != authority || intent.CommandDigest != commandDigest ||
			intent.PermitID != r.PermitID || intent.OwnerIncarnation != r.OwnerIncarnation ||
			intent.OwnerScopeSHA256 != r.OwnerScopeSHA256 {
			return ErrGuardedStockCreate
		}
		receipt := DispatchReceipt{State: "confirmed", OperationID: r.StartOperationID, ResourceID: r.ResourceID}
		out, err = s.confirmGuardedStockCreateTx(tx, authority, DispatchPermit{key: plan.Request.Key, id: intent.PermitID}, receipt, physical, true)
		if err != nil {
			return err
		}
		if current.OwnerServerLeaf() != physical.OwnerServerLeaf() || current.ObservedAt().Before(physical.ObservedAt()) ||
			!nativeEvidenceFresh(tx, current.ObservedAt(), s.now()) || !out.Physical.MatchesCurrentIncarnation(current.Record()) {
			return ErrStockDeleteIdentity
		}
		return nil
	})
	if err != nil {
		return GuardedStockCreateRecord{}, err
	}
	return out, nil
}

// MarkGuardedStockCreateUnresolved transitions a still-'intent' guarded CREATE
// dispatch to 'unknown' when reconnect recovery determines the in-flight attempt
// cannot be completed without mutating, keeping the reservation charged.
func (s *SQLiteStore) MarkGuardedStockCreateUnresolved(ctx context.Context, requestKey string) error {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() || !bindingFingerprint(requestKey) {
		return ErrGuardedStockCreate
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedGuardedTier1ForStore(tx) {
			return ErrGuardedStockCreate
		}
		intent, err := guardedStockCreateIntentTx(tx, requestKey)
		if err != nil {
			return err
		}
		dispatch, permit, err := dispatchRecord(tx, requestKey)
		if err != nil || permit != intent.PermitID {
			return ErrGuardedStockCreate
		}
		if dispatch.State == "intent" {
			return s.recordDispatchOutcomeTx(tx, DispatchPermit{key: requestKey, id: permit}, DispatchReceipt{State: "unknown"})
		}
		return nil
	})
}

// LookupGuardedStockPhysicalBinding reads and re-validates the committed
// physical kernel/storage binding for one opaque stock handle in a read-only tx.
func (s *SQLiteStore) LookupGuardedStockPhysicalBinding(ctx context.Context, authority StockProviderAuthority, handle stockhandle.Handle) (GuardedStockPhysicalBinding, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() || handle.String() == "" {
		return GuardedStockPhysicalBinding{}, ErrGuardedStockCreate
	}
	var out GuardedStockPhysicalBinding
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedGuardedTier1ForStore(tx) {
			return ErrGuardedStockCreate
		}
		var err error
		out, err = guardedStockPhysicalBindingTx(tx, authority, handle)
		return err
	})
	if err != nil {
		return GuardedStockPhysicalBinding{}, err
	}
	return out, nil
}

// LookupGuardedExecutionPlan reads and re-validates the stored ExecutionPlan and
// NativeExecutionEnvelope for an admitted guarded CREATE request in a read-only tx.
func (s *SQLiteStore) LookupGuardedExecutionPlan(ctx context.Context, requestKey string, authority StockProviderAuthority, commandDigest string) (ExecutionPlan, NativeExecutionEnvelope, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() || !bindingFingerprint(requestKey) || !bindingFingerprint(commandDigest) {
		return ExecutionPlan{}, NativeExecutionEnvelope{}, ErrGuardedStockCreate
	}
	origin := stockProviderOrigin{Authority: authority, CommandDigest: commandDigest}
	var plan ExecutionPlan
	var env NativeExecutionEnvelope
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedGuardedTier1ForStore(tx) {
			return ErrGuardedStockCreate
		}
		var err error
		plan, err = executionPlanRecord(tx, requestKey)
		if err != nil {
			return ErrGuardedStockCreate
		}
		if err := checkStockProviderOrigin(tx, plan, &origin); err != nil {
			return ErrGuardedStockCreate
		}
		intent, err := guardedStockCreateIntentTx(tx, requestKey)
		if err != nil || intent.Authority != authority || intent.CommandDigest != commandDigest {
			return ErrGuardedStockCreate
		}
		env, _, err = nativeEnvelopeRecord(tx, intent.PermitID)
		if err != nil || env.RequestKey != requestKey {
			return ErrGuardedStockCreate
		}
		return nil
	})
	if err != nil {
		return ExecutionPlan{}, NativeExecutionEnvelope{}, err
	}
	return plan, env, nil
}
