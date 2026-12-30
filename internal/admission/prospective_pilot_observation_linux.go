//go:build linux

package admission

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// ProspectivePilotProof is evidence from the original live v33 WAL and its
// separately held identity file. It contains no keys or write authority.
type ProspectivePilotProof struct {
	PostTerminalRenewal                                                      *DIRRenewalReceipt                      `json:",omitempty"`
	RenewalAuditSequence                                                     int64                                   `json:",omitempty"`
	GatewaySuccessorExclusionHistory                                         []GatewaySuccessorExclusionEpoch        `json:",omitempty"`
	GatewaySuccessorExclusion                                                *GatewaySuccessorExclusion              `json:",omitempty"`
	GatewaySuccessorExclusionRelease                                         *GatewaySuccessorExclusionReleaseRecord `json:",omitempty"`
	ObservedAt                                                               time.Time
	LedgerDevice, LedgerInode, IdentityDevice, IdentityInode                 uint64
	ActivationSHA256, PauseOperationSHA256                                   string
	PauseOperationSequence, AuditSequence, OpenReconciliationAtPauseSequence int64
	AuthorityID, LineageID, ControllerID, QualificationID                    string
	Generation                                                               uint64
	GatewayClientLeafSHA256, AllocatorClientLeafSHA256                       string
	BirthScopes                                                              []ProspectivePilotScope
	AuditSuffix                                                              []ProspectivePilotAudit
}
type ProspectivePilotScope struct {
	PoolID, RepositoryID, Host, GroupID, ProviderName, ProviderClientLeaf, BirthReceiptSHA256 string
	RepositoryNumericID                                                                       int64
}
type ProspectivePilotAudit struct {
	Sequence int64
	Kind     string
	Host     string `json:",omitempty"`
	LockID   string `json:",omitempty"`
}

// ValidAuditSuffix admits only the canonical empty inventory reconciliation
// audit markers after the original durable pause. A conflicting reconciliation,
// an admission/resume or even an unknown operation is not benign drift.
func (p ProspectivePilotProof) ValidAuditSuffix() bool {
	if p.PostTerminalRenewal != nil {
		return p.validPostTerminalAuditSuffix()
	}
	if p.RenewalAuditSequence != 0 {
		return false
	}
	if p.PauseOperationSequence <= 0 || p.AuditSequence < p.PauseOperationSequence || p.AuditSequence-p.PauseOperationSequence > 100000 || int64(len(p.AuditSuffix)) != p.AuditSequence-p.PauseOperationSequence {
		return false
	}
	known := map[string]bool{}
	for _, b := range p.BirthScopes {
		known[b.Host] = true
	}
	if len(known) != 2 {
		return false
	}
	if p.OpenReconciliationAtPauseSequence < 0 || p.OpenReconciliationAtPauseSequence >= p.PauseOperationSequence {
		return false
	}
	open := p.OpenReconciliationAtPauseSequence > 0
	seen := map[string]bool{}
	history := p.GatewaySuccessorExclusionHistory
	if len(history) == 0 && (p.GatewaySuccessorExclusion != nil || p.GatewaySuccessorExclusionRelease != nil) {
		return false
	}
	if len(history) > 0 {
		last := history[len(history)-1]
		if !reflect.DeepEqual(&last.Lock, p.GatewaySuccessorExclusion) || !reflect.DeepEqual(last.Release, p.GatewaySuccessorExclusionRelease) {
			return false
		}
	}
	plans, ops, locks := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, epoch := range history {
		lock, release := epoch.Lock, epoch.Release
		if !lock.valid() || lock.PauseOperationSequence != p.PauseOperationSequence || lock.PauseOperationSHA256 != p.PauseOperationSHA256 || lock.ActivationSHA256 != p.ActivationSHA256 || lock.LineageID != p.LineageID || lock.AuthorityID != p.AuthorityID || lock.ControllerID != p.ControllerID || lock.QualificationID != p.QualificationID || lock.Generation != p.Generation || plans[lock.PlanSHA256] || ops[lock.OperationID] || locks[lock.LockID] {
			return false
		}
		plans[lock.PlanSHA256], ops[lock.OperationID], locks[lock.LockID] = true, true, true
		if i > 0 {
			prev := history[i-1]
			if prev.Release == nil || prev.Release.Outcome != "aborted-before-intent" || lock.AuditSequence <= prev.Release.AuditSequence || lock.AcquiredAt.Before(prev.Release.ReleasedAt) || lock.ReviewKeySHA256 != prev.Lock.ReviewKeySHA256 {
				return false
			}
		}
		if release != nil {
			if !ValidateGatewaySuccessorExclusionRelease(lock, *release) || ops[release.OperationID] {
				return false
			}
			ops[release.OperationID] = true
		}
	}
	epochIndex := 0
	acquired := false

	for i, event := range p.AuditSuffix {
		if event.Sequence != p.PauseOperationSequence+int64(i)+1 {
			return false
		}
		if event.Kind == GatewaySuccessorExclusionAcquiredAudit {
			if epochIndex >= len(history) || acquired {
				return false
			}
			lock := history[epochIndex].Lock
			if event.Host != "" || event.LockID != lock.LockID || event.Sequence != lock.AuditSequence {
				return false
			}
			acquired = true
			continue
		}
		if event.Kind == GatewaySuccessorExclusionReleasedAudit {
			if !acquired || epochIndex >= len(history) {
				return false
			}
			epoch := history[epochIndex]
			if epoch.Release == nil || event.Host != "" || event.LockID != epoch.Lock.LockID || event.Sequence != epoch.Release.AuditSequence {
				return false
			}
			epochIndex++
			acquired = false
			continue
		}
		if event.LockID != "" || acquired {
			return false
		}

		switch event.Kind {
		case "reconciliation_started":
			if event.Host != "" {
				return false
			}
			open = true
			seen = map[string]bool{}
		case "guarded_inventory_host_empty":
			if !open || !known[event.Host] || seen[event.Host] {
				return false
			}
			seen[event.Host] = true
		case GuardedInventorySourceMissing, GuardedInventoryStockHeld, GuardedInventoryPhysicalHeld:
			// These exact native holds record no inventory admission; the
			// durable reconciliation barrier remains closed. A later complete
			// physical observation (not this history) is still required.
			if !open || event.Host != "" || len(seen) != 0 {
				return false
			}
			open = false
		case "reconciliation_completed":
			if !open || event.Host != "" || len(seen) != 2 {
				return false
			}
			open = false
		default:
			return false
		}
	}
	if acquired {
		return epochIndex == len(history)-1 && history[epochIndex].Release == nil
	}
	return epochIndex == len(history)
}

func prospectivePilotFile(path string) (os.FileInfo, uint64, uint64, error) {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, 0, 0, ErrRuntimeLineage
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return nil, 0, 0, ErrRuntimeLineage
	}
	return info, uint64(st.Dev), st.Ino, nil
}

// InspectPausedProspectivePilot never uses a writable ledger opener and never
// recreates WAL sidecars. The caller supplies the canonical authenticated
// operator RPC status from the same writer; the independent reviewer checks
// its provenance and signs this combined evidence on the offline workstation.
func InspectPausedProspectivePilot(ctx context.Context, path, identityPath string, authStatus PilotWriterObservation) (PilotWriterObservation, error) {
	var empty PilotWriterObservation
	if ctx == nil || ctx.Err() != nil || authStatus.Prospective != nil || len(authStatus.DormantPools) != 0 || authStatus.ObservedAt.IsZero() || authStatus.ObservedAt.After(time.Now().UTC()) || time.Since(authStatus.ObservedAt) > 15*time.Minute {
		return empty, ErrTier1NotActivated
	}
	status := authStatus.Status
	if status.State != "grants_paused" || !status.Activated || !status.GrantsPaused || status.Fenced || status.HandoverPending || status.PendingHandover != nil || status.Generation == 0 || status.PendingOperationCount != 0 || status.UnresolvedCreateCount != 0 || status.UnresolvedDispatchCount != 0 || status.UnresolvedRetirementCount != 0 || status.HeldChargeCount != 0 || status.ActiveGrantCount != 0 || len(status.GuardedDirPools) != 0 || len(status.GroupCharged) != 1 {
		return empty, ErrTier1NotActivated
	}
	absolute, e := sqliteRuntimePrivatePath(path, true)
	if e != nil {
		return empty, e
	}
	identity, e := sqliteRuntimePrivatePath(identityPath, true)
	if e != nil || identity == absolute {
		return empty, ErrRuntimeLineage
	}
	idRaw, e := securefiles.Read(identity, 65)
	if e != nil {
		return empty, e
	}
	lineage := strings.TrimSuffix(string(idRaw), "\n")
	if !nonZeroDigest(lineage) || lineage != status.LineageID {
		return empty, ErrRuntimeLineage
	}
	dbInfo, dd, di, e := prospectivePilotFile(absolute)
	if e != nil {
		return empty, e
	}
	idInfo, id, ii, e := prospectivePilotFile(identity)
	if e != nil || os.SameFile(dbInfo, idInfo) {
		return empty, ErrRuntimeLineage
	}
	// Live WAL/SHM must already exist; never use immutable mode, which would
	// ignore the live WAL. Under the original writer's custody no sidecar
	// deletion or database replacement is authorized while collecting evidence.
	wal, _, _, e := prospectivePilotFile(absolute + "-wal")
	if e != nil {
		return empty, e
	}
	shm, _, _, e := prospectivePilotFile(absolute + "-shm")
	if e != nil {
		return empty, e
	}
	s := &SQLiteStore{now: time.Now, path: absolute, runtimeID: lineage, runtimeFile: dbInfo, expectedVersion: sqliteTier1ActiveVersion, activeTier1Writer: true, writerAuthorityID: status.AuthorityID}
	proof := ProspectivePilotProof{LedgerDevice: dd, LedgerInode: di, IdentityDevice: id, IdentityInode: ii}
	e = s.readTransaction(ctx, func(tx *sql.Tx) error { return s.inspectPausedProspectivePilotTx(tx, status, &proof) })
	if e != nil {
		return empty, e
	}
	for _, f := range []struct {
		path   string
		before os.FileInfo
	}{{absolute, dbInfo}, {identity, idInfo}, {absolute + "-wal", wal}, {absolute + "-shm", shm}} {
		after, _, _, e := prospectivePilotFile(f.path)
		if e != nil || !os.SameFile(f.before, after) {
			return empty, ErrRuntimeLineage
		}
	}
	after, e := securefiles.Read(identity, 65)
	if e != nil || !bytes.Equal(after, idRaw) {
		return empty, ErrRuntimeLineage
	}
	authStatus.Prospective = &proof
	return authStatus, nil
}

func (s *SQLiteStore) inspectPausedProspectivePilotTx(tx *sql.Tx, status Tier1ActiveStatusReport, proof *ProspectivePilotProof) error {
	lineage := status.LineageID
	history, e := readGatewaySuccessorExclusionHistoryTx(tx)
	var lock *GatewaySuccessorExclusion
	var release *GatewaySuccessorExclusionReleaseRecord
	if len(history) > 0 {
		last := history[len(history)-1]
		lock = &last.Lock
		release = last.Release
	}
	if e != nil {
		return e
	}
	// A lock may race the authenticated read; require fresh status.
	if !reflect.DeepEqual(history, status.GatewaySuccessorExclusionHistory) || !reflect.DeepEqual(lock, status.GatewaySuccessorExclusion) || !reflect.DeepEqual(release, status.GatewaySuccessorExclusionRelease) {
		return ErrGatewaySuccessorExclusion
	}
	proof.GatewaySuccessorExclusion, proof.GatewaySuccessorExclusionRelease = lock, release
	proof.GatewaySuccessorExclusionHistory = history

	var journal string
	if tx.QueryRow("PRAGMA journal_mode").Scan(&journal) != nil || journal != "wal" {
		return ErrRuntimeLineage
	}
	act, a, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
	if e != nil || a.Status != "active" || !a.GrantsPaused || a.Generation != status.Generation || a.AuthorityID != status.AuthorityID || act.Spec.LineageID != status.LineageID || act.Spec.ControllerID != status.ControllerID || act.Spec.QualificationID != status.QualificationID || len(act.Spec.BirthScopes) != 2 || len(act.Spec.Scopes) != 0 || len(act.Spec.Owners) != 0 || len(act.Spec.Detached) != 0 {
		return ErrTier1NotActivated
	}
	originalAct, originalAuth := act, a
	renewal, present, e := readRenewal(tx)
	if e != nil {
		return e
	}
	if present && renewal.Plan.PostTerminal != nil {
		if !renewal.ValidPostTerminalTransition() || !verifyPostTerminalHandover(tx, renewal) ||
			a.Generation != renewal.Plan.NextGeneration || a.AuthorityID != renewal.Plan.Next.WriterAuthorityID ||
			a.LastOperationSeq != renewal.Plan.LastAudit+1 || act.PayloadHash != renewal.Plan.Original.PayloadHash ||
			!reflect.DeepEqual(act.Spec, renewal.Plan.Next) || requireUnusedBirthLedgerExceptReviewedRenewal(tx, true, true) != nil {
			return ErrTier1NotActivated
		}
		originalAct, originalAuth = renewal.Plan.Original, renewal.Plan.Authority
		proof.PostTerminalRenewal = &renewal
		proof.RenewalAuditSequence = renewal.Plan.LastAudit + 1
	} else if requireUnusedBirthLedger(tx, true) != nil {
		return ErrTier1NotActivated
	}
	// The original running writer's authenticated status verifies serving
	// authority; unlike its writer opener, this view never needs to access
	// or recreate external renewal anchors.
	var prepared int
	if tx.QueryRow("SELECT count(*) FROM tier1_dir_birth_enrollments").Scan(&prepared) != nil || prepared != 2 {
		return ErrTier1NotActivated
	}
	// Every writer operation, including any completed/unknown old work, is
	// refused except the exact retained single operator pause.
	var count int
	if tx.QueryRow("SELECT COUNT(*) FROM tier1_writer_operations").Scan(&count) != nil || count != 1 {
		return ErrTier1NotActivated
	}
	var op, role, caller, kind, state, response, responseHash, requestHash string
	var seq int64
	var gen uint64
	if tx.QueryRow("SELECT operation_id,generation,role,caller_fingerprint,op_kind,state,response_json,response_hash,request_digest,audit_sequence FROM tier1_writer_operations").Scan(&op, &gen, &role, &caller, &kind, &state, &response, &responseHash, &requestHash, &seq) != nil || !nonZeroDigest(op) || !nonZeroDigest(requestHash) || gen != originalAuth.Generation || role != "operator" || caller != originalAct.Spec.OperatorClientLeaf || kind != "set_grants_paused" || state != "committed" || seq != originalAuth.LastOperationSeq || evidenceDigest([]byte(response)) != responseHash {
		return ErrTier1NotActivated
	}
	var prior Tier1WriterAuthorityState
	if json.Unmarshal([]byte(response), &prior) != nil || prior.Generation != originalAuth.Generation || prior.AuthorityID != originalAuth.AuthorityID || prior.Status != "active" || !prior.GrantsPaused {
		return ErrTier1NotActivated
	}
	var auditKind, auditKey string
	if tx.QueryRow("SELECT kind,request_key FROM audit WHERE sequence=?", seq).Scan(&auditKind, &auditKey) != nil || auditKind != "tier1_grants_paused" || auditKey != originalAuth.AuthorityID {
		return ErrTier1NotActivated
	}
	proof.PauseOperationSHA256 = evidenceDigest([]byte(op + "\x00" + requestHash + "\x00" + responseHash))
	proof.PauseOperationSequence = seq
	// The pause may interleave between BeginReconciliation and its
	// complete/hold transaction. Prove the actual preceding barrier
	// from the same live WAL; no assumed open cycle is accepted.
	var prevSeq int64
	var prevKind, prevKey string
	prevErr := tx.QueryRow(`SELECT sequence,kind,request_key FROM audit WHERE sequence<? AND kind IN ('reconciliation_started','reconciliation_completed','reconciliation_incarnation_conflict','guarded_inventory_source_missing','guarded_inventory_stock_incomplete','guarded_inventory_physical_incomplete','guarded_inventory_identity_mismatch') ORDER BY sequence DESC LIMIT 1`, seq).Scan(&prevSeq, &prevKind, &prevKey)
	if prevErr == nil {
		if prevKey != "" {
			return ErrTier1NotActivated
		}
		if prevKind == "reconciliation_started" {
			proof.OpenReconciliationAtPauseSequence = prevSeq
		}
	} else if prevErr != sql.ErrNoRows {
		return ErrTier1NotActivated
	}

	if tx.QueryRow("SELECT COALESCE(MAX(sequence),0) FROM audit").Scan(&proof.AuditSequence) != nil || proof.AuditSequence < status.AuditSequence || status.AuditSequence < seq || proof.AuditSequence-seq > 100000 {
		return ErrTier1NotActivated
	}
	rows, e := tx.Query("SELECT sequence,kind,request_key FROM audit WHERE sequence>? ORDER BY sequence", seq)
	if e != nil {
		return e
	}
	defer rows.Close()
	proof.AuditSuffix = []ProspectivePilotAudit{}
	for rows.Next() {
		var row ProspectivePilotAudit
		var key string
		if rows.Scan(&row.Sequence, &row.Kind, &key) != nil {
			return ErrTier1NotActivated
		}
		if row.Kind == "guarded_inventory_host_empty" {
			row.Host = key
		} else if row.Kind == GatewaySuccessorExclusionAcquiredAudit || row.Kind == GatewaySuccessorExclusionReleasedAudit || proof.PostTerminalRenewal != nil && row.Kind == renewalAudit {
			row.LockID = key
		} else if key != "" {
			return ErrTier1NotActivated
		}
		proof.AuditSuffix = append(proof.AuditSuffix, row)
	}
	if rows.Err() != nil {
		return ErrTier1NotActivated
	}
	policy, e := sqliteBrokerPolicy(tx)
	if e != nil || len(policy.Groups) != 1 || policy.Groups[0].Limit.Runners != 1 {
		return ErrTier1NotActivated
	}
	config, _, _, _, e := sqliteMetadata(tx)
	if e != nil {
		return e
	}
	expected, e := dormantTwoLanePolicy(config, originalAct.Spec.BirthScopes)
	if e != nil {
		return ErrTier1NotActivated
	}
	expected.Revision = policy.Revision
	want, _ := json.Marshal(expected)
	got, _ := json.Marshal(policy)
	if !bytes.Equal(want, got) {
		return ErrTier1NotActivated
	}
	seen := map[string]bool{}
	for _, birth := range act.Spec.BirthScopes {
		sc := birth.Scope
		oldBirth, oldOK := originalAct.Spec.PendingBirthScope(sc.PoolID)
		if _, ok := act.Spec.PendingBirthScope(sc.PoolID); !ok || !oldOK || verifyPreparedBirth(tx, lineage, oldBirth) != nil || seen[sc.PoolID] || seen[sc.Host] || seen[sc.RepositoryID] || sc.Controller != status.ControllerID {
			return ErrTier1NotActivated
		}
		seen[sc.PoolID] = true
		seen[sc.Host] = true
		seen[sc.RepositoryID] = true
		if n, ok := status.GroupCharged[sc.GroupID]; !ok || n != 0 {
			return ErrTier1NotActivated
		}
		proof.BirthScopes = append(proof.BirthScopes, ProspectivePilotScope{sc.PoolID, sc.RepositoryID, sc.Host, sc.GroupID, birth.Authority.ProviderName, birth.Authority.ClientFingerprint, birth.ReceiptSHA256, sc.RepositoryNumericID})
	}
	proof.ActivationSHA256 = act.PayloadHash
	if proof.PostTerminalRenewal != nil {
		_, effective, err := canonicalTier1ActivationPayload(act.Spec)
		if err != nil {
			return err
		}
		proof.ActivationSHA256 = effective
	}
	proof.AuthorityID = a.AuthorityID
	proof.Generation = a.Generation
	proof.LineageID = act.Spec.LineageID
	proof.ControllerID = act.Spec.ControllerID
	proof.QualificationID = act.Spec.QualificationID
	proof.GatewayClientLeafSHA256 = act.Spec.GatewayClientLeaf
	proof.AllocatorClientLeafSHA256 = act.Spec.AllocatorClientLeaf
	proof.ObservedAt = time.Now().UTC()
	if !proof.ValidAuditSuffix() {
		return ErrTier1NotActivated
	}
	return nil
}
