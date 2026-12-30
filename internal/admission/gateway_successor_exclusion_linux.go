//go:build linux

package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

var ErrGatewaySuccessorExclusion = errors.New("gateway successor exclusive writer operation held")

const GatewaySuccessorExclusionAcquiredAudit = "gateway_successor_exclusion_acquired/v1"
const GatewaySuccessorExclusionReleasedAudit = "gateway_successor_exclusion_released/v1"

// Permanent mandatory-schema marker makes old v33 binaries reject this ledger
// at their exact authority catalog inspection. Physical root/rollback is outside
// this protection; the old writer process must be absent before acquisition.
const gatewayExclusionAuthorityMarker = "CREATE TRIGGER gateway_successor_exclusion_authority_guard BEFORE UPDATE ON tier1_writer_authority WHEN EXISTS(SELECT 1 FROM gateway_successor_exclusion e WHERE NOT EXISTS(SELECT 1 FROM gateway_successor_exclusion_release r WHERE r.lock_id=e.lock_id)) BEGIN SELECT RAISE(ABORT,'gateway successor exclusion held'); END"

var gatewayExclusionCatalog = observationCatalog{"gateway_successor_exclusion", []string{
	"CREATE TABLE gateway_successor_exclusion (lock_id TEXT PRIMARY KEY, sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence), payload TEXT NOT NULL) STRICT",
	"CREATE TRIGGER gateway_successor_exclusion_immutable BEFORE UPDATE ON gateway_successor_exclusion BEGIN SELECT RAISE(ABORT,'immutable gateway successor exclusion'); END",
	"CREATE TRIGGER gateway_successor_exclusion_permanent BEFORE DELETE ON gateway_successor_exclusion BEGIN SELECT RAISE(ABORT,'permanent gateway successor exclusion'); END",
}}
var gatewayExclusionReleaseCatalog = observationCatalog{"gateway_successor_exclusion_release", []string{
	"CREATE TABLE gateway_successor_exclusion_release (lock_id TEXT PRIMARY KEY REFERENCES gateway_successor_exclusion(lock_id), sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence), payload TEXT NOT NULL) STRICT",
	"CREATE TRIGGER gateway_successor_exclusion_release_immutable BEFORE UPDATE ON gateway_successor_exclusion_release BEGIN SELECT RAISE(ABORT,'immutable gateway successor release'); END",
	"CREATE TRIGGER gateway_successor_exclusion_release_permanent BEFORE DELETE ON gateway_successor_exclusion_release BEGIN SELECT RAISE(ABORT,'permanent gateway successor release'); END",
}}

type GatewaySuccessorExclusionRequest struct {
	OperationID, PlanSHA256, LineageID, AuthorityID, ControllerID, QualificationID, ActivationSHA256, PauseOperationSHA256, ReviewKeySHA256 string
	Generation                                                                                                                              uint64
	PauseOperationSequence                                                                                                                  int64
	HeldUntil                                                                                                                               time.Time
}
type GatewaySuccessorExclusion struct {
	GatewaySuccessorExclusionRequest `json:"Request"`
	LockID, ReviewPublicKey          string
	AcquiredAt                       time.Time
	AuditSequence                    int64
}
type GatewaySuccessorExclusionRelease struct {
	LockID, PlanSHA256, LineageID, AuthorityID, ControllerID, QualificationID, OperationID, Outcome, EvidenceSHA256, ReceiptSHA256 string
	Generation                                                                                                                     uint64
	AcquisitionSequence                                                                                                            int64
	IssuedAt                                                                                                                       time.Time
}
type GatewaySuccessorExclusionReleaseRecord struct {
	GatewaySuccessorExclusionRelease `json:"Release"`
	Signature                        string
	ReleasedAt                       time.Time
	AuditSequence                    int64
}

type GatewaySuccessorExclusionEpoch struct {
	Lock    GatewaySuccessorExclusion
	Release *GatewaySuccessorExclusionReleaseRecord `json:",omitempty"`
}

func GatewaySuccessorReviewKeySHA256(key ed25519.PublicKey) string {
	if len(key) != ed25519.PublicKeySize {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return ""
	}
	return evidenceDigest(der)
}
func GatewaySuccessorExclusionReleaseSigningBytes(r GatewaySuccessorExclusionRelease) []byte {
	b, _ := json.Marshal(r)
	return append([]byte("garm-gateway-successor-exclusion-release/v1\x00"), b...)
}
func (l GatewaySuccessorExclusion) valid() bool {
	for _, x := range []string{l.OperationID, l.PlanSHA256, l.LineageID, l.AuthorityID, l.QualificationID, l.ActivationSHA256, l.PauseOperationSHA256, l.ReviewKeySHA256, l.LockID} {
		if !nonZeroDigest(x) {
			return false
		}
	}
	key, e := hex.DecodeString(l.ReviewPublicKey)
	return e == nil && hex.EncodeToString(key) == l.ReviewPublicKey && GatewaySuccessorReviewKeySHA256(key) == l.ReviewKeySHA256 &&
		l.ControllerID != "" && l.Generation > 0 && l.PauseOperationSequence > 0 && l.AuditSequence > l.PauseOperationSequence &&
		!l.AcquiredAt.IsZero() && l.HeldUntil.After(l.AcquiredAt) && l.HeldUntil.Sub(l.AcquiredAt) <= 30*time.Minute
}
func ValidateGatewaySuccessorExclusionRelease(l GatewaySuccessorExclusion, r GatewaySuccessorExclusionReleaseRecord) bool {
	key, e := hex.DecodeString(l.ReviewPublicKey)
	sig, se := hex.DecodeString(r.Signature)
	return l.valid() && e == nil && se == nil && hex.EncodeToString(sig) == r.Signature && r.LockID == l.LockID && r.PlanSHA256 == l.PlanSHA256 &&
		r.LineageID == l.LineageID && r.AuthorityID == l.AuthorityID && r.ControllerID == l.ControllerID && r.QualificationID == l.QualificationID &&
		r.Generation == l.Generation && r.AcquisitionSequence == l.AuditSequence && nonZeroDigest(r.OperationID) && r.OperationID != l.OperationID &&
		(r.Outcome == "completed" || r.Outcome == "aborted-before-intent") && nonZeroDigest(r.EvidenceSHA256) && nonZeroDigest(r.ReceiptSHA256) &&
		!r.IssuedAt.Before(l.HeldUntil) && !r.ReleasedAt.Before(r.IssuedAt) && r.ReleasedAt.Sub(r.IssuedAt) <= 15*time.Minute &&
		r.AuditSequence == l.AuditSequence+1 && ed25519.Verify(key, GatewaySuccessorExclusionReleaseSigningBytes(r.GatewaySuccessorExclusionRelease), sig)
}

// Catalog reads fail closed on a partial install or altered marker. No
// ordinary code path can remove these historical records.
func readGatewaySuccessorExclusionTx(tx *sql.Tx) (*GatewaySuccessorExclusion, *GatewaySuccessorExclusionReleaseRecord, error) {
	history, e := readGatewaySuccessorExclusionHistoryTx(tx)
	if e != nil || len(history) == 0 {
		return nil, nil, e
	}
	last := history[len(history)-1]
	return &last.Lock, last.Release, nil
}
func readGatewaySuccessorExclusionHistoryTx(tx *sql.Tx) ([]GatewaySuccessorExclusionEpoch, error) {
	exists, e := gatewayExclusionCatalog.check(tx, false)
	if e != nil {
		return nil, e
	}
	releaseExists, e := gatewayExclusionReleaseCatalog.check(tx, false)
	if e != nil {
		return nil, e
	}
	var marker string
	me := tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE name='gateway_successor_exclusion_authority_guard'").Scan(&marker)
	if !exists && !releaseExists && errors.Is(me, sql.ErrNoRows) {
		return nil, nil
	}
	if !exists || !releaseExists || me != nil || marker != gatewayExclusionAuthorityMarker {
		return nil, ErrGatewaySuccessorExclusion
	}
	rows, e := tx.Query("SELECT lock_id,sequence,payload FROM gateway_successor_exclusion ORDER BY sequence")
	if e != nil {
		return nil, e
	}
	var history []GatewaySuccessorExclusionEpoch
	for rows.Next() {
		var id, raw string
		var seq int64
		var l GatewaySuccessorExclusion
		if rows.Scan(&id, &seq, &raw) != nil || json.Unmarshal([]byte(raw), &l) != nil || !l.valid() || seq != l.AuditSequence || id != l.LockID {
			rows.Close()
			return nil, ErrGatewaySuccessorExclusion
		}
		canonical, _ := json.Marshal(l)
		if !bytes.Equal(canonical, []byte(raw)) {
			rows.Close()
			return nil, ErrGatewaySuccessorExclusion
		}
		history = append(history, GatewaySuccessorExclusionEpoch{Lock: l})
	}
	e = rows.Err()
	rows.Close()
	if e != nil || len(history) == 0 {
		return nil, ErrGatewaySuccessorExclusion
	}
	plans, ops := map[string]bool{}, map[string]bool{}
	releases := 0
	for i := range history {
		l := history[i].Lock
		if !nativeAuditMatches(tx, l.AuditSequence, GatewaySuccessorExclusionAcquiredAudit, l.LockID) || plans[l.PlanSHA256] || ops[l.OperationID] {
			return nil, ErrGatewaySuccessorExclusion
		}
		plans[l.PlanSHA256], ops[l.OperationID] = true, true
		if i > 0 {
			prev := history[i-1]
			if prev.Release == nil || prev.Release.Outcome != "aborted-before-intent" || l.AuditSequence <= prev.Release.AuditSequence || l.AcquiredAt.Before(prev.Release.ReleasedAt) || l.LineageID != prev.Lock.LineageID || l.AuthorityID != prev.Lock.AuthorityID || l.ControllerID != prev.Lock.ControllerID || l.QualificationID != prev.Lock.QualificationID || l.Generation != prev.Lock.Generation || l.PauseOperationSequence != prev.Lock.PauseOperationSequence || l.PauseOperationSHA256 != prev.Lock.PauseOperationSHA256 || l.ActivationSHA256 != prev.Lock.ActivationSHA256 || l.ReviewKeySHA256 != prev.Lock.ReviewKeySHA256 {
				return nil, ErrGatewaySuccessorExclusion
			}
		}
		var raw string
		var seq int64
		var r GatewaySuccessorExclusionReleaseRecord
		e = tx.QueryRow("SELECT sequence,payload FROM gateway_successor_exclusion_release WHERE lock_id=?", l.LockID).Scan(&seq, &raw)
		if errors.Is(e, sql.ErrNoRows) {
			if i != len(history)-1 {
				return nil, ErrGatewaySuccessorExclusion
			}
			continue
		}
		if e != nil || json.Unmarshal([]byte(raw), &r) != nil || seq != r.AuditSequence || !ValidateGatewaySuccessorExclusionRelease(l, r) || !nativeAuditMatches(tx, seq, GatewaySuccessorExclusionReleasedAudit, l.LockID) || ops[r.OperationID] {
			return nil, ErrGatewaySuccessorExclusion
		}
		canonical, _ := json.Marshal(r)
		if !bytes.Equal(canonical, []byte(raw)) {
			return nil, ErrGatewaySuccessorExclusion
		}
		ops[r.OperationID] = true
		history[i].Release = &r
		releases++
	}
	var count int
	if tx.QueryRow("SELECT COUNT(*) FROM gateway_successor_exclusion_release").Scan(&count) != nil || count != releases {
		return nil, ErrGatewaySuccessorExclusion
	}
	return history, nil
}

func (s *SQLiteStore) AcquireGatewaySuccessorExclusion(ctx context.Context, caller string, key ed25519.PublicKey, req GatewaySuccessorExclusionRequest) (GatewaySuccessorExclusion, error) {
	var out GatewaySuccessorExclusion
	if s == nil || !s.ActiveTier1WriterBound() || GatewaySuccessorReviewKeySHA256(key) != req.ReviewKeySHA256 || !nonZeroDigest(req.ReviewKeySHA256) {
		return out, ErrGatewaySuccessorExclusion
	}
	err := s.gatewayExclusionTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
		if e != nil || !tier1RoleAuthorized(act, Tier1RoleOperator, caller) {
			return ErrTier1WriterAuthority
		}
		l, r, e := readGatewaySuccessorExclusionTx(tx)
		if e != nil {
			return e
		}
		if l != nil {
			if r == nil && l.GatewaySuccessorExclusionRequest == req {
				out = *l
				return nil
			}
			if r == nil || r.Outcome != "aborted-before-intent" || req.ReviewKeySHA256 != l.ReviewKeySHA256 {
				return ErrGatewaySuccessorExclusion
			}
			history, e := readGatewaySuccessorExclusionHistoryTx(tx)
			if e != nil {
				return e
			}
			for _, epoch := range history {
				if epoch.Lock.PlanSHA256 == req.PlanSHA256 || epoch.Lock.OperationID == req.OperationID || epoch.Release != nil && epoch.Release.OperationID == req.OperationID {
					return ErrGatewaySuccessorExclusion
				}
			}
		}
		var status Tier1ActiveStatusReport
		if e = s.inspectActiveTier1StatusTx(tx, &status); e != nil {
			return e
		}
		if status.State != "grants_paused" || !status.Activated || !status.GrantsPaused || status.Fenced || status.HandoverPending || status.PendingHandover != nil || status.Generation == 0 || status.PendingOperationCount != 0 || status.UnresolvedCreateCount != 0 || status.UnresolvedDispatchCount != 0 || status.UnresolvedRetirementCount != 0 || status.HeldChargeCount != 0 || status.ActiveGrantCount != 0 || len(status.GuardedDirPools) != 0 || len(status.GroupCharged) != 1 {
			return ErrGatewaySuccessorExclusion
		}
		var proof ProspectivePilotProof
		if e = s.inspectPausedProspectivePilotTx(tx, status, &proof); e != nil {
			return e
		}
		if req.LineageID != proof.LineageID || req.AuthorityID != proof.AuthorityID || req.ControllerID != proof.ControllerID || req.QualificationID != proof.QualificationID || req.Generation != auth.Generation || req.ActivationSHA256 != proof.ActivationSHA256 || req.PauseOperationSHA256 != proof.PauseOperationSHA256 || req.PauseOperationSequence != proof.PauseOperationSequence {
			return ErrGatewaySuccessorExclusion
		}
		// Exclusion operation must not collide with the original mutation journal.
		var seen bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM tier1_writer_operations WHERE operation_id=?)", req.OperationID).Scan(&seen) != nil || seen {
			return ErrGatewaySuccessorExclusion
		}
		var nonce [32]byte
		if _, e = rand.Read(nonce[:]); e != nil {
			return e
		}
		now := s.now().UTC()
		out = GatewaySuccessorExclusion{GatewaySuccessorExclusionRequest: req, LockID: hex.EncodeToString(nonce[:]), ReviewPublicKey: hex.EncodeToString(key), AcquiredAt: now, AuditSequence: proof.AuditSequence + 1}
		if !out.valid() {
			return ErrGatewaySuccessorExclusion
		}
		if _, e = gatewayExclusionCatalog.check(tx, true); e != nil {
			return e
		}
		if _, e = gatewayExclusionReleaseCatalog.check(tx, true); e != nil {
			return e
		}
		if l == nil {
			if _, e = tx.Exec(gatewayExclusionAuthorityMarker); e != nil {
				return e
			}
		}
		if e = sqliteAudit(tx, GatewaySuccessorExclusionAcquiredAudit, out.LockID, now); e != nil {
			return e
		}
		if !nativeAuditMatches(tx, out.AuditSequence, GatewaySuccessorExclusionAcquiredAudit, out.LockID) {
			return ErrGatewaySuccessorExclusion
		}
		b, _ := json.Marshal(out)
		_, e = tx.Exec("INSERT INTO gateway_successor_exclusion (lock_id,sequence,payload) VALUES(?,?,?)", out.LockID, out.AuditSequence, string(b))
		return e
	})
	if err != nil {
		return GatewaySuccessorExclusion{}, err
	}
	return out, nil
}

func (s *SQLiteStore) ReleaseGatewaySuccessorExclusion(ctx context.Context, caller string, req GatewaySuccessorExclusionRelease, sig string) (GatewaySuccessorExclusionReleaseRecord, error) {
	var out GatewaySuccessorExclusionReleaseRecord
	if s == nil || !s.ActiveTier1WriterBound() {
		return out, ErrGatewaySuccessorExclusion
	}
	err := s.gatewayExclusionTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
		if e != nil || !tier1RoleAuthorized(act, Tier1RoleOperator, caller) || auth.Status != "active" || !auth.GrantsPaused {
			return ErrTier1WriterAuthority
		}
		l, old, e := readGatewaySuccessorExclusionTx(tx)
		if e != nil || l == nil {
			return ErrGatewaySuccessorExclusion
		}
		if old != nil {
			if old.GatewaySuccessorExclusionRelease == req && old.Signature == sig {
				out = *old
				return nil
			}
			return ErrGatewaySuccessorExclusion
		}
		// No early release, even with a valid signature. The supervisor's effect
		// authorization has expired, and the independent terminal receipt must
		// attest verified completion or durable abandon-before-intent.
		history, e := readGatewaySuccessorExclusionHistoryTx(tx)
		if e != nil {
			return e
		}
		for _, epoch := range history {
			if epoch.Lock.OperationID == req.OperationID || epoch.Release != nil && epoch.Release.OperationID == req.OperationID {
				return ErrGatewaySuccessorExclusion
			}
		}
		var seen bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM tier1_writer_operations WHERE operation_id=?)", req.OperationID).Scan(&seen) != nil || seen {
			return ErrGatewaySuccessorExclusion
		}
		now := s.now().UTC()
		if now.Before(l.HeldUntil) || req.IssuedAt.After(now) || auth.Generation != l.Generation || auth.AuthorityID != l.AuthorityID {
			return ErrGatewaySuccessorExclusion
		}
		var seq int64
		if tx.QueryRow("SELECT COALESCE(MAX(sequence),0) FROM audit").Scan(&seq) != nil {
			return ErrGatewaySuccessorExclusion
		}
		out = GatewaySuccessorExclusionReleaseRecord{GatewaySuccessorExclusionRelease: req, Signature: sig, ReleasedAt: now, AuditSequence: seq + 1}
		if !ValidateGatewaySuccessorExclusionRelease(*l, out) {
			return ErrGatewaySuccessorExclusion
		}
		if e = sqliteAudit(tx, GatewaySuccessorExclusionReleasedAudit, l.LockID, now); e != nil {
			return e
		}
		if !nativeAuditMatches(tx, out.AuditSequence, GatewaySuccessorExclusionReleasedAudit, l.LockID) {
			return ErrGatewaySuccessorExclusion
		}
		// Do not expose a pre-exclusion READY epoch on release. The next
		// guarded collector must acquire a new fence and verify both hosts.
		if _, e = tx.Exec("UPDATE metadata SET ready=0,nonce='' WHERE id=1"); e != nil {
			return e
		}
		b, _ := json.Marshal(out)
		_, e = tx.Exec("INSERT INTO gateway_successor_exclusion_release(lock_id,sequence,payload) VALUES(?,?,?)", out.LockID, out.AuditSequence, string(b))
		return e
	})
	if err != nil {
		return GatewaySuccessorExclusionReleaseRecord{}, err
	}
	return out, nil
}

// ReadGatewaySuccessorExclusion is a physically read-only status view. A
// retained release does not remove the immutable acquisition or marker.
func (s *SQLiteStore) ReadGatewaySuccessorExclusion(ctx context.Context) (*GatewaySuccessorExclusion, *GatewaySuccessorExclusionReleaseRecord, error) {
	var l *GatewaySuccessorExclusion
	var r *GatewaySuccessorExclusionReleaseRecord
	if s == nil || !s.ActiveTier1WriterBound() {
		return nil, nil, ErrGatewaySuccessorExclusion
	}
	e := s.readTransaction(ctx, func(tx *sql.Tx) error { var e error; l, r, e = readGatewaySuccessorExclusionTx(tx); return e })
	return l, r, e
}
