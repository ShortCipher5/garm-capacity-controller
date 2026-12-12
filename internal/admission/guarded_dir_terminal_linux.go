//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

// ReleasedDirLane reads the committed reservation, original allocation and
// physical release event together. A grant expiry or cancelled request cannot
// manufacture a release attestation.
func (s *SQLiteStore) ReleasedDirLane(ctx context.Context, gen uint64, peer, allocation string) (out writeranchor.GenerationRelease, scope Tier1ScopePin, err error) {
	err = s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil || auth.Generation != gen || !nonZeroDigest(allocation) {
			return ErrGuardedDirLifecycle
		}
		pin, _, e := readDirGeneration(tx.QueryRowContext(ctx, "SELECT serial,allocation_sha,payload,payload_sha FROM guarded_dir_generations WHERE allocation_sha=?", allocation))
		if e != nil || !guardedDirRouteMatches(act, pin, "", nil) || !act.Spec.AuthorizesLanePeer(pin.Allocation.Host, pin.Allocation.GARMPoolID, peer) {
			return ErrGuardedDirLifecycle
		}
		a := pin.Allocation
		row, e := scanDirLaneReservation(tx.QueryRow("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE request_key=?", a.RequestKey))
		if e != nil || row.State != "released" || row.Host != a.Host || row.GroupID != a.GroupID || row.Pool != a.GARMPoolID || row.Controller != a.Controller {
			return ErrGuardedDirLifecycle
		}
		req, e := guardedDirCharge(tx, pin, row.Generation)
		var record dirReleaseRecord
		if e != nil || readDirEvent(tx, req.Key, "release", &record) != nil || record.Original.PreStart.Allocation != a || record.Request != req {
			return ErrGuardedDirLifecycle
		}
		claim, e := readDirRetirementClaim(tx, req.Key, "delete")
		if e != nil || claim.Claim != record.Delete.Claim || claim.Target.Original != record.Original || !nonZeroDigest(claim.Dispatch) {
			return ErrGuardedDirLifecycle
		}
		r, e := releaseRecord(tx, req.Key)
		raw, marshalErr := json.Marshal(record)
		if e != nil || marshalErr != nil || r.AbsenceDigest != evidenceDigest(raw) || r.Request != req {
			return ErrGuardedDirLifecycle
		}
		var seq int64
		if tx.QueryRowContext(ctx, "SELECT sequence FROM audit WHERE kind=? AND request_key=?", dirReleaseAudit, req.Key).Scan(&seq) != nil {
			return ErrGuardedDirLifecycle
		}
		for _, sc := range act.Spec.Scopes {
			if sc.Host == a.Host && sc.PoolID == a.GARMPoolID && sc.RepositoryID == a.RepositoryID && sc.GroupID == a.GroupID {
				scope = sc
				out = writeranchor.GenerationRelease{NativeDeleteAttempt: writeranchor.GuardedDirWriteCommitment(record.Original.Digest(), claim.Claim, claim.Dispatch), Epoch: row.Epoch, Allocation: a.Digest(), RequestKey: a.RequestKey, ReleaseKey: record.ReleaseKey, Sequence: seq, StorageCheckpoint: record.Checkpoint}
				return nil
			}
		}
		return ErrGuardedDirLifecycle
	})
	return
}
