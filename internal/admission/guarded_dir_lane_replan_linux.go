package admission

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var errLaneDemandExcluded = errors.New("fresh queue excludes requested job")

// A locked or departed job can leave the provisioner holding an uncommitted
// demand record. Advance the exact plan revision before allowing another job
// to use that epoch. A concurrent successful reserve wins the same sequence
// CAS and forces a retry of the original receipt. A failed or uncertain
// fence never authorizes replanning.
func (s *SQLiteStore) fenceExcludedLanePlan(ctx context.Context, env Tier1WriterEnvelope, in DirLaneReservation, expires time.Time) bool {
	if env.Role != Tier1RoleBirth || !env.RequireSequence || env.ExpectedSequence <= 0 {
		return false
	}
	// Store a separate, immutable refusal receipt. The normal lane operation
	// ID must remain available for the next independently observed plan.
	original := env.OperationID
	env.OperationID = evidenceDigest([]byte("dir-lane-refusal/v1\x00" + original + env.RequestDigest))
	env.RequestDigest = evidenceDigest([]byte("dir-lane-refusal-body/v1\x00" + env.RequestDigest))
	check := func() error {
		if !s.now().Before(expires) {
			return ErrGuardedDirLifecycle
		}
		return nil
	}
	_, _, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if !act.Spec.AuthorizesLanePeer(in.Host, in.Pool, env.CallerFingerprint) || act.Spec.ControllerID != in.Controller || check() != nil {
			return nil, ErrGuardedDirLifecycle
		}
		var claimed bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM tier1_birth_lane_operations WHERE operation_id=?)", original).Scan(&claimed); err != nil || claimed {
			return nil, ErrGuardedDirLifecycle
		}
		exists, err := dirLaneTableExists(tx)
		if err != nil {
			return nil, err
		}
		if exists {
			if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM guarded_dir_lane_reservations WHERE lane_id=? OR request_key=?)", in.LaneID, in.RequestKey).Scan(&claimed); err != nil || claimed {
				return nil, ErrGuardedDirLifecycle
			}
		}
		if err := sqliteAudit(tx, "guarded_dir_unclaimed_plan_fenced", in.RequestKey, s.now()); err != nil {
			return nil, err
		}
		return []byte(`{"unclaimed":true}`), nil
	}, check)
	return err == nil && seq > env.ExpectedSequence
}
