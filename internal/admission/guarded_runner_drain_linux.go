//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

var (
	// ErrRunnerBusy refuses retirement while a runner has an in-progress job.
	ErrRunnerBusy = errors.New("runner has an in-progress job; retain charge and refuse retirement")
	// ErrRunnerNotDrained refuses retirement of an idle or unsealed runner
	// lacking terminal job completion and guest root/network-closed fence.
	ErrRunnerNotDrained = errors.New("runner is not drained; idle runners can still accept jobs")
)

type GuardedRunnerDrainState uint8

const (
	GuardedRunnerDrainInvalid GuardedRunnerDrainState = iota
	GuardedRunnerDrainBusy
	GuardedRunnerDrainUndrained
	GuardedRunnerDrainReady
	GuardedRunnerDrainAlreadyRetiring
)

type GuardedRunnerDrainInspection struct {
	State      GuardedRunnerDrainState
	Physical   GuardedStockPhysicalBinding
	RootFence  NativeRootFence
	Retirement NativeRetirementIntent
}

// InspectGuardedRunnerDrain inspects the durable job, root-fence, and
// retirement-intent state for one opaque original stock handle in a single
// read-only SQLite transaction.
func (s *SQLiteStore) InspectGuardedRunnerDrain(ctx context.Context, authority StockProviderAuthority, handle stockhandle.Handle) (GuardedRunnerDrainInspection, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.permitsGuardedTier1Store() || handle.String() == "" {
		return GuardedRunnerDrainInspection{}, ErrStockDeleteIdentity
	}
	var out GuardedRunnerDrainInspection
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if !s.preparedGuardedTier1ForStore(tx) {
			return ErrStockDeleteIdentity
		}
		physical, err := guardedStockPhysicalBindingTx(tx, authority, handle)
		if err != nil {
			return ErrStockDeleteIdentity
		}
		out.Physical = physical

		_, inProgErr := nativeJobRecord(tx, physical.PermitID, "in_progress")
		hasInProgress := inProgErr == nil
		if inProgErr != nil && !errors.Is(inProgErr, sql.ErrNoRows) {
			return ErrNativeJob
		}
		completedJob, compErr := nativeJobRecord(tx, physical.PermitID, "completed")
		hasCompleted := compErr == nil
		if compErr != nil && !errors.Is(compErr, sql.ErrNoRows) {
			return ErrNativeJob
		}
		if hasInProgress && !hasCompleted {
			out.State = GuardedRunnerDrainBusy
			return nil
		}
		if !hasCompleted || completedJob.Observation.RunnerID != physical.RunnerID {
			out.State = GuardedRunnerDrainUndrained
			return nil
		}
		fence, fenceErr := nativeRootFence(tx, physical.PermitID)
		if errors.Is(fenceErr, sql.ErrNoRows) {
			out.State = GuardedRunnerDrainUndrained
			return nil
		}
		if fenceErr != nil || fence.Journal.ResourceID != physical.ResourceID {
			return ErrNativeJob
		}
		out.RootFence = fence

		intent, _, retErr := nativeRetirementIntent(tx, physical.PermitID)
		if errors.Is(retErr, sql.ErrNoRows) {
			out.State = GuardedRunnerDrainReady
			return nil
		}
		if retErr != nil || intent.ResourceID != physical.ResourceID ||
			intent.Dataset != physical.Dataset || intent.DatasetGUID != physical.DatasetGUID ||
			intent.StartOperationID != physical.StartOperationID {
			return ErrRetirementAuthority
		}
		out.Retirement = intent
		out.State = GuardedRunnerDrainAlreadyRetiring
		return nil
	})
	if err != nil {
		return GuardedRunnerDrainInspection{}, err
	}
	return out, nil
}
