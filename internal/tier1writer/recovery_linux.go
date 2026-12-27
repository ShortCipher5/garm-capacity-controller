package tier1writer

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// RefreshEpoch always obtains a new durable barrier before consulting either
// inventory source. The epoch is only for comparing the completed snapshot.
func (c *GuardedDirInventoryReconciler) RefreshEpoch(ctx context.Context) (int64, error) {
	return c.refreshForReview(ctx, nil)
}
func (c *GuardedDirInventoryReconciler) refreshForReview(ctx context.Context, dst *admission.GuardedDirInventory) (int64, error) {
	if c == nil || c.Store == nil || !c.Store.ActiveTier1WriterBound() {
		return 0, ErrUnavailable
	}
	if !c.collect.TryLock() {
		return 0, ErrUnavailable
	}
	defer c.collect.Unlock()
	barrier, e := c.Store.BeginReconciliation(ctx)
	if e != nil {
		return 0, e
	}
	if e = c.capture(ctx, barrier, dst); e != nil {
		return 0, e
	}
	return barrier.Epoch, nil
}

func (s *Server) WatchRecovery(ctx context.Context, generation uint64, inventory *GuardedDirInventoryReconciler) {
	if inventory == nil || inventory.Store != s.store {
		return
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			call, cancel := context.WithTimeout(ctx, 75*time.Second)
			j, e := s.store.RecoveryNext(call, generation)
			if e == nil && j.State == "checking" {
				s.recoverOriginal(call, generation, inventory, j)
			}
			cancel()
			timer.Reset(15 * time.Second)
		}
	}
}
func (s *Server) recoverOriginal(ctx context.Context, gen uint64, inventory *GuardedDirInventoryReconciler, j admission.RecoveryJob) {
	result, escalate := "Inventory refresh unavailable. Retain all charges.", false
	defer func() { _ = s.store.FinishRecovery(ctx, gen, j, result, escalate) }()
	epoch, e := inventory.RefreshEpoch(ctx)
	if e != nil {
		return
	}
	pin, target, e := s.store.RecoveryOriginal(ctx, gen, j)
	if e != nil {
		result, escalate = "Original owner, route or completed assignment changed", true
		return
	}
	lane, owner, observation, e := s.originalDirOwner(ctx, target.Original)
	if e != nil || lane.Route != pin {
		result = "Original owner epoch unavailable. Check the registered owner and host journal."
		return
	}
	retire, ok := owner.(guardedDirOriginalRetirer)
	if !ok {
		result, escalate = "Original owner cannot resume retirement. Host intervention required.", true
		return
	}
	claimed, e := s.store.ClaimRecovery(ctx, gen, j, epoch, observation)
	if e != nil {
		result = "Inventory, authorization or ownership changed before dispatch"
		return
	}
	j = claimed
	// Retire is a notification to the enrolled owner. Its own durable
	// stop/delete claims, intake closure and storage receipts are mandatory.
	result = "Owner reply uncertain. Inspect the original retirement claims."
	if retire.Retire(ctx, gen, target.Original) == nil {
		result = "Owner notified. Canonical release receipt still required."
	}
}

func (s *Server) Maintain(ctx context.Context, inv *GuardedDirInventoryReconciler, actor string, c admission.MaintenanceCommand) error {
	if inv == nil || inv.Store != s.store {
		return ErrUnavailable
	}
	var epoch int64
	var in admission.GuardedDirInventory
	switch c.Action {
	case "drain", "verify", "handoff", "revalidate", "return":
		var e error
		epoch, e = inv.refreshForReview(ctx, &in)
		if e != nil {
			return e
		}
	case "pause", "cancel":
	default:
		return ErrUnavailable
	}
	return s.store.ControlMaintenance(ctx, actor, c, s.TeamRoutes(), epoch, in)
}
