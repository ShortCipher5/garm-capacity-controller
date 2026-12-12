//go:build linux

package dirintake

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
)

// Authority abstracts the external runner intake-closure authority client.
// When nil, Coordinator fails closed with ErrUpstreamIntakeContractMissing.
type Authority interface {
	CloseAndSettle(ctx context.Context, target admission.GuardedDirDrainTarget, localSettlementSHA string) (VerifiedFence, error)
	VerifyClosed(ctx context.Context, target admission.GuardedDirDrainTarget, localSettlementSHA string) (VerifiedFence, error)
}

// LocalSettlementObserver optionally corroborates guest-side reaping and eth0
// closure from the original container's protectedinit terminal journal.
type LocalSettlementObserver func(ctx context.Context, pre nativeidentity.DirPreStart) (string, error)

// RunnerIdentityCheck optionally verifies against live authenticated runner /
// job state that the exact numeric RunnerID (never a same-name replacement)
// has no in-flight work and matches the original target before advancing.
type RunnerIdentityCheck func(ctx context.Context, target admission.GuardedDirDrainTarget) error

// CoordinatorConfig configures a guarded-dir intake closure coordinator.
type CoordinatorConfig struct {
	// Authority is the commissioned external intake-fence authority. Leaving
	// it nil keeps destructive STOP/DELETE strictly held with
	// ErrUpstreamIntakeContractMissing (the default for stock GitHub/GARM).
	Authority Authority
	// Paths enables local protectedinit settlement corroboration when
	// RequireLocalSettlement is true (unless LocalObserver overrides it).
	Paths                  remotedisktelemetry.GuardedDirPaths
	RequireLocalSettlement bool
	LocalObserver          LocalSettlementObserver
	// VerifyRunner is an optional corroboration hook against live GitHub /
	// kernel state to reject delayed, missing, or same-name replacement states.
	VerifyRunner RunnerIdentityCheck
	// PollInterval controls how frequently WithClosed re-verifies the external
	// fence while synchronous STOP/DELETE runs. Defaults to 250ms.
	PollInterval time.Duration
}

type pinnedOriginalFence struct {
	target  admission.GuardedDirDrainTarget
	fenceID string
}

// Coordinator implements both tier1writer.GuardedDirIntakeEnforcer and
// tier1writer.GuardedDirIntakeReader. It binds strictly to exact numeric
// runner IDs, exact job/run attempts, and exact original DirIncarnation
// identities, handling delayed, missing, duplicate, and same-name replacement
// events without ever stopping the wrong runner or inventing a fence from
// job completion or unregistration responses alone.
type Coordinator struct {
	cfg    CoordinatorConfig
	mu     sync.Mutex
	pinned map[string]pinnedOriginalFence // originalSHA -> immutable pinned fence
}

func NewCoordinator(cfg CoordinatorConfig) *Coordinator {
	if cfg.PollInterval <= 0 || cfg.PollInterval > time.Second {
		cfg.PollInterval = 250 * time.Millisecond
	}
	return &Coordinator{
		cfg:    cfg,
		pinned: make(map[string]pinnedOriginalFence),
	}
}

func (c *Coordinator) localSettlement(ctx context.Context, target admission.GuardedDirDrainTarget) (string, error) {
	if !c.cfg.RequireLocalSettlement && target.Original.PreStart.Allocation.StorageLayout != nativeidentity.DirCapsuleLayout {
		return "", nil
	}
	if c.cfg.LocalObserver != nil {
		sha, err := c.cfg.LocalObserver(ctx, target.Original.PreStart)
		if err != nil || !validHex32(sha) {
			return "", ErrIntakePending
		}
		return sha, nil
	}
	return ObserveLocalGuestSettlement(ctx, c.cfg.Paths, target.Original.PreStart)
}

func (c *Coordinator) checkTargetAndRecordFence(target admission.GuardedDirDrainTarget, fenceID string) error {
	if !validDrainTarget(target) || !validHex32(fenceID) {
		return ErrIntakeConflict
	}
	origSHA := target.Original.Digest()
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, ok := c.pinned[origSHA]; ok {
		if existing.target != target || existing.fenceID != fenceID {
			return ErrIntakeConflict
		}
		return nil
	}
	// Also refuse if a different original tries to reuse the same numeric
	// RunnerID (same-name or recycled-runner confusion).
	for otherOrig, existing := range c.pinned {
		if otherOrig != origSHA && existing.target.RunnerID == target.RunnerID {
			return ErrIntakeConflict
		}
	}
	c.pinned[origSHA] = pinnedOriginalFence{target: target, fenceID: fenceID}
	return nil
}

// CloseAndSettle closes intake for the exact original numeric runner and
// verifies that all accepted/in-flight work has settled. Duplicate calls for
// the identical original return the same deterministic fence ID.
func (c *Coordinator) CloseAndSettle(ctx context.Context, target admission.GuardedDirDrainTarget) (string, error) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return "", ErrIntakeAuthorityUnavailable
	}
	if !validDrainTarget(target) {
		return "", ErrIntakeConflict
	}
	if c.cfg.Authority == nil {
		return "", ErrUpstreamIntakeContractMissing
	}
	if c.cfg.VerifyRunner != nil {
		if err := c.cfg.VerifyRunner(ctx, target); err != nil {
			return "", err
		}
	}
	localSHA, err := c.localSettlement(ctx, target)
	if err != nil {
		// Once a capsule's root has retired, only previously anchored
		// settlement can supply the original local corroboration.
		if target.Original.PreStart.Allocation.StorageLayout == nativeidentity.DirCapsuleLayout {
			return c.verifyClosed(ctx, target, nil)
		}
		return "", err
	}
	verified, err := c.cfg.Authority.CloseAndSettle(ctx, target, localSHA)
	if err != nil {
		return "", err
	}
	if err := c.checkTargetAndRecordFence(target, verified.FenceID()); err != nil {
		return "", err
	}
	return verified.FenceID(), nil
}

// VerifyClosed independently verifies that intake for the exact original
// runner remains positively closed and settled under a fresh challenge.
func (c *Coordinator) VerifyClosed(ctx context.Context, target admission.GuardedDirDrainTarget) (string, error) {
	return c.verifyClosed(ctx, target, nil)
}

func (c *Coordinator) verifyClosed(ctx context.Context, target admission.GuardedDirDrainTarget, opening *ContinuityEnvelope) (string, error) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return "", ErrIntakeAuthorityUnavailable
	}
	if !validDrainTarget(target) {
		return "", ErrIntakeConflict
	}
	if c.cfg.Authority == nil {
		return "", ErrUpstreamIntakeContractMissing
	}
	if c.cfg.VerifyRunner != nil {
		if err := c.cfg.VerifyRunner(ctx, target); err != nil {
			return "", err
		}
	}
	verified, err := c.readClosed(ctx, target)
	if err != nil {
		return "", err
	}
	if opening != nil && (verified.opening == nil || *opening != *verified.opening) {
		return "", ErrContinuityBroken
	}
	if err := c.checkTargetAndRecordFence(target, verified.FenceID()); err != nil {
		return "", err
	}
	return verified.FenceID(), nil
}

func (c *Coordinator) readClosed(ctx context.Context, target admission.GuardedDirDrainTarget) (VerifiedFence, error) {
	localSHA, err := c.localSettlement(ctx, target)
	capsule := target.Original.PreStart.Allocation.StorageLayout == nativeidentity.DirCapsuleLayout
	if err != nil && !capsule {
		return VerifiedFence{}, err
	}
	verified, err := c.cfg.Authority.VerifyClosed(ctx, target, localSHA)
	if err != nil {
		return VerifiedFence{}, err
	}
	if capsule && !validHex32(verified.statement.LocalSettlementSHA256) {
		return VerifiedFence{}, ErrIntakePending
	}
	return verified, nil
}

// VerifyClosedForOpening verifies continuity against the exact opening
// already journaled before this original was permitted to START.
func (c *Coordinator) VerifyClosedForOpening(ctx context.Context, target admission.GuardedDirDrainTarget, opening ContinuityEnvelope) (string, error) {
	return c.verifyClosed(ctx, target, &opening)
}

// WithClosed holds the verified intake-closure fence continuously across the
// synchronous dispatch callback (STOP or DELETE). If the fence expires or
// fails re-verification during dispatch, gateContext is canceled immediately.
func (c *Coordinator) WithClosed(ctx context.Context, target admission.GuardedDirDrainTarget, fence string, dispatch func(context.Context) error) error {
	if c == nil || ctx == nil || ctx.Err() != nil || dispatch == nil || !validDrainTarget(target) || !validHex32(fence) {
		return ErrIntakeConflict
	}
	if c.cfg.Authority == nil {
		return ErrUpstreamIntakeContractMissing
	}
	if c.cfg.VerifyRunner != nil {
		if err := c.cfg.VerifyRunner(ctx, target); err != nil {
			return err
		}
	}
	verified, err := c.readClosed(ctx, target)
	if err != nil || verified.FenceID() != fence {
		return ErrIntakeConflict
	}
	if err := c.checkTargetAndRecordFence(target, fence); err != nil {
		return err
	}
	localSHA := verified.statement.LocalSettlementSHA256
	gateCtx, cancel := context.WithDeadline(ctx, verified.ExpiresAt())
	defer cancel()

	var revoked atomic.Bool
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(c.cfg.PollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-gateCtx.Done():
				return
			case <-ticker.C:
				checkCtx, stopCheck := context.WithTimeout(gateCtx, time.Second)
				fresh, checkErr := c.cfg.Authority.VerifyClosed(checkCtx, target, localSHA)
				stopCheck()
				if checkErr != nil || fresh.FenceID() != fence {
					revoked.Store(true)
					cancel()
					return
				}
			}
		}
	}()

	dispatchErr := dispatch(gateCtx)
	close(done)
	wg.Wait()

	if dispatchErr != nil {
		return dispatchErr
	}
	if revoked.Load() || gateCtx.Err() != nil {
		return ErrIntakeConflict
	}
	// Re-verify once after dispatch completes.
	after, err := c.cfg.Authority.VerifyClosed(ctx, target, localSHA)
	if err != nil || after.FenceID() != fence {
		return ErrIntakeConflict
	}
	return nil
}
