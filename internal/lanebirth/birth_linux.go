//go:build linux

// Package lanebirth connects the trusted host platform's generation birth
// operation to a positively identified writer reservation and independent fence.
package lanebirth

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirfence"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

var ErrHeld = errors.New("host generation unavailable; retain reservation")

type Writer interface {
	ReadDirLaneTerminal(context.Context, tier1writer.GuardedDirLaneTerminalRequest) (writeranchor.GenerationTerminal, error)
	InstalledStatus(context.Context) (tier1writer.StatusReport, error)
	ReadDirLaneStatus(context.Context, tier1writer.GuardedDirLaneStatusRequest) (admission.DirLaneReservation, error)
}
type Fence interface {
	Current(context.Context) (dirfence.GenerationRecord, error)
	Promote(context.Context, string, nativeidentity.DirAllocation) (dirfence.GenerationRecord, error)
}
type Platform struct {
	WriterPublicKey     ed25519.PublicKey
	PoolScoped          bool
	Writer              Writer
	Fence               Fence
	Spec                dircustody.HostGenerationSpec
	RepositoryNumericID int64
	Prepare             func(context.Context, dircustody.HostGenerationSpec) (dircustody.AllocationResult, error)
}

func (p Platform) reservation(ctx context.Context, generation uint64, key, state string) (admission.DirLaneReservation, error) {
	row, err := p.Writer.ReadDirLaneStatus(ctx, tier1writer.GuardedDirLaneStatusRequest{Generation: generation, RequestKey: key})
	cfg := p.Spec.Storage
	lane := laneprovision.LaneKey{Controller: cfg.Controller, Host: cfg.Host, GroupID: cfg.GroupID, Epoch: row.Epoch}
	if p.PoolScoped {
		lane.Pool = cfg.GARMPoolID
	}
	if state == "reserved" && !admission.DiskChargeCoversBacking(row.FrozenDiskMiB, cfg.AllocatedBytes) {
		return admission.DirLaneReservation{}, ErrHeld
	}
	if err != nil || !row.Valid() || row.LaneID != lane.ReservationID() || row.State != state || row.RequestKey != key || lane.AllocationID() != key ||
		row.Host != cfg.Host || row.GroupID != cfg.GroupID || row.Controller != cfg.Controller || row.RepositoryNumericID != p.RepositoryNumericID || row.Pool != cfg.GARMPoolID {
		return admission.DirLaneReservation{}, ErrHeld
	}
	return row, nil
}

// Birth returns only public allocation evidence. Destructive fence promotion
// requires the exact previous writer release and the protected fence's
// matching allocation. A lost promotion acknowledgement re-reads its head.
func (p Platform) Birth(ctx context.Context, key string) (dircustody.AllocationResult, error) {
	return p.birth(ctx, key, writeranchor.PublishGenerationTerminal)
}
func (p Platform) birth(ctx context.Context, key string, publish func(string, writeranchor.GenerationTerminal) error) (dircustody.AllocationResult, error) {
	var zero dircustody.AllocationResult
	if ctx == nil || ctx.Err() != nil || p.Writer == nil || p.Fence == nil || p.Prepare == nil {
		return zero, ErrHeld
	}
	status, err := p.Writer.InstalledStatus(ctx)
	if err != nil || !status.Activated || status.Fenced || status.GrantsPaused || status.HandoverPending || status.ControllerID != p.Spec.Storage.Controller {
		return zero, ErrHeld
	}
	row, err := p.reservation(ctx, status.Generation, key, "reserved")
	if err != nil {
		return zero, err
	}
	spec := p.Spec
	spec.Storage.AllocationID = key
	spec.Epoch = row.Epoch
	var previousKey string
	if row.Epoch > 1 {
		prev := laneprovision.LaneKey{Controller: row.Controller, GroupID: row.GroupID, Host: row.Host, Epoch: row.Epoch - 1}
		if p.PoolScoped {
			prev.Pool = row.Pool
		}
		previousKey = prev.AllocationID()
		if _, err := p.reservation(ctx, status.Generation, previousKey, "released"); err != nil {
			return zero, ErrHeld
		}
		current, err := p.Fence.Current(ctx)
		if err != nil || !current.Valid() {
			return zero, ErrHeld
		}
		switch {
		case current.Allocation.RequestKey == previousKey && current.Epoch == row.Epoch-1:
			spec.PreviousSHA256 = current.AllocationSHA256
		case current.Allocation.RequestKey == key && current.Epoch == row.Epoch:
			spec.PreviousSHA256 = current.PreviousAllocationSHA
		default:
			return zero, ErrHeld
		}
		proof, err := p.Writer.ReadDirLaneTerminal(ctx, tier1writer.GuardedDirLaneTerminalRequest{Generation: status.Generation, Allocation: spec.PreviousSHA256})
		if err != nil || !proof.VerifyIdentity(row.Epoch-1, previousKey, spec.PreviousSHA256, p.WriterPublicKey) || publish(spec.HandoffDirectory, proof) != nil {
			return zero, ErrHeld
		}
	}
	result, err := p.Prepare(ctx, spec)
	if err != nil {
		return zero, err
	}
	a := result.Allocation
	if !a.Valid() || !a.Staged() || a.ID != key || a.RequestKey != key || a.GroupID != row.GroupID || a.Host != row.Host || a.Controller != row.Controller ||
		a.RepositoryID != spec.Storage.RepositoryID || a.GARMPoolID != row.Pool {
		return zero, ErrHeld
	}
	// Recheck authority after physical work. Loss of the external gate never
	// grants permission to replace an independently fenced generation.
	latest, err := p.Writer.InstalledStatus(ctx)
	if err != nil || latest.Generation != status.Generation || latest.ControllerID != status.ControllerID || !latest.Activated || latest.Fenced || latest.GrantsPaused || latest.HandoverPending {
		return zero, ErrHeld
	}
	if _, err := p.reservation(ctx, status.Generation, key, "reserved"); err != nil {
		return zero, ErrHeld
	}
	current, err := p.Fence.Current(ctx)
	if err != nil || !current.Valid() {
		return zero, ErrHeld
	}
	if current.AllocationSHA256 != a.Digest() {
		if previousKey == "" || current.Allocation.RequestKey != previousKey || current.AllocationSHA256 != spec.PreviousSHA256 || current.Epoch+1 != row.Epoch {
			return zero, ErrHeld
		}
		// Even on error the remote commit may have succeeded.
		_, _ = p.Fence.Promote(ctx, spec.PreviousSHA256, a)
		current, err = p.Fence.Current(ctx)
	}
	if err != nil || !current.Valid() || current.Allocation != a || current.Epoch != row.Epoch || current.PreviousAllocationSHA != spec.PreviousSHA256 {
		return zero, ErrHeld
	}
	return result, nil
}

// ObserveReleases publishes the original signed terminal even when no
// successor is queued. Readers of the handoff need no writer credential.
func (p Platform) ObserveReleases(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			sample, cancel := context.WithTimeout(ctx, 8*time.Second)
			p.observeRelease(sample)
			cancel()
		}
	}
}
func (p Platform) observeRelease(ctx context.Context) {
	current, err := p.Fence.Current(ctx)
	a := current.Allocation
	if err != nil || !current.Valid() || a.Host != p.Spec.Storage.Host || a.Controller != p.Spec.Storage.Controller || a.GARMPoolID != p.Spec.Storage.GARMPoolID {
		return
	}
	_, err = writeranchor.ReadGenerationTerminal(p.Spec.HandoffDirectory, current.Epoch, a, p.WriterPublicKey)
	if !errors.Is(err, os.ErrNotExist) {
		return
	}
	status, err := p.Writer.InstalledStatus(ctx)
	if err != nil || !status.Activated || status.Fenced || status.ControllerID != a.Controller {
		return
	}
	row, err := p.reservation(ctx, status.Generation, a.RequestKey, "released")
	if err != nil || row.Epoch != current.Epoch {
		return
	}
	t, err := p.Writer.ReadDirLaneTerminal(ctx, tier1writer.GuardedDirLaneTerminalRequest{Generation: status.Generation, Allocation: a.Digest()})
	if err == nil && t.Verify(current.Epoch, a, p.WriterPublicKey) {
		_ = writeranchor.PublishGenerationTerminal(p.Spec.HandoffDirectory, t)
	}
}
