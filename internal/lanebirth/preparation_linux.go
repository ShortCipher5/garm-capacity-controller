//go:build linux

package lanebirth

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type preparationWriter interface {
	Writer
	ReadDirPreparation(context.Context, string) (admission.DirPreparation, error)
	ReportDirPreparation(context.Context, admission.DirPreparationReceipt) error
}

var _ preparationWriter = (*tier1writer.Client)(nil)

type preparationOps struct {
	ready, withdrawalReady   func(context.Context) error
	prepare, recover, cancel func(context.Context, dircustody.HostGenerationSpec, string) (string, error)
	withdraw                 func(context.Context, dircustody.HostGenerationSpec, string, string) (string, error)
}

func validDigest(s string) bool {
	if len(s) != 64 || s == strings.Repeat("0", 64) {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(b) == s
}

// ObservePreparations runs only on the commissioned host. The local socket
// cannot request idle work, select an image, withdraw it or sign a result.
// A failed poll leaves the writer's original charge in place for retry.
func (p Platform) ObservePreparations(ctx context.Context, key ed25519.PrivateKey, ready, withdrawalReady func(context.Context) error) {
	ops := preparationOps{ready: ready, withdrawalReady: withdrawalReady, cancel: dircustody.CancelIdleBacking, prepare: dircustody.PrepareIdleBacking, recover: dircustody.RecoverIdleBacking, withdraw: dircustody.WithdrawIdleBacking}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			sample, cancel := context.WithTimeout(ctx, 2*time.Minute)
			_ = p.pollPreparation(sample, key, ops)
			cancel()
			timer.Reset(5 * time.Second)
		}
	}
}

func (p Platform) pollPreparation(ctx context.Context, key ed25519.PrivateKey, ops preparationOps) error {
	w, ok := p.Writer.(preparationWriter)
	cfg := p.Spec.Storage
	if !ok || ctx.Err() != nil || !p.PoolScoped || p.Fence == nil || ops.ready == nil || len(key) != ed25519.PrivateKeySize || !p.Spec.Onboarding.CoversBacking(cfg) {
		return ErrHeld
	}
	row, err := w.ReadDirPreparation(ctx, cfg.GARMPoolID)
	if err != nil {
		return ErrHeld
	}
	if row.ID == "" || row.State == "prepared" {
		return nil
	}
	lane := laneprovision.LaneKey{Controller: cfg.Controller, GroupID: cfg.GroupID, Host: cfg.Host, Pool: cfg.GARMPoolID, Epoch: row.Epoch}
	if !validDigest(row.ID) || !validDigest(row.LineageID) || row.Sequence <= 0 || row.Generation == 0 || row.Epoch == 0 || row.Profile == "" ||
		row.GroupID != cfg.GroupID || row.Controller != cfg.Controller || row.Pool != cfg.GARMPoolID || row.Repository != cfg.RepositoryID || row.Host != cfg.Host ||
		row.RequestKey != lane.AllocationID() || row.PublicKey != hex.EncodeToString(key.Public().(ed25519.PublicKey)) ||
		row.Size.Runners != 1 || row.Size.CPU <= 0 || row.Size.RAM <= 0 || !admission.DiskChargeCoversBacking(row.Size.Disk, cfg.AllocatedBytes) {
		return ErrHeld
	}
	switch row.State {
	case "preparing":
		if row.BackingDigest != "" || row.CancelUnconfirmed {
			return ErrHeld
		}
	case "withdrawing":
		if row.CancelUnconfirmed && (row.BackingDigest != "" || ops.cancel == nil) || !row.CancelUnconfirmed && !validDigest(row.BackingDigest) {
			return ErrHeld
		}
	default:
		return ErrHeld
	}
	// Bracket physical work with the exact durable record and active writer.
	// A pause allows a non-creating readback or positive withdrawal only.
	check := func() (tier1writer.DirLaneAuthority, error) {
		latest, err := w.ReadDirPreparation(ctx, cfg.GARMPoolID)
		if err != nil || latest != row {
			return tier1writer.DirLaneAuthority{}, ErrHeld
		}
		authority, err := w.ReadDirLaneAuthority(ctx)
		if err != nil || ctx.Err() != nil || authority.Generation != row.Generation || authority.ControllerID != row.Controller || authority.LineageID != row.LineageID {
			return tier1writer.DirLaneAuthority{}, ErrHeld
		}
		return authority, nil
	}
	before, err := w.ReadDirLaneAuthority(ctx)
	if err != nil || before.Generation != row.Generation || before.ControllerID != row.Controller || before.LineageID != row.LineageID {
		return ErrHeld
	}
	spec, _, err := p.generationSpec(ctx, row.Generation, row.RequestKey, row.Epoch, nil)
	ready := ops.ready
	if row.State == "withdrawing" {
		ready = ops.withdrawalReady
	}
	if err != nil || ready == nil || ready(ctx) != nil {
		return ErrHeld
	}
	authority, err := check()
	if err != nil {
		return ErrHeld
	}
	var digest string
	switch {
	case row.CancelUnconfirmed:
		digest, err = ops.cancel(ctx, spec, row.ID)
	case row.State == "withdrawing":
		digest, err = ops.withdraw(ctx, spec, row.ID, row.BackingDigest)
	case authority.Provisioning && before.Provisioning:
		digest, err = ops.prepare(ctx, spec, row.ID)
	default:
		digest, err = ops.recover(ctx, spec, row.ID)
	}
	if err != nil || !validDigest(digest) || digest == row.BackingDigest {
		return ErrHeld
	}
	if _, err := check(); err != nil {
		return ErrHeld
	}
	receipt, err := admission.SignDirPreparation(row, digest, key)
	if err != nil {
		return ErrHeld
	}
	return w.ReportDirPreparation(ctx, receipt)
}
