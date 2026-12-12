//go:build linux

package tier1writer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// GuardedDirIntakeEnforcer closes the actual assignment gate, settles any
// in-flight work, and then continuously holds the same fence through a
// synchronous dispatch callback. A host-owned implementation is required.
type GuardedDirIntakeEnforcer interface {
	GuardedDirIntakeReader
	CloseAndSettle(context.Context, admission.GuardedDirDrainTarget) (string, error)
	WithClosed(context.Context, admission.GuardedDirDrainTarget, string, func(context.Context) error) error
}

type GuardedDirRetirementExclusion func(context.Context, nativeidentity.DirIncarnation, nativeidentity.DirProcessRetirement, string) (json.RawMessage, error)

type dirOwnerRetirement struct {
	stop, delete                   nativeapi.DirNativeResult
	stopAttempted, deleteAttempted bool
	storageAttempted               bool
	exportExited                   bool
	deleteClaim                    string
	terminal                       nativeapi.DirProcessTerminal
	hasTerminal                    bool
}

func dirOwnerChallenge() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (o *GuardedDirNativeOwner) Retire(ctx context.Context, generation uint64, original nativeidentity.DirIncarnation) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	c := &o.config
	if !original.Valid() || original.PreStart.Allocation != c.Allocation || c.Custody == nil ||
		c.Keeper.VerifyRetainedCurrent(ctx, c.Head) != nil {
		return ErrConflict
	}
	// Read retained positive evidence before considering any new native work.
	// A reconnect may recover it without trying to rebuild the guest's fds.
	if !o.retirement.hasTerminal {
		retained, err := c.Writer.ReadGuardedDirRetainedDelete(ctx, GuardedDirRetainedDeleteRequest{Generation: generation, RequestKey: c.Allocation.RequestKey})
		if err == nil {
			terminal, err := c.Native.ReconnectGuardedDirTerminal(ctx, original, retained.Claim, retained.Operation,
				retained.RetainedProcess, c.OwnerKey.Public().(ed25519.PublicKey))
			if err != nil {
				return err
			}
			o.retirement.terminal, o.retirement.hasTerminal, o.retirement.storageAttempted = terminal, true, true
		}
	}
	if !o.retirement.hasTerminal {
		if original != o.guest.Original() || c.Intake == nil || c.RetirementExclusion == nil {
			return ErrUnavailable
		}
		target, err := c.Writer.dirDrainTarget(ctx, generation, c.Allocation.RequestKey)
		if err != nil || target.Original != original {
			return ErrConflict
		}
		fence, err := c.Intake.CloseAndSettle(ctx, target)
		if err != nil || !isHexLen(fence, 32) {
			return ErrConflict
		}
		if err := o.retireOriginal(ctx, generation, target, fence); err != nil {
			return err
		}
	}
	challenge, err := dirOwnerChallenge()
	if err != nil {
		return err
	}
	if c.Allocation.StorageLayout == nativeidentity.DirCapsuleLayout {
		if _, err := c.Writer.retainGuardedDirTerminal(ctx, generation, original, o.retirement.terminal, challenge, c.OwnerKey); err != nil {
			return err
		}
		if err := c.Native.WithdrawCapsuleExport(ctx, o.retirement.terminal, c.Head, c.OwnerKey); err != nil {
			return err
		}
		o.retirement.exportExited = true
		return c.finishCapsuleRetirement(ctx, generation, original, o.retirement.terminal)
	}
	var exclusion json.RawMessage
	if !o.retirement.storageAttempted && c.RetirementExclusion != nil {
		proof, err := o.retirement.terminal.Attest(challenge, c.OwnerKey)
		if err != nil {
			return err
		}
		exclusion, err = c.RetirementExclusion(ctx, original, proof.Statement, challenge)
		if err != nil || len(exclusion) == 0 {
			return ErrConflict
		}
	}
	_, attempted, err := c.Writer.completeGuardedDirRetirement(ctx, c.Custody, generation, original,
		o.retirement.terminal, challenge, c.OwnerKey, exclusion)
	o.retirement.storageAttempted = o.retirement.storageAttempted || attempted
	return err
}

// finishCapsuleRetirement is shared by the live owner after positive pidfd
// readback and the retirement-only owner after matching the durable readback.
func (c *GuardedDirNativeOwnerConfig) finishCapsuleRetirement(ctx context.Context, generation uint64,
	original nativeidentity.DirIncarnation, terminal nativeapi.DirProcessTerminal) error {
	return c.CurrentGeneration.WithCurrent(ctx, c.Allocation, func(ctx context.Context) error {
		if c.Keeper.VerifyRetainedCurrent(ctx, c.Head) != nil {
			return ErrConflict
		}
		challenge, err := dirOwnerChallenge()
		if err != nil {
			return err
		}
		proof, err := terminal.Attest(challenge, c.OwnerKey)
		if err != nil {
			return err
		}
		s := proof.Statement
		phase, err := c.Custody.RetirementState(ctx, dircustody.RetirementStateRequest{
			RetainedReceiptRequest: dircustody.RetainedReceiptRequest{Original: original, Challenge: challenge, DeleteClaim: s.DeleteClaim, DeleteID: s.DeleteOperation},
			ProcessRecord:          s.TerminalRecord,
		})
		if err != nil {
			return err
		}
		var exclusion json.RawMessage
		if phase == dircustody.RetirementReady || phase == dircustody.RetirementBusy {
			// Tracking the exact phase can take time. Use a new challenge for
			// the short-lived signed process and exclusion pair.
			challenge, err = dirOwnerChallenge()
			if err != nil {
				return err
			}
			proof, err = terminal.Attest(challenge, c.OwnerKey)
			if err != nil {
				return err
			}
			exclusion, err = c.RetirementExclusion(ctx, original, proof.Statement, challenge)
			if err != nil || len(exclusion) == 0 {
				return ErrConflict
			}
		}
		_, _, err = c.Writer.releaseGuardedDirTerminal(ctx, c.Custody, generation, original, proof, exclusion)
		return err
	})
}

func (o *GuardedDirNativeOwner) retireOriginal(ctx context.Context, generation uint64, target admission.GuardedDirDrainTarget, fence string) error {
	c, state := &o.config, &o.retirement
	if state.stop.OperationID() == "" {
		if state.stopAttempted {
			return ErrConflict
		}
		stop, _, spent, err := o.submitRetirementPhase(ctx, generation, target, fence, "stop")
		state.stopAttempted, state.stop = spent, stop
		if err != nil {
			return err
		}
	}
	stop, err := o.waitOperation(ctx, state.stop)
	if err != nil {
		return err
	}
	state.stop = stop
	if state.delete.OperationID() == "" {
		if state.deleteAttempted || c.Native.CheckGuardedDirRetirement(ctx, o.prepared, target.Original, o.guest, "delete") != nil {
			return ErrConflict
		}
		deleted, claim, spent, err := o.submitRetirementPhase(ctx, generation, target, fence, "delete")
		state.deleteAttempted, state.delete, state.deleteClaim = spent, deleted, claim
		if err != nil {
			return err
		}
	}
	deleted, err := o.waitOperation(ctx, state.delete)
	if err != nil {
		return err
	}
	terminal, err := c.Native.ObserveGuardedDirProcessTerminal(ctx, o.guest, deleted, state.deleteClaim)
	if err != nil {
		return err
	}
	state.terminal, state.hasTerminal = terminal, true
	return nil
}

func (o *GuardedDirNativeOwner) submitRetirementPhase(ctx context.Context, generation uint64, target admission.GuardedDirDrainTarget,
	fence, phase string) (nativeapi.DirNativeResult, string, bool, error) {
	c := &o.config
	original := target.Original
	in := guardedDirRetirementClaimRequest{GuardedDirRetainedDeleteRequest: GuardedDirRetainedDeleteRequest{
		Generation: generation, RequestKey: c.Allocation.RequestKey}, Phase: phase}
	if phase == "delete" {
		in.StopOperation = o.retirement.stop.OperationID()
		in.NamespaceExit = nativeidentity.DirNamespaceExitCommitment(original, in.StopOperation)
	}
	claim := func(ctx context.Context) (admission.GuardedDirPhaseClaim, nativeidentity.DirWriteAuthorization, error) {
		challenge, err := dirOwnerChallenge()
		if err != nil {
			return admission.GuardedDirPhaseClaim{}, nativeidentity.DirWriteAuthorization{}, err
		}
		in.Challenge = challenge
		out, err := c.Writer.dirRetirementClaim(ctx, in)
		if err != nil || out.NativeName != original.PreStart.NativeName || out.ParentClaim != original.PreStart.ParentClaim {
			return admission.GuardedDirPhaseClaim{}, nativeidentity.DirWriteAuthorization{}, ErrConflict
		}
		raw, err := json.Marshal(out.Authority)
		if err != nil {
			return out, nativeidentity.DirWriteAuthorization{}, err
		}
		az, err := nativeidentity.VerifyDirWriteAuthorization(raw, c.WriterKey, challenge, time.Now())
		return out, az, err
	}
	first, _, err := claim(ctx)
	if err != nil {
		return nativeapi.DirNativeResult{}, "", false, err
	}
	attempt := nativecontrol.DirWriteAttempt{Allocation: c.Allocation, PreStart: original.PreStart, Incarnation: original,
		Phase: phase, Claim: first.Authority.Statement.ClaimSHA256, DispatchHash: first.Authority.Statement.DispatchSHA256,
		JobFence: fence, NamespaceExit: in.NamespaceExit}
	verify := func(ctx context.Context, _ nativecontrol.DirWriteAttempt) (nativeidentity.DirWriteAuthorization, nativeidentity.DirCustodyLease, nativeidentity.DirHeadroomEvidence, error) {
		fresh, az, err := claim(ctx)
		if err == nil && (fresh.RequestKey != first.RequestKey || fresh.Authority.Statement.JobFenceSHA256 != fence) {
			err = ErrConflict
		}
		return az, nativeidentity.DirCustodyLease{}, nativeidentity.DirHeadroomEvidence{}, err
	}
	keepIntakeClosed := func(ctx context.Context, dispatch func(context.Context) error) error {
		return c.Intake.WithClosed(ctx, target, fence, dispatch)
	}
	head, op, err := nativecontrol.SubmitGuardedDirOwnerRetirement(ctx, c.Native, c.Keeper, c.Head,
		attempt, o.prepared, o.guest, o.retirement.stop, verify, keepIntakeClosed)
	if head.Epoch != 0 {
		c.Head = head
	}
	return op, attempt.Claim, head.Epoch != 0, err
}
