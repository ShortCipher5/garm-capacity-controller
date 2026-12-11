//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

type RetirementStateRequest struct {
	RetainedReceiptRequest
	ProcessRecord string `json:"process_record_sha256"`
}

type RetirementState string

const (
	RetirementReady   RetirementState = "ready"
	RetirementBusy    RetirementState = "storage_busy"
	RetirementPending RetirementState = "terminal_pending"
	RetirementDone    RetirementState = "published"
)

type retirementStateReply struct {
	State RetirementState `json:"state"`
}

func (c *Custodian) retirementState(ctx context.Context, req RetirementStateRequest) (retirementStateReply, error) {
	var out retirementStateReply
	e := c.enrollment
	if ctx == nil || ctx.Err() != nil || !req.Original.Valid() || req.Original.PreStart.Allocation != e.Allocation ||
		!validHash(req.Challenge) || !validHash(req.DeleteClaim) || !validHash(req.ProcessRecord) || req.DeleteID == "" {
		return out, ErrHeld
	}
	f, err := c.lock()
	if err != nil {
		return out, err
	}
	defer f.Close()
	intent := terminalRecord{Original: req.Original, DeleteClaim: req.DeleteClaim, DeleteID: req.DeleteID,
		ProcessRecord: req.ProcessRecord, PathDigest: e.Paths.Digest()}
	intentRaw, intentErr := readRecord(f, "intent.json")
	if !errors.Is(intentErr, errRecordAbsent) && (intentErr != nil || !bytes.Equal(intentRaw, canonical(intent))) {
		return out, ErrHeld
	}
	key := commitment("garm-dir-storage-intent/v1", intent)
	physical := c.anchor.PredictSpend(c.spend("withdraw", key, e.InitialHead))
	if _, err := readRecord(f, "terminal.json"); !errors.Is(err, errRecordAbsent) {
		r, err := c.readTerminal(f, req.RetainedReceiptRequest)
		if err != nil || r.ProcessRecord != req.ProcessRecord {
			return out, ErrHeld
		}
		head := c.anchor.PredictSpend(c.spend("terminal", commitment("garm-dir-storage-terminal/v1", r), physical))
		if c.anchor.VerifyRetainedCurrent(ctx, head) == nil {
			return retirementStateReply{RetirementDone}, nil
		}
		if c.anchor.VerifyRetainedCurrent(ctx, physical) == nil {
			return retirementStateReply{RetirementPending}, nil
		}
		return out, ErrHeld
	}
	if _, err := readRecord(f, "withdrawn.json"); !errors.Is(err, errRecordAbsent) {
		if _, err := readWithdrawn(f, key, physical); err != nil || intentErr != nil || c.anchor.VerifyRetainedCurrent(ctx, physical) != nil {
			return out, ErrHeld
		}
		return retirementStateReply{RetirementPending}, nil
	}
	if c.withdraw == nil || !c.bootMatches() || (c.platform != nil && c.platform.Verify(ctx) != nil) {
		return out, ErrHeld
	}
	seq, _ := nextWithdrawal(f, key)
	if seq == 1 && (c.anchor.VerifyRetainedCurrent(ctx, e.InitialHead) == nil ||
		(intentErr == nil && c.anchor.VerifyRetainedCurrent(ctx, physical) == nil)) {
		return retirementStateReply{RetirementReady}, nil
	}
	if seq > 1 && intentErr == nil && c.anchor.VerifyRetainedCurrent(ctx, physical) == nil {
		return retirementStateReply{RetirementBusy}, nil
	}
	return out, ErrHeld
}

func nextWithdrawal(f *os.File, key string) (uint64, string) {
	attemptRaw, attemptErr := readRecord(f, "withdraw-attempt.json")
	holdRaw, holdErr := readRecord(f, "withdraw-hold.json")
	var attempt WithdrawAttemptRecord
	var hold WithdrawHoldRecord
	switch {
	case errors.Is(attemptErr, errRecordAbsent) && errors.Is(holdErr, errRecordAbsent):
		return 1, ""
	case attemptErr != nil || json.Unmarshal(attemptRaw, &attempt) != nil || !bytes.Equal(attemptRaw, canonical(attempt)) ||
		attempt.Intent != key || attempt.StartedAt.IsZero():
		return 0, "retirement_identity_mismatch"
	case errors.Is(holdErr, errRecordAbsent):
		return 0, "withdraw_outcome_unrecorded_requires_reconciliation"
	case attempt.Seq == 0 || holdErr != nil || json.Unmarshal(holdRaw, &hold) != nil || !bytes.Equal(holdRaw, canonical(hold)) ||
		hold.Intent != key || hold.RecordedAt.IsZero() || hold.Seq > attempt.Seq:
		return 0, "retirement_identity_mismatch"
	case hold.Seq != attempt.Seq || hold.Class == "attempt_in_progress":
		return 0, "withdraw_outcome_unrecorded_requires_reconciliation"
	case hold.Class == "storage_busy" && attempt.Seq < ^uint64(0):
		return attempt.Seq + 1, ""
	default:
		return 0, "withdraw_failure_requires_reconciliation"
	}
}

func readWithdrawn(f *os.File, key string, head writeranchor.Head) (WithdrawnRecord, error) {
	var out WithdrawnRecord
	raw, err := readRecord(f, "withdrawn.json")
	if err != nil || json.Unmarshal(raw, &out) != nil || !bytes.Equal(raw, canonical(out)) ||
		out.Intent != key || out.PhysicalHead != head || out.CompletedAt.IsZero() {
		return WithdrawnRecord{}, ErrHeld
	}
	return out, nil
}

func (c *Custodian) recoverTerminalRecord(ctx context.Context, f *os.File, req RetainedReceiptRequest) (terminalRecord, error) {
	if _, err := readRecord(f, "terminal.json"); !errors.Is(err, errRecordAbsent) {
		return c.readTerminal(f, req)
	}
	var r terminalRecord
	raw, err := readRecord(f, "intent.json")
	if err != nil || json.Unmarshal(raw, &r) != nil || !bytes.Equal(raw, canonical(r)) ||
		!req.Original.Valid() || !validHash(req.Challenge) || !validHash(req.DeleteClaim) || req.DeleteID == "" ||
		r.Original != req.Original || r.Original.PreStart.Allocation != c.enrollment.Allocation ||
		r.DeleteClaim != req.DeleteClaim || r.DeleteID != req.DeleteID || !validHash(r.ProcessRecord) ||
		r.PathDigest != c.enrollment.Paths.Digest() || r.PhysicalHead != (writeranchor.Head{}) || !r.CompletedAt.IsZero() {
		return terminalRecord{}, ErrHeld
	}
	key := commitment("garm-dir-storage-intent/v1", r)
	physical := c.anchor.PredictSpend(c.spend("withdraw", key, c.enrollment.InitialHead))
	withdrawn, err := readWithdrawn(f, key, physical)
	if err != nil || c.anchor.VerifyRetainedCurrent(ctx, physical) != nil || ctx.Err() != nil {
		return terminalRecord{}, ErrHeld
	}
	r.PhysicalHead, r.CompletedAt = physical, withdrawn.CompletedAt
	if writeRecord(f, "terminal.json", canonical(r)) != nil {
		return terminalRecord{}, ErrHeld
	}
	return r, nil
}
