// Package retirementdiag carries fixed synthetic retirement failure categories
// inside an explicitly bound request context. It does not log by itself.
package retirementdiag

import (
	"context"
	"sync/atomic"
)

type Phase uint32

const (
	NotObserved Phase = iota
	TerminalOwnerRead
	TerminalLedgerWrite
)

func (p Phase) String() string {
	switch p {
	case TerminalOwnerRead:
		return "terminal_owner_read"
	case TerminalLedgerWrite:
		return "terminal_ledger_write"
	default:
		return "not_observed"
	}
}

type contextKey struct{}

type Trace struct {
	phase  atomic.Uint32
	ledger atomic.Pointer[LedgerFailure]
}

func Bind(ctx context.Context, trace *Trace) context.Context {
	if trace == nil {
		return ctx
	}
	return context.WithValue(ctx, contextKey{}, trace)
}

func (t *Trace) Failure() Phase {
	return Phase(t.phase.Load())
}

// Record only accepts fixed categories. Normal unbound requests are no-ops.
func Record(ctx context.Context, phase Phase) {
	if phase != TerminalOwnerRead && phase != TerminalLedgerWrite {
		return
	}
	if trace, ok := ctx.Value(contextKey{}).(*Trace); ok {
		trace.phase.CompareAndSwap(uint32(NotObserved), uint32(phase))
	}
}

type LedgerStage string
type LedgerClass string

const (
	LedgerBegin       LedgerStage = "transaction_entry"
	LedgerAuthority   LedgerStage = "authority"
	LedgerPrior       LedgerStage = "prior_receipts"
	LedgerAudit       LedgerStage = "audit"
	LedgerWrite       LedgerStage = "receipt_insert"
	LedgerReadback    LedgerStage = "receipt_readback"
	LedgerCommit      LedgerStage = "transaction_commit"
	LedgerDeadline    LedgerClass = "deadline"
	LedgerCanceled    LedgerClass = "canceled"
	LedgerTxDone      LedgerClass = "transaction_done"
	LedgerUncertain   LedgerClass = "uncertain"
	LedgerDenied      LedgerClass = "authority_or_fence"
	LedgerConflict    LedgerClass = "conflict"
	LedgerConstraint  LedgerClass = "sqlite_constraint"
	LedgerUnavailable LedgerClass = "sqlite_busy_or_locked"
	LedgerOther       LedgerClass = "other"
)

type LedgerFailure struct {
	Stage       LedgerStage
	Class       LedgerClass
	ContextDone bool
}

func (t *Trace) LedgerFailure() (LedgerFailure, bool) {
	if v := t.ledger.Load(); v != nil {
		return *v, true
	}
	return LedgerFailure{}, false
}

func RecordLedgerFailure(ctx context.Context, v LedgerFailure) {
	trace, ok := ctx.Value(contextKey{}).(*Trace)
	if !ok {
		return
	}
	switch v.Stage {
	case LedgerBegin, LedgerAuthority, LedgerPrior, LedgerAudit, LedgerWrite, LedgerReadback, LedgerCommit:
	default:
		return
	}
	switch v.Class {
	case LedgerDeadline, LedgerCanceled, LedgerTxDone, LedgerUncertain, LedgerDenied, LedgerConflict, LedgerConstraint, LedgerUnavailable, LedgerOther:
	default:
		return
	}
	trace.ledger.CompareAndSwap(nil, &v)
}
