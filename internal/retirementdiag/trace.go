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
	phase atomic.Uint32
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
