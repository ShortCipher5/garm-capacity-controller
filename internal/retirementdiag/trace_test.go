package retirementdiag

import (
	"context"
	"testing"
)

func TestTraceIsScopedAndAcceptsOnlyFixedCategories(t *testing.T) {
	ctx := context.Background()
	var trace Trace
	Record(ctx, TerminalLedgerWrite)
	if got := trace.Failure(); got != NotObserved {
		t.Fatalf("unbound request recorded %s", got)
	}
	child, cancel := context.WithCancel(Bind(ctx, &trace))
	defer cancel()
	Record(child, Phase(99))
	if got := trace.Failure(); got != NotObserved {
		t.Fatalf("invalid category recorded %s", got)
	}
	Record(child, TerminalOwnerRead)
	Record(child, TerminalLedgerWrite)
	if got := trace.Failure(); got != TerminalOwnerRead || got.String() != "terminal_owner_read" {
		t.Fatalf("first fixed category not retained: %s", got)
	}
}

func TestLedgerTraceRejectsUnknownAndRetainsFirstFact(t *testing.T) {
	ctx := context.Background()
	want := LedgerFailure{Stage: LedgerCommit, Class: LedgerUncertain, ContextDone: true}
	RecordLedgerFailure(ctx, want)
	var trace Trace
	bound := Bind(ctx, &trace)
	RecordLedgerFailure(bound, LedgerFailure{Stage: "invalid", Class: LedgerUncertain})
	RecordLedgerFailure(bound, LedgerFailure{Stage: LedgerCommit, Class: "invalid"})
	if got, ok := trace.LedgerFailure(); ok || got != (LedgerFailure{}) {
		t.Fatalf("invalid stage or class was recorded: %+v", got)
	}
	RecordLedgerFailure(bound, want)
	RecordLedgerFailure(bound, LedgerFailure{Stage: LedgerWrite, Class: LedgerOther})
	if got, ok := trace.LedgerFailure(); !ok || got != want {
		t.Fatalf("first ledger failure not retained: %+v", got)
	}
}
