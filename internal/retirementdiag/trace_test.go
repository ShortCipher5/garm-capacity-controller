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
