//go:build linux

package incusownerjournal

import (
	"context"
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestTerminalWitnessCompareAndSetNeverSettles(t *testing.T) {
	ctx := context.Background()
	path, scope, j := newJournal(t)
	if err := j.RecordTerminalWitness(ctx, admission.NativeCreateTerminalWitness{}); !errors.Is(err, ErrDenied) {
		t.Fatal("zero witness accepted")
	}
	in := Intent{Epoch: 1, Request: hexID("b"), PayloadDigest: hexID("c")}
	evidence := hexID("d")
	if err := j.Accept(ctx, in); err != nil {
		t.Fatal(err)
	}
	requireDenied(t, j.recordTerminalWitness(ctx, scope, in.Request, in.PayloadDigest, evidence))
	if err := j.ClaimDispatch(ctx, in); err != nil {
		t.Fatal(err)
	}
	requireDenied(t, j.recordTerminalWitness(ctx, hexID("f"), in.Request, in.PayloadDigest, evidence))
	requireDenied(t, j.recordTerminalWitness(ctx, scope, in.Request, hexID("f"), evidence))
	if err := j.recordTerminalWitness(ctx, scope, in.Request, in.PayloadDigest, evidence); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path, scope, j.Lineage())
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err := reopened.recordTerminalWitness(ctx, scope, in.Request, in.PayloadDigest, evidence); err != nil {
		t.Fatalf("exact witness was not idempotent after reopen: %v", err)
	}
	requireDenied(t, reopened.recordTerminalWitness(ctx, scope, in.Request, in.PayloadDigest, hexID("f")))
	s, err := reopened.State(ctx)
	if err != nil || s.DispatchUnresolved != 1 {
		t.Fatalf("witness settled unproven incarnation: %+v %v", s, err)
	}
	requireDenied(t, reopened.Accept(ctx, Intent{Epoch: 1, Request: hexID("e"), PayloadDigest: in.PayloadDigest}))
}
