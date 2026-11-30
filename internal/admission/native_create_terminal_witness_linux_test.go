//go:build linux

package admission

import (
	"context"
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestNativeCreateTerminalWitnessRequiresExactCommittedOriginalReads(t *testing.T) {
	f, policy, data := protectedNativeFixture(t, "terminal-witness")
	s, ctx := f.store, context.Background()
	plan, host := nativeStepPlan(t, f, "terminal-witness")
	_, err := s.ExecuteStockProviderDispatch(ctx, plan, host, stockAuthority(), stockDigest(), func(ctx context.Context, permit DispatchPermit) (DispatchReceipt, error) {
		envelope, digest := protectedEnvelope(t, f, permit, policy, data)
		parent, err := s.ConsumeNativeExecution(ctx, f.owner, permit.ID(), digest)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := s.ClaimNativeCreate(ctx, f.owner, permit.ID(), digest, parent.ClaimID)
		if err != nil {
			t.Fatal(err)
		}
		original, err := nativeidentity.Observe(ctx, f.evidenceConfig)
		if err != nil {
			t.Fatal(err)
		}
		accepted := nativeStepReceipt(t, f, claim, envelope, "accepted", nativeCreateOp, "")
		pair := func(o nativeidentity.OperationObservation) (NativeCreateTerminalWitness, error) {
			return s.ObserveNativeCreateTerminalWitness(ctx, claim.ID, claim.RequestDigest, accepted.OwnerServerLeaf(), accepted.Record(), original, accepted, o)
		}
		terminal := nativeStepReceipt(t, f, claim, envelope, "succeeded", nativeCreateOp, nativeResource)
		if _, err := pair(terminal); err == nil {
			t.Fatal("uncommitted original-owner reads were treated as corroborated")
		}
		if err := s.RecordNativeOperation(ctx, accepted); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordNativeOperation(ctx, terminal); err != nil {
			t.Fatal(err)
		}
		w, err := pair(terminal)
		if err != nil {
			t.Fatal(err)
		}
		_, request, payload, _, valid := w.JournalBinding()
		if !valid || request != claim.ID || payload != claim.RequestDigest {
			t.Fatal("witness not bound to exact claim")
		}
		freshSame := nativeStepReceipt(t, f, claim, envelope, "succeeded", nativeCreateOp, nativeResource)
		second, err := pair(freshSame)
		if err != nil || second != w {
			t.Fatal("fresh same proof did not reproduce immutable witness")
		}
		for _, obs := range []nativeidentity.OperationObservation{
			{},
			accepted,
			nativeStepReceipt(t, f, claim, envelope, "succeeded", nativeStartOp, nativeResource),
			nativeStepReceipt(t, f, claim, envelope, "succeeded", nativeCreateOp, nativeStartOp),
			nativeStepReceipt(t, f, claim, envelope, "failed", nativeCreateOp, ""),
		} {
			if _, err := pair(obs); err == nil {
				t.Fatal("missing, nonterminal, failed, or conflicting operation was corroborated")
			}
		}
		return DispatchReceipt{}, errors.New("fixture intentionally has no downstream start")
	})
	if err == nil {
		t.Fatal("witness incorrectly completed overall dispatch")
	}
}
