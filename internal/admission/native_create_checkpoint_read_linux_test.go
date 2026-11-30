//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestCheckNativeCreateCheckpointRequiresCentralClaimAndOriginalAcceptance(t *testing.T) {
	f, policy, data := protectedNativeFixture(t, "checkpoint-readback")
	s, ctx := f.store, context.Background()
	plan, host := nativeStepPlan(t, f, "checkpoint-readback")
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
		r := accepted.Record()
		owner := accepted.OwnerServerLeaf()
		if err := s.CheckNativeCreateCheckpoint(ctx, claim.ID, claim.RequestDigest, owner, r, original, accepted); err != nil {
			t.Fatalf("matching checkpoint did not correlate: %v", err)
		}
		mismatched := r
		mismatched.OperationID = nativeStartOp
		if err := s.CheckNativeCreateCheckpoint(ctx, claim.ID, claim.RequestDigest, owner, mismatched, original, accepted); err == nil {
			t.Fatal("changed native UUID correlated")
		}
		if err := s.CheckNativeCreateCheckpoint(ctx, claim.ID, strings.Repeat("f", 64), owner, r, original, accepted); err == nil {
			t.Fatal("copied checkpoint with another body digest correlated")
		}
		if err := s.CheckNativeCreateCheckpoint(ctx, claim.ID, claim.RequestDigest, owner, r, nativeidentity.Observation{}, accepted); err == nil {
			t.Fatal("missing original daemon identity correlated")
		}
		if err := s.CheckNativeCreateCheckpoint(ctx, claim.ID, claim.RequestDigest, owner, r, original, nativeidentity.OperationObservation{}); err == nil {
			t.Fatal("missing original accepted operation correlated")
		}
		if err := s.readTransaction(ctx, func(tx *sql.Tx) error {
			var count int
			if err := tx.QueryRow("SELECT count(*) FROM native_operation_receipts WHERE claim_id=?", claim.ID).Scan(&count); err != nil {
				return err
			}
			if count != 0 {
				return errors.New("diagnostic persisted an authoritative receipt")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return DispatchReceipt{}, errors.New("no native dispatch in fixture")
	})
	if err == nil {
		t.Fatal("fixture marked dispatch complete")
	}
}
