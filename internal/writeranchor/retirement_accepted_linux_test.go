//go:build linux

package writeranchor

import "testing"

func TestRetirementAcceptedRequiresExactSpendAndIsOneShot(t *testing.T) {
	path, binding, genesis, s := fixture(t)
	ctx := t.Context()
	spend := RetirementSpend{ExpectedHead: genesis, Allocation: repeated("1"), Incarnation: repeated("2"), Generation: repeated("3")}
	receipt := RetirementAccepted{ClaimID: repeated("4"), OperationID: "native-operation-id", RecordSHA256: repeated("5")}
	if _, err := s.RecordRetirementAccepted(ctx, binding, spend, genesis, genesis, receipt); err == nil {
		t.Fatal("accepted observation without a committed spend")
	}
	spent, err := s.SpendRetirement(ctx, binding, spend)
	if err != nil {
		t.Fatal(err)
	}
	different := spend
	different.Generation = repeated("6")
	if _, err := s.RecordRetirementAccepted(ctx, binding, different, spent, spent, receipt); err == nil {
		t.Fatal("accepted observation under a different generation")
	}
	other := RetirementSpend{ExpectedHead: spent, Allocation: repeated("7"), Incarnation: repeated("8"), Generation: spend.Generation}
	pinned, err := s.SpendRetirement(ctx, binding, other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordRetirementAccepted(ctx, binding, spend, spent, spent, receipt); err == nil {
		t.Fatal("accepted observation from a stale head")
	}
	next, err := s.RecordRetirementAccepted(ctx, binding, spend, spent, pinned, receipt)
	if err != nil || next.Epoch != pinned.Epoch+1 {
		t.Fatalf("acceptance not committed: %+v %v", next, err)
	}
	reopened, err := Open(ctx, path, binding, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	receipt.OperationID = "different-operation-id"
	if _, err := reopened.RecordRetirementAccepted(ctx, binding, spend, spent, next, receipt); err == nil {
		t.Fatal("replaced previously committed acceptance")
	}
	got, err := reopened.Published(ctx)
	if err != nil || got != next {
		t.Fatalf("rejected mutation changed the head: %+v %v", got, err)
	}
}
