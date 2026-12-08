//go:build linux

package writeranchor

import "testing"

func TestRetirementSpendRejectsReplayAcrossReopenAndGenerationChange(t *testing.T) {
	path, binding, first, original := fixture(t)
	in := RetirementSpend{ExpectedHead: first, Allocation: repeated("1"), Incarnation: repeated("2"), Generation: repeated("3")}
	next, err := original.SpendRetirement(t.Context(), binding, in)
	if err != nil || next.Epoch != first.Epoch+1 {
		t.Fatalf("initial spend: %+v %v", next, err)
	}
	reopened, err := Open(t.Context(), path, binding, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got, err := reopened.SpendRetirement(t.Context(), binding, in); err == nil || got != (Head{}) {
		t.Fatalf("restored caller replayed spend: %+v %v", got, err)
	}
	in.ExpectedHead = next
	in.Generation = repeated("4")
	if got, err := reopened.SpendRetirement(t.Context(), binding, in); err == nil || got != (Head{}) {
		t.Fatalf("new owner reopened same allocation: %+v %v", got, err)
	}
	in.Allocation = repeated("5")
	in.Incarnation = repeated("6")
	if got, err := reopened.SpendRetirement(t.Context(), binding, in); err != nil || got.Epoch != next.Epoch+1 {
		t.Fatalf("fresh allocation could not spend: %+v %v", got, err)
	}
}
