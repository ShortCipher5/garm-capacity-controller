package gateway

import (
	"context"
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

type evidenceWithoutOriginFixture struct{ *backendFixture }

func (f evidenceWithoutOriginFixture) ObserveInstanceIdentity(context.Context, incusapi.IdentityExpectation) (incusapi.VerifiedInstanceIdentity, error) {
	return incusapi.VerifiedInstanceIdentity{}, ErrUnavailable
}

func (f evidenceWithoutOriginFixture) CaptureTerminalOperation(context.Context, incusapi.VerifiedInstanceIdentity, string, incusapi.RecoveryOperationKind) (incusapi.TerminalOperationObservation, error) {
	return incusapi.TerminalOperationObservation{}, ErrUnavailable
}

func TestStockReplayCannotAdoptMatchingNameWithoutOriginalEvidence(t *testing.T) {
	f, store, backend, _ := facadeFixture(t)
	issueFacadeStockGrant(t, f, stockAuthority())
	input := bootstrap("runner-a", "pool-a")
	if _, err := f.CreateStockProvider(t.Context(), input, stockAuthority()); err != nil {
		t.Fatal("initial dispatch:", err)
	}
	f.hosts["host-a"] = evidenceWithoutOriginFixture{backend}
	// The mutable matching name, tags and resource size are still present.
	// None establishes that this is the recorded original guest.
	for i := 0; i < 2; i++ {
		if _, err := f.CreateStockProvider(t.Context(), input, stockAuthority()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("unverified confirmed replay: %v", err)
		}
	}
	snap, err := store.Snapshot(t.Context())
	if err != nil || snap.Allocated.Global.Runners != 1 || backend.calls.Load() != 1 {
		t.Fatalf("replay freed the charge or dispatched again: %v", err)
	}
}

func TestStockCreateWithoutRequiredOriginalEvidenceStaysUnconfirmed(t *testing.T) {
	f, store, backend, _ := facadeFixture(t)
	f.hosts["host-a"] = evidenceWithoutOriginFixture{backend}
	issueFacadeStockGrant(t, f, stockAuthority())
	input := bootstrap("runner-a", "pool-a")
	for i := 0; i < 2; i++ {
		if _, err := f.CreateStockProvider(t.Context(), input, stockAuthority()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("unverified create: %v", err)
		}
	}
	snap, err := store.Snapshot(t.Context())
	if err != nil || snap.Allocated.Global.Runners != 1 || backend.calls.Load() != 1 {
		t.Fatalf("unverified create freed the charge or dispatched again: %v", err)
	}
	state, err := store.LookupDispatch(t.Context(), key("controller-a", "pool-a", "runner-a"))
	if err != nil || state.State == "confirmed" {
		t.Fatalf("unverified dispatch was confirmed: %v", err)
	}
}
