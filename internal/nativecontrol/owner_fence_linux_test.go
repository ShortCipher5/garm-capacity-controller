//go:build linux

package nativecontrol

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestWithManagedSurfaceFinalFenceFailureLatchesAndRefusesConfirmation(t *testing.T) {
	verifyCalls := 0
	opCalls := 0
	owner := &executionOwner{
		fenceState: ownerFenceState{
			surfaceVerify: func(context.Context) error {
				verifyCalls++
				if verifyCalls == 1 {
					return nil // pre-operation check passes
				}
				return errors.New("socket peer or Incus daemon drifted post-operation")
			},
		},
	}

	// Operation fn() succeeds, but post-operation fence check fails.
	err := owner.withManagedSurface(context.Background(), func() error {
		opCalls++
		return nil
	})
	if !errors.Is(err, ErrControl) {
		t.Fatalf("expected ErrControl on post-operation fence failure, got %v", err)
	}
	if opCalls != 1 || verifyCalls != 2 {
		t.Fatalf("expected 1 op call and 2 verify calls (pre+post), got op=%d verify=%d", opCalls, verifyCalls)
	}
	if !owner.isFenced() {
		t.Fatal("expected post-operation fence failure to permanently latch owner fence")
	}

	// Subsequent mutation attempts must fail closed BEFORE running fn() — never retry blindly.
	if err := owner.withManagedSurface(context.Background(), func() error {
		opCalls++
		return nil
	}); !errors.Is(err, ErrControl) {
		t.Fatalf("expected fenced owner to refuse subsequent operation, got %v", err)
	}
	if opCalls != 1 {
		t.Fatalf("fenced owner re-executed operation callback: opCalls=%d", opCalls)
	}
}

func TestWithManagedSurfacePostCheckRejectsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	verifyCalls := 0
	owner := &executionOwner{
		fenceState: ownerFenceState{
			surfaceVerify: func(c context.Context) error {
				verifyCalls++
				return c.Err()
			},
		},
	}
	err := owner.withManagedSurface(ctx, func() error {
		cancel() // context expires after mutation succeeded
		return nil
	})
	if !errors.Is(err, ErrControl) {
		t.Fatalf("expected ErrControl when context expires before post-operation check, got %v", err)
	}
	if owner.isFenced() {
		t.Fatal("context cancellation alone must not latch permanent boundary drift")
	}
	if verifyCalls != 1 {
		t.Fatalf("expected only pre-operation verify before canceled post-check, got %d", verifyCalls)
	}
}

func TestFinalFenceFailureBlocksTerminalConfirmationAndPreservesIdentifiersReadOnly(t *testing.T) {
	permit := strings.Repeat("a", 32)
	createClaim := strings.Repeat("b", 64)
	retireDeleteClaim := strings.Repeat("c", 64)
	createOpID := "11111111-1111-4111-8111-111111111111"
	deleteOpID := "22222222-2222-4222-8222-222222222222"
	resourceID := "33333333-3333-4333-8333-333333333333"

	verifyCalls := 0
	exec := &ownerExecution{
		create: &ownerStep{
			claim: admission.NativeOperationClaim{ID: createClaim, PermitID: permit, Step: admission.NativeCreateStopped},
			accepted: nativeidentity.OperationRecord{
				PermitID: permit, Step: admission.NativeCreateStopped, StepClaimID: createClaim,
				OperationID: createOpID, Outcome: "accepted",
			},
			current: nativeidentity.OperationRecord{
				PermitID: permit, Step: admission.NativeCreateStopped, StepClaimID: createClaim,
				OperationID: createOpID, Outcome: "accepted",
			},
		},
		retirement: &ownerRetirement{
			deleted: &ownerRetirementStep{
				claim: admission.NativeRetirementClaim{ID: retireDeleteClaim, PermitID: permit, Step: admission.NativeRetireDelete},
				accepted: nativeidentity.RetirementOperationRecord{
					PermitID: permit, ClaimID: retireDeleteClaim, Step: admission.NativeRetireDelete,
					OperationID: deleteOpID, ResourceID: resourceID, Outcome: "unknown",
				},
				current: nativeidentity.RetirementOperationRecord{
					PermitID: permit, ClaimID: retireDeleteClaim, Step: admission.NativeRetireDelete,
					OperationID: deleteOpID, ResourceID: resourceID, Outcome: "unknown",
				},
			},
		},
	}

	owner := &executionOwner{
		permits:         map[string]*ownerExecution{permit: exec},
		steps:           map[string]*ownerExecution{createClaim: exec},
		retirementSteps: map[string]*ownerExecution{retireDeleteClaim: exec},
		fenceState: ownerFenceState{
			surfaceVerify: func(context.Context) error {
				verifyCalls++
				if verifyCalls == 1 {
					return nil
				}
				return errors.New("boundary lost after observation")
			},
		},
	}

	// Trigger terminal observation on create step: pre-check passes, inner read
	// returns nil/error (api is nil -> ObserveOperation fails, or post-check fails),
	// and post-check fails -> owner latches fenced, step outcome becomes "unknown",
	// and terminal endpoint refuses 409 Conflict instead of publishing success.
	rec := httptest.NewRecorder()
	owner.serve(rec, httptest.NewRequest(http.MethodGet, "/v1/native/operations/"+createClaim+"/terminal", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on fenced terminal read, got %d (%s)", rec.Code, rec.Body.String())
	}
	if !owner.isFenced() {
		t.Fatal("expected owner to be fenced after post-operation verification failure")
	}
	if exec.create.current.Outcome != "unknown" {
		t.Fatalf("expected step outcome to stay unknown after fence failure, got %q", exec.create.current.Outcome)
	}
	if exec.create.current.OperationID != createOpID {
		t.Fatalf("expected original create operation ID %q preserved, got %q", createOpID, exec.create.current.OperationID)
	}

	// Read-only reconciliation via /v1/native/fenced-operations/<claim> still
	// exposes the preserved CREATE and DELETE operation IDs while keeping
	// Outcome="unknown", Fenced=true, MutationDenied=true, ReleaseAuthorized=false.
	for _, tc := range []struct {
		claimID string
		wantOp  string
		wantStp string
	}{
		{createClaim, createOpID, admission.NativeCreateStopped},
		{retireDeleteClaim, deleteOpID, admission.NativeRetireDelete},
	} {
		w := httptest.NewRecorder()
		if !owner.serveFencedOperation(w, httptest.NewRequest(http.MethodGet, "/v1/native/fenced-operations/"+tc.claimID, nil)) {
			t.Fatalf("serveFencedOperation did not handle %s", tc.claimID)
		}
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for read-only fenced operation %s, got %d", tc.claimID, w.Code)
		}
		var got fencedOperationRecord
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode fenced operation: %v", err)
		}
		if !got.Fenced || !got.MutationDenied || got.ReleaseAuthorized || got.Outcome != "unknown" ||
			got.OperationID != tc.wantOp || got.Step != tc.wantStp || got.StepClaimID != tc.claimID || got.PermitID != permit {
			t.Fatalf("unexpected preserved fenced operation record: %+v", got)
		}
	}
}
