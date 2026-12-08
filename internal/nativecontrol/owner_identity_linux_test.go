//go:build linux

package nativecontrol

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// The versioned identity receipt is minted only from the held in-memory chain.
// An incomplete chain is unavailable, never a partial or reconstructed receipt.
func TestIdentityReceiptRefusedWithoutHeldChain(t *testing.T) {
	permit := strings.Repeat("a", 32)
	startClaim := strings.Repeat("b", 64)
	execution := &ownerExecution{}
	execution.create = &ownerStep{claim: admission.NativeOperationClaim{ID: strings.Repeat("c", 64)}}
	execution.create.current.Outcome = "succeeded"
	execution.create.current.OperationID = "11111111-1111-4111-8111-111111111111"
	execution.create.current.ResourceID = "33333333-3333-4333-8333-333333333333"
	execution.start = &ownerStep{claim: admission.NativeOperationClaim{ID: startClaim}}
	execution.start.current.Outcome = "succeeded"
	execution.start.current.OperationID = "22222222-2222-4222-8222-222222222222"
	execution.start.current.ResourceID = "33333333-3333-4333-8333-333333333333"
	owner := &executionOwner{permits: map[string]*ownerExecution{permit: execution}, steps: map[string]*ownerExecution{startClaim: execution}}
	serve := func(path string) int {
		recorder := httptest.NewRecorder()
		owner.serve(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		return recorder.Code
	}
	// No bracketed stopped quota and no kernel-held incarnation: refuse.
	if code := serve("/v1/native/identities/" + startClaim); code != 409 {
		t.Fatal("identity minted without held quota and incarnation", code)
	}
	// An unfinished START never produces a receipt.
	execution.start.current.Outcome = "accepted"
	if code := serve("/v1/native/identities/" + startClaim); code != 409 {
		t.Fatal("identity minted before START succeeded", code)
	}
	execution.start.current.Outcome = "succeeded"
	// The CREATE claim is not a START claim; unknown claims are not found.
	if code := serve("/v1/native/identities/" + execution.create.claim.ID); code != 404 {
		t.Fatal("create claim served an identity receipt", code)
	}
	if code := serve("/v1/native/identities/" + strings.Repeat("9", 64)); code != 404 {
		t.Fatal("unknown claim served an identity receipt", code)
	}
}
