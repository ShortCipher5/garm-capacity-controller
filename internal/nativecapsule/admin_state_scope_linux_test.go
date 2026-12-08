//go:build linux

package nativecapsule

import (
	"bytes"
	"errors"
	"net/http"
	"testing"
)

func TestRunningRoundTripDeniedScopeDoesNotReadStateBody(t *testing.T) {
	raw := bytes.NewReader([]byte(capsuleStartStateBody))
	req, err := http.NewRequest(http.MethodPut, "http://native.invalid/1.0/instances/runner-1/state", raw)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if !capsuleAdminRequestAllowed(req) {
		t.Fatal("fixture did not reach the scope veto")
	}
	var unscoped Running
	if _, err = unscoped.RoundTrip(req); !errors.Is(err, ErrCapsule) {
		t.Fatalf("unexpected unscoped transport result: %v", err)
	}
	if raw.Len() != len(capsuleStartStateBody) {
		t.Fatal("scope-denied transport read the request body")
	}
}
