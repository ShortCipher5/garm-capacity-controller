package incussetup

import (
	"strings"
	"testing"
)

func TestIncusPreflightReasonIsBoundToReadOnlyObservation(t *testing.T) {
	no := false
	r := Report{Nonce: strings.Repeat("a", 64), Outcome: "observed", State: "missing", Version: "6.0.4", Eligible: &no}
	for _, reason := range []string{"", "clean_candidate"} {
		r.IncusPreflightReason = reason
		if !r.valid("inspect", r.Nonce) || !r.Mutable() {
			t.Fatalf("valid inspection refused: %q", reason)
		}
	}
	for _, reason := range []string{"retained_or_partial", "configured_preserve", "unbounded package stderr"} {
		r.IncusPreflightReason = reason
		if r.valid("inspect", r.Nonce) {
			t.Fatalf("cross-state or unknown reason accepted: %q", reason)
		}
	}
	r.State, r.IncusPreflightReason = "manual_review", "retained_or_partial"
	if !r.valid("inspect", r.Nonce) || r.Mutable() {
		t.Fatal("partial inventory should diagnose without authorizing setup")
	}
	r.State, r.Outcome, r.IncusPreflightReason = "missing", "changed", "clean_candidate"
	if r.valid("apply", r.Nonce) {
		t.Fatal("apply returned the inspection-only field")
	}
	r.IncusPreflightReason = ""
	if !r.valid("apply", r.Nonce) {
		t.Fatal("ordinary apply result was changed")
	}
	for _, raw := range []string{
		`{"incus_preflight_reason":"clean_candidate","incus_preflight_reason":"retained_or_partial"}`,
		`{"INCUS_PREFLIGHT_REASON":"clean_candidate"}`,
		`{"incus_preflight_reason":null}`,
		`{"incus_preflight_reason":""}`,
	} {
		if exactBridgeInspectionIdentityKeys([]byte(raw)) {
			t.Fatalf("accepted ambiguous optional field: %s", raw)
		}
	}
	if !exactBridgeInspectionIdentityKeys([]byte(`{"incus_preflight_reason":"clean_candidate"}`)) {
		t.Fatal("correct field refused")
	}
}
