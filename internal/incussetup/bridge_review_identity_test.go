package incussetup

import (
	"strings"
	"testing"
)

func TestBridgeReviewIdentityRemainsInspectionOnly(t *testing.T) {
	no := false
	nonce := strings.Repeat("a", 64)
	cert := strings.Repeat("b", 64)
	for _, tc := range []struct {
		name  string
		mode  string
		state string
		arch  string
		cert  string
		ok    bool
	}{
		{"fresh prerequisite", "inspect", "pristine_missing_dnsmasq", "amd64", cert, true},
		{"diagnosis only", "inspect", "pristine_missing_dnsmasq", "", "", true},
		{"missing arch", "inspect", "pristine_missing_dnsmasq", "", cert, false},
		{"missing cert", "inspect", "pristine_missing_dnsmasq", "amd64", "", false},
		{"invalid arch", "inspect", "pristine_missing_dnsmasq", "all", cert, false},
		{"unknown cert", "inspect", "pristine_missing_dnsmasq", "amd64", strings.Repeat("0", 64), false},
		{"no longer pristine", "inspect", "configured", "amd64", cert, false},
		{"apply result", "apply", "pristine_missing_dnsmasq", "amd64", cert, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Report{Nonce: nonce, Outcome: "observed", State: tc.state, Version: "6.0.4", Eligible: &no,
				Certificate: tc.cert, NativeArchitecture: tc.arch}
			if tc.mode == "apply" {
				r.Outcome = "changed"
			}
			if r.valid(tc.mode, nonce) != tc.ok || r.Mutable() {
				t.Fatalf("unexpected review boundary: %+v", r)
			}
		})
	}
}
