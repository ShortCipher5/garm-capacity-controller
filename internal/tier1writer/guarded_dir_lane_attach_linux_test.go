//go:build linux

package tier1writer

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestServeDirLaneAttachRefusesUnpinnedAndMalformed pins the runtime
// replenishment route's authorization boundary: only config-pinned
// provisioner identities reach validation, and malformed or undeployed
// requests fail closed before any store access. The positive enrollment and
// supersede path runs in the provisioner-level production regression and the
// installed vertical harness.
func TestServeDirLaneAttachRefusesUnpinnedAndMalformed(t *testing.T) {
	pinned := strings.Repeat("a", 64)
	srv := &Server{dirLaneProvisioners: map[string]struct{}{pinned: {}}}
	validBody := `{"operation_id":"op","generation":1,"request_key":"k","route":{"allocation":{"request_key":"k"}}}`

	cases := []struct {
		name    string
		peer    string
		body    string
		wantErr string
	}{
		{name: "unpinned peer", peer: strings.Repeat("f", 64), body: validBody, wantErr: "dir_held"},
		{name: "malformed json", peer: pinned, body: `{`, wantErr: "dir_held"},
		{name: "unknown field", peer: pinned, body: `{"operation_id":"op","generation":1,"request_key":"k","route":{"allocation":{"request_key":"k"}},"extra":true}`, wantErr: "dir_held"},
		{name: "empty request key", peer: pinned, body: `{"operation_id":"op","generation":1,"request_key":"","route":{"allocation":{}}}`, wantErr: "dir_held"},
		{name: "key mismatch", peer: pinned, body: `{"operation_id":"op","generation":1,"request_key":"k","route":{"allocation":{"request_key":"other"}}}`, wantErr: "dir_held"},
		{name: "undeployed route", peer: pinned, body: validBody, wantErr: "dir_held"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, RouteGuardedDirLaneAttach, strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			srv.serveDirLaneAttach(rec, req, tc.peer)
			res := rec.Result()
			defer res.Body.Close()
			if res.StatusCode != http.StatusConflict {
				t.Fatalf("status = %d, want 409", res.StatusCode)
			}
			raw, _ := io.ReadAll(res.Body)
			if !strings.Contains(string(raw), tc.wantErr) {
				t.Fatalf("body = %q, want %q", raw, tc.wantErr)
			}
		})
	}
}

func TestValidProvisionerPin(t *testing.T) {
	if !validProvisionerPin(strings.Repeat("a", 64)) {
		t.Fatal("lowercase hex pin rejected")
	}
	if validProvisionerPin(strings.Repeat("A", 64)) {
		t.Fatal("uppercase pin accepted")
	}
	if validProvisionerPin(strings.Repeat("g", 64)) {
		t.Fatal("non-hex pin accepted")
	}
	if validProvisionerPin(strings.Repeat("a", 63)) {
		t.Fatal("short pin accepted")
	}
}
