package adminview

import "testing"

func TestFleetCommissioningOrigin(t *testing.T) {
	for _, origin := range []string{"", "https://127.0.0.1:9443", "https://[::1]:9443/", "https://operator.invalid"} {
		h := &Handler{}
		if err := h.SetFleetConsole(origin); err != nil || h.fleetConsole == nil || h.fleetPolicyGeneration != 0 {
			t.Fatalf("read-only fleet capability failed for %q: %v", origin, err)
		}
	}
	for _, origin := range []string{"http://127.0.0.1:9443", "/relative", "https://user@localhost", "https://localhost/path", "https://localhost?token=a", "https://localhost?", "https://localhost#fragment", "https://localhost:0", "https://localhost:65536", "javascript:alert(1)"} {
		h := &Handler{}
		if h.SetFleetConsole(origin) == nil || h.fleetConsole != nil {
			t.Fatalf("accepted %q", origin)
		}
	}
}
