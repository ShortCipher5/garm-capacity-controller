//go:build linux

package nativeapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func stoppedFixture(t *testing.T) (Prepared, map[string]any) {
	t.Helper()
	p, a := fixturePolicy(t)
	prepared, e := p.Compile(a, "data")
	if e != nil {
		t.Fatal(e)
	}
	var b map[string]any
	json.Unmarshal(prepared.Body(), &b)
	config := b["config"].(map[string]any)
	config["volatile.base_image"] = a.Fingerprint
	config["volatile.uuid"] = "12345678-1234-1234-1234-123456789abc"
	return prepared, map[string]any{"name": a.Name, "type": "container", "status": "Stopped", "status_code": 102, "profiles": []string{}, "config": config, "expanded_config": config, "devices": b["devices"], "expanded_devices": b["devices"]}
}
func encodeStopped(m map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"type": "sync", "status_code": 200, "metadata": m})
	return b
}
func TestStoppedInstanceMatchesClosedPayload(t *testing.T) {
	p, m := stoppedFixture(t)
	id, e := parseStopped(encodeStopped(m), p)
	if e != nil || id != "12345678-1234-1234-1234-123456789abc" {
		t.Fatal(id, e)
	}
	mutations := []func(map[string]any){func(m map[string]any) { m["status"] = "Running" }, func(m map[string]any) { m["status_code"] = 103 }, func(m map[string]any) { m["name"] = "other" }, func(m map[string]any) { m["type"] = "virtual-machine" }, func(m map[string]any) { m["profiles"] = []string{"default"} }, func(m map[string]any) { m["config"].(map[string]any)["raw.lxc"] = "bad" }, func(m map[string]any) { m["config"].(map[string]any)["limits.memory"] = "none" }, func(m map[string]any) { m["config"].(map[string]any)["volatile.uuid"] = "" }, func(m map[string]any) {
		m["devices"].(map[string]any)["host"] = map[string]any{"type": "disk", "source": "/"}
	}, func(m map[string]any) { m["expanded_config"] = map[string]string{} }}
	for i, mutate := range mutations {
		p, m := stoppedFixture(t)
		mutate(m)
		if _, e := parseStopped(encodeStopped(m), p); e == nil {
			t.Fatal("accepted", i)
		}
	}
}
func TestQuotaZeroProofAndNoNativeStateRefused(t *testing.T) {
	if (StoppedQuota{}).Valid() {
		t.Fatal("zero")
	}
	var c *Client
	if _, e := c.VerifyStoppedQuota(t.Context(), Prepared{}, nil); e == nil {
		t.Fatal("nil native")
	}
}

func TestLegacyInstanceAndVersionedHeldGeneration(t *testing.T) {
	const generation = "44444444-4444-4444-8444-444444444444"
	const drifted = "55555555-5555-4555-8555-555555555555"
	for _, tc := range []struct {
		name, before, after, want string
	}{
		{"missing", "", "", ""},
		{"malformed", "not-a-uuid", "not-a-uuid", ""},
		{"nil_uuid", "00000000-0000-0000-0000-000000000000", "00000000-0000-0000-0000-000000000000", ""},
		{"late", "", generation, ""},
		{"lost", generation, "", ""},
		{"drifted", generation, drifted, ""},
		{"stable", generation, generation, generation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var markers []string
			for _, rawMarker := range []string{tc.before, tc.after} {
				p, m := stoppedFixture(t)
				// The fixture's config and expanded_config share the same map.
				if rawMarker != "" {
					m["config"].(map[string]any)["volatile.uuid.generation"] = rawMarker
				}
				for _, running := range []bool{false, true} {
					if running {
						m["status"], m["status_code"] = "Running", 103
					}
					raw := encodeStopped(m)
					const wantID = "12345678-1234-1234-1234-123456789abc"
					id, e := parseInstance(raw, p, running)
					if e != nil || id != wantID {
						t.Fatal("legacy UUID observation refused", id, e)
					}
					if !running {
						continue
					}
					id, marker, e := parseInstanceFields(raw, p, true)
					if e != nil || id != wantID {
						t.Fatal("running instance refused before generation join", id, e)
					}
					markers = append(markers, marker)
				}
			}
			if got := heldGuestGeneration(markers[0], markers[1]); got != tc.want {
				t.Fatalf("held generation = %q, want %q", got, tc.want)
			}
		})
	}
}

// Confirmed absence is exact: only a not-found answer from the private domain
// allows the CREATE submit that follows. A pre-existing instance - including a
// same-name replacement planted before the first read - refuses before any
// mutation, and absence is never inferred from a listing or an error.
func TestConfirmedAbsenceRequiresExactNotFound(t *testing.T) {
	for _, mode := range []string{"absent", "replacement", "listing", "server-error"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/1.0/instances/runner-a" {
					t.Error("unexpected read", r.Method, r.URL.Path)
				}
				switch mode {
				case "absent":
					w.WriteHeader(http.StatusNotFound)
				case "replacement":
					// A same-name instance already occupies the name.
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"type":"sync","status_code":200,"metadata":{"name":"runner-a"}}`))
				case "listing":
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"type":"sync","status_code":200,"metadata":[]}`))
				case "server-error":
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			defer server.Close()
			client := server.Client()
			client.Transport = journalRewrite{server.URL, client.Transport}
			c := &Client{http: client}
			err := c.readAbsent(t.Context(), "/1.0/instances/runner-a")
			if mode == "absent" && err != nil {
				t.Fatal("exact absence refused", err)
			}
			if mode != "absent" && err == nil {
				t.Fatal("pre-existing or unreadable instance accepted as absent")
			}
		})
	}
	var nilClient *Client
	if err := nilClient.readAbsent(t.Context(), "/1.0/instances/runner-a"); err == nil {
		t.Fatal("nil client read absence")
	}
}

// The running storage recheck refuses fabricated or mismatched inputs before
// any read; the live equality flow is covered at the disposable lane.
func TestRunningStorageRecheckRefusesFabricatedInputs(t *testing.T) {
	var c *Client
	if err := c.VerifyRunningStorage(t.Context(), Prepared{}, nil, StoppedQuota{}, GuestIncarnation{}); err == nil {
		t.Fatal("nil client rechecked storage")
	}
	if err := (&Client{}).VerifyRunningStorage(t.Context(), Prepared{}, nil, StoppedQuota{}, GuestIncarnation{}); err == nil {
		t.Fatal("unbound client rechecked storage")
	}
	if (StoppedQuota{}).Valid() {
		t.Fatal("zero quota promoted")
	}
}
