package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDedicatedBootstrapPreflightEntrypoint(t *testing.T) {
	const hook = "https://runners.example.invalid/webhook"
	for _, mode := range []string{"ready", "wrong owner", "count unknown", "app excess privilege", "app extra event", "multiple installs", "paginated", "wrong app", "wrong installation", "wrong account", "all repos", "suspended", "unknown suspension", "install excess privilege", "install extra event", "wrong target type", "wrong target id", "hook missing"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fake.jwt.test" {
					t.Error("unexpected method or credential")
					w.WriteHeader(400)
					return
				}
				p := map[string]string{"administration": "write", "metadata": "read", "actions": "read"}
				events := []string{"workflow_job"}
				switch r.URL.Path {
				case "/app":
					v := map[string]any{"id": 42, "owner": map[string]int{"id": 55}, "events": events, "installations_count": 1, "permissions": p}
					switch mode {
					case "wrong owner":
						v["owner"] = map[string]int{"id": 56}
					case "count unknown":
						delete(v, "installations_count")
					case "app excess privilege":
						p["contents"] = "write"
					case "app extra event":
						v["events"] = []string{"workflow_job", "push"}
					}
					json.NewEncoder(w).Encode(v)
				case "/app/installations":
					if r.URL.RawQuery != "per_page=2" {
						t.Error("wrong bounded list query")
					}
					v := map[string]any{"id": 77, "app_id": 42, "account": map[string]any{"id": 99, "type": "Organization"}, "target_type": "Organization", "target_id": 99, "repository_selection": "selected", "suspended_at": nil, "permissions": p, "events": events}
					installs := []any{v}
					switch mode {
					case "multiple installs":
						installs = append(installs, v)
					case "paginated":
						w.Header().Set("Link", "<https://untrusted.example.invalid/>; rel=\"next\"")
					case "wrong app":
						v["app_id"] = 43
					case "wrong installation":
						v["id"] = 78
					case "wrong account":
						v["account"] = map[string]any{"id": 100, "type": "Organization"}
					case "all repos":
						v["repository_selection"] = "all"
					case "suspended":
						v["suspended_at"] = "2026-01-01T00:00:00Z"
					case "unknown suspension":
						delete(v, "suspended_at")
					case "install excess privilege":
						p["administration"] = "read"
					case "install extra event":
						v["events"] = []string{"workflow_job", "push"}
					case "wrong target id":
						v["target_id"] = 100
					case "wrong target type":
						v["target_type"] = "Enterprise"
					}
					json.NewEncoder(w).Encode(installs)
				case "/app/hook/config":
					if mode == "hook missing" {
						w.WriteHeader(404)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"url": hook, "content_type": "json", "insecure_ssl": "0"})
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			var out, errs bytes.Buffer
			n := run([]string{"-app-id", "42", "-webhook-url", hook, "-dedicated-app-owner-id", "55", "-dedicated-account-id", "99", "-installation-id", "77"}, strings.NewReader("fake.jwt.test"), &out, &errs, srv.URL, srv.Client().Transport)
			if mode == "ready" {
				var v verification
				if n != 0 || json.Unmarshal(out.Bytes(), &v) != nil || v.DedicatedScope == nil || *v.DedicatedScope != (dedicatedScope{55, 99, 77}) || v.GitHubDeliveryID != 0 || v.SecretVerified || v.RunnerExecutionVerified || calls.Load() != 3 {
					t.Fatal(n, out.String(), errs.String(), calls.Load())
				}
			} else if n != 1 || out.Len() != 0 || strings.Contains(errs.String(), "fake.jwt.test") {
				t.Fatal(n, out.String(), errs.String())
			}
		})
	}
}

func TestDedicatedBootstrapRequiresAllIDsBeforeAnyRequest(t *testing.T) {
	for _, opts := range [][]string{{"-dedicated-account-id", "0"}, {"-dedicated-app-owner-id", "55"}, {"-dedicated-account-id", "99", "-installation-id", "77"}, {"-dedicated-app-owner-id", "55", "-dedicated-account-id", "99", "-installation-id", "77", "-delivery-id", "0"}} {
		var out, errs bytes.Buffer
		args := append([]string{"-app-id", "42", "-webhook-url", "https://runner.example.invalid/webhook"}, opts...)
		n := run(args, strings.NewReader("fake.jwt.test"), &out, &errs, "not-an-api-url", nil)
		if n != 2 || out.Len() != 0 {
			t.Fatal(n, args, out.String(), errs.String())
		}
	}
}
