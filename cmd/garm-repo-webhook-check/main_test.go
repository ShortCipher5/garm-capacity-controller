package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebhookCheckEntrypoint(t *testing.T) {
	const jwt = "fixture.jwt.signature"
	const hook = "https://runners.example.invalid/webhook"
	for _, mode := range []string{"ready", "wrong_app", "missing_event", "wrong_url", "insecure", "missing_hook", "redirect", "huge"} {
		t.Run(mode, func(t *testing.T) {
			var trap, reads atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/trap" {
					trap.Add(1)
					t.Error("followed redirect")
					return
				}
				reads.Add(1)
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+jwt || r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
					t.Error("invalid request")
				}
				switch r.URL.Path {
				case "/app":
					id, event := int64(42), "workflow_job"
					if mode == "wrong_app" {
						id = 43
					}
					if mode == "missing_event" {
						event = "issues"
					}
					json.NewEncoder(w).Encode(map[string]any{"id": id, "events": []string{event}})
				case "/app/hook/config":
					u, tls := hook, "0"
					if mode == "wrong_url" {
						u += "/other"
					}
					if mode == "insecure" {
						tls = "1"
					}
					switch mode {
					case "missing_hook":
						w.WriteHeader(404)
						w.Write([]byte(jwt))
						return
					case "redirect":
						http.Redirect(w, r, "/trap", 302)
						return
					case "huge":
						w.Write([]byte(strings.Repeat("x", responseLimit+1)))
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"url": u, "content_type": "json", "insecure_ssl": tls})
				default:
					t.Error(r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			var out, stderr bytes.Buffer
			code := run([]string{"-app-id", "42", "-webhook-url", hook}, strings.NewReader(jwt+"\n"), &out, &stderr, srv.URL, srv.Client().Transport)
			if trap.Load() != 0 || strings.Contains(out.String()+stderr.String(), jwt) {
				t.Fatal("redirect or credential disclosure")
			}
			if mode == "ready" {
				var v verification
				if code != 0 || json.Unmarshal(out.Bytes(), &v) != nil || v.AppID != 42 || !v.EndpointMatches || !v.WorkflowJobSubscribed || v.SecretVerified || v.RunnerExecutionVerified || reads.Load() != 2 {
					t.Fatal(code, out.String(), stderr.String())
				}
			} else if code != 1 || out.Len() != 0 {
				t.Fatal(code, out.String(), stderr.String())
			}
		})
	}
}
func TestWebhookCheckBlocksBadInputBeforeNetwork(t *testing.T) {
	for _, u := range []string{"http://runner.example.invalid/webhook", "https://leak@runner.example.invalid/webhook", "https://runner.example.invalid/webhook?token=fake", "https://runner.example.invalid/webhook#fragment"} {
		var out, stderr bytes.Buffer
		if n := run([]string{"-app-id", "42", "-webhook-url", u}, strings.NewReader("fake.jwt.test"), &out, &stderr, "no-network", nil); n != 2 {
			t.Fatal(n)
		}
	}
	for _, jwt := range []string{"ghs_installation", "token with.newline.x", "a..b", strings.Repeat("x", 8193)} {
		var out, stderr bytes.Buffer
		if n := run([]string{"-app-id", "42", "-webhook-url", "https://runner.example.invalid/webhook"}, strings.NewReader(jwt), &out, &stderr, "no-network", nil); n != 2 {
			t.Fatal(n)
		}
	}
}

func TestWebhookCheckExactDelivery(t *testing.T) {
	const hook = "https://runners.example.invalid/webhook"
	for _, mode := range []string{"ok", "wrong-repository", "wrong-installation", "stale", "wrong-target", "job-failed"} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					t.Error("unexpected webhook write")
				}
				switch r.URL.Path {
				case "/app":
					json.NewEncoder(w).Encode(map[string]any{"id": 42, "events": []string{"workflow_job"}})
				case "/app/hook/config":
					json.NewEncoder(w).Encode(map[string]any{"url": hook, "content_type": "json", "insecure_ssl": "0"})
				case "/app/hook/deliveries/25":
					v := map[string]any{"id": 25, "repository_id": 77, "installation_id": 13, "event": "workflow_job", "url": hook, "status_code": 202, "delivered_at": time.Now().Add(-time.Minute), "request": map[string]string{"payload": "private"}}
					switch mode {
					case "wrong-repository":
						v["repository_id"] = 78
					case "wrong-installation":
						v["installation_id"] = 14
					case "wrong-target":
						v["url"] = hook + "/other"
					case "stale":
						v["delivered_at"] = time.Now().Add(-time.Hour)
					case "job-failed":
						v["status_code"] = 403
					}
					json.NewEncoder(w).Encode(v)
				default:
					t.Error(r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			var out, stderr bytes.Buffer
			n := run([]string{"-app-id", "42", "-webhook-url", hook, "-delivery-id", "25", "-repository-id", "77", "-installation-id", "13"}, strings.NewReader("fake.jwt.test"), &out, &stderr, srv.URL, srv.Client().Transport)
			if mode == "ok" {
				var v verification
				if n != 0 || json.Unmarshal(out.Bytes(), &v) != nil || v.GitHubDeliveryID != 25 || v.GitHubDeliveredAt == nil || v.SecretVerified || v.RunnerExecutionVerified || strings.Contains(out.String(), "private") {
					t.Fatal(n, out.String(), stderr.String())
				}
			} else if n != 1 || out.Len() != 0 {
				t.Fatal(n, out.String(), stderr.String())
			}
		})
	}
}
