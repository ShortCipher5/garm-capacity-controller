//go:build linux

package nativeapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type dirPoolBirthTransport func(*http.Request) (*http.Response, error)

func (f dirPoolBirthTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFreshGuardedDirPoolRefusesAdoptionAndConsumesBeforeWrite(t *testing.T) {
	var root map[string]any
	if err := json.Unmarshal(rootFixture(t), &root); err != nil {
		t.Fatal(err)
	}
	m := root["metadata"].(map[string]any)
	m["auth_user_method"] = "unix"
	m["config"] = map[string]string{}
	env := m["environment"].(map[string]any)
	env["server_version"] = GuardedDirNativeVersion
	env["addresses"] = []string{}
	for _, mode := range []string{"fresh", "preexisting", "lost acknowledgement"} {
		t.Run(mode, func(t *testing.T) {
			intent, posts := false, 0
			spec := GuardedDirBirthSpec{Pool: "guarded", Source: "/fixture/guarded", LXCVersion: "7.0.1", Verify: func(context.Context) error { return nil }}
			client := dirPoolBirthTransport(func(r *http.Request) (*http.Response, error) {
				body := any([]string{})
				code := http.StatusOK
				headers := http.Header{}
				if r.Method == http.MethodPost {
					posts++
					if !intent || r.URL.Path != "/1.0/storage-pools" {
						t.Fatal("dispatched without a durable pool intent")
					}
					if mode == "lost acknowledgement" {
						return nil, errors.New("fixture lost response")
					}
					code = http.StatusCreated
					headers.Set("Location", "/1.0/storage-pools/guarded")
				} else if r.URL.Path == "/1.0/storage-pools" && (posts != 0 || mode == "preexisting") {
					body = []string{"/1.0/storage-pools/guarded"}
				} else if r.URL.Path == "/1.0/storage-pools/guarded" {
					body = map[string]any{"name": "guarded", "driver": "dir", "status": "Created", "config": map[string]string{"source": spec.Source}}
				}
				data := any(map[string]any{"type": "sync", "status_code": 200, "metadata": body})
				if r.URL.Path == "/1.0" {
					data = root
				}
				raw, _ := json.Marshal(data)
				return &http.Response{StatusCode: code, Header: headers, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
			})
			_, err := birthGuardedDirPool(t.Context(), client, strings.Repeat("a", 64), func(string) error {
				if intent {
					return ErrNative
				}
				intent = true
				return nil
			}, spec)
			if (err == nil) != (mode == "fresh") || (posts == 1) != (mode != "preexisting") || intent != (mode != "preexisting") {
				t.Fatalf("unclosed pool birth: posts=%d intent=%v error=%v", posts, intent, err)
			}
		})
	}
}
