//go:build linux

package nativeapi

import "testing"

func TestProtectedStartupListenersEmpty(t *testing.T) {
	valid := `{"metadata":{"auth_user_method":"unix","environment":{"server_clustered":false,"addresses":[]},"config":{}}}`
	cases := []struct {
		name, raw string
		ok        bool
	}{
		{"defaults omitted from config", valid, true},
		{"explicit empty fields", `{"metadata":{"auth_user_method":"unix","environment":{"server_clustered":false,"addresses":[]},"config":{"core.https_address":"","cluster.https_address":"","core.debug_address":"","core.metrics_address":"","core.storage_buckets_address":"","user.note":"unrelated"}}}`, true},
		{"non-Unix authentication", `{"metadata":{"auth_user_method":"tls","environment":{"server_clustered":false,"addresses":[]},"config":{}}}`, false},
		{"missing authentication method", `{"metadata":{"environment":{"server_clustered":false,"addresses":[]},"config":{}}}`, false},
		{"cluster member", `{"metadata":{"auth_user_method":"unix","environment":{"server_clustered":true,"addresses":[]},"config":{}}}`, false},
		{"cluster membership omitted", `{"metadata":{"auth_user_method":"unix","environment":{"addresses":[]},"config":{}}}`, false},
		{"advertised address", `{"metadata":{"auth_user_method":"unix","environment":{"server_clustered":false,"addresses":["127.0.0.1:8443"]},"config":{}}}`, false},
		{"missing addresses", `{"metadata":{"auth_user_method":"unix","environment":{"server_clustered":false},"config":{}}}`, false},
		{"null addresses", `{"metadata":{"auth_user_method":"unix","environment":{"server_clustered":false,"addresses":null},"config":{}}}`, false},
		{"missing config", `{"metadata":{"auth_user_method":"unix","environment":{"server_clustered":false,"addresses":[]}}}`, false},
		{"null listener value", `{"metadata":{"auth_user_method":"unix","environment":{"server_clustered":false,"addresses":[]},"config":{"core.https_address":null}}}`, false},
		{"duplicate listener key", `{"metadata":{"auth_user_method":"unix","environment":{"server_clustered":false,"addresses":[]},"config":{"core.https_address":"","core.https_address":"127.0.0.1:8443"}}}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := protectedStartupListenersEmpty([]byte(tc.raw)); got != tc.ok {
				t.Fatalf("allowed=%v, want %v", got, tc.ok)
			}
		})
	}
	for _, key := range []string{"core.https_address", "cluster.https_address", "core.debug_address", "core.metrics_address", "core.storage_buckets_address"} {
		t.Run(key, func(t *testing.T) {
			raw := `{"metadata":{"auth_user_method":"unix","environment":{"server_clustered":false,"addresses":[]},"config":{"` + key + `":"127.0.0.1:8443"}}}`
			if protectedStartupListenersEmpty([]byte(raw)) {
				t.Fatal("nonempty listener configuration allowed")
			}
		})
	}
}
