//go:build linux

package nativeapi

import (
	"context"
	"strings"
	"testing"
)

const privateAdminSample = `{"type":"sync","status_code":200,"metadata":{"api_version":"1.0","public":false,"auth":"trusted","auth_user_method":"unix","auth_user_name":"root","config":{"user.comment":"fixture"},"environment":{"server_version":"6.0.4","server_clustered":false,"addresses":[]}}}`

func TestCapsuleAdminReportRequiresMappedHostOwner(t *testing.T) {
	mapped := strings.Replace(privateAdminSample, `"auth_user_name":"root"`, `"auth_user_name":"uid=65534"`, 1)
	if checkReportedPrivateAdmin([]byte(mapped), true) != nil ||
		checkReportedPrivateAdminV2([]byte(mapped)) == nil ||
		checkReportedPrivateAdmin([]byte(privateAdminSample), true) == nil {
		t.Fatal("capsule and legacy credentials crossed scopes")
	}
	missingConfig := strings.Replace(mapped, `"config":{"user.comment":"fixture"},`, "", 1)
	if checkReportedPrivateAdmin([]byte(missingConfig), true) == nil {
		t.Fatal("mapped user with a filtered config was trusted")
	}
}

func TestReportedPrivateAdminV2(t *testing.T) {
	for _, raw := range []string{
		privateAdminSample,
		strings.Replace(privateAdminSample, `"root"`, `"uid=0"`, 1),
		strings.Replace(privateAdminSample, `{"user.comment":"fixture"}`, `{}`, 1),
		strings.Replace(privateAdminSample, `"user.comment":"fixture"`, `"core.https_address":""`, 1),
	} {
		if err := checkReportedPrivateAdminV2([]byte(raw)); err != nil {
			t.Fatal("valid pinned local sample refused", err)
		}
	}
	for _, tc := range []struct{ name, from, to string }{
		{"missing config", `"config":{"user.comment":"fixture"},`, ""},
		{"null config", `{"user.comment":"fixture"}`, "null"},
		{"duplicate config setting", `"user.comment":"fixture"`, `"core.https_address":":8443","core.https_address":""`},
		{"null configured address", `"user.comment":"fixture"`, `"core.https_address":null`},
		{"untrusted", `"trusted"`, `"untrusted"`},
		{"public", `"public":false`, `"public":true`},
		{"wrong local role", `"root"`, `"nobody"`},
		{"TLS transport", `"unix"`, `"tls"`},
		{"wrong version", `"6.0.4"`, `"6.0.5"`},
		{"clustered", `"server_clustered":false`, `"server_clustered":true`},
		{"advertised loopback", `"addresses":[]`, `"addresses":["127.0.0.1:8443"]`},
		{"missing addresses", `,"addresses":[]`, ""},
		{"null addresses", `"addresses":[]`, `"addresses":null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(privateAdminSample, tc.from, tc.to, 1)
			if raw == privateAdminSample || checkReportedPrivateAdminV2([]byte(raw)) == nil {
				t.Fatal("unsafe or missing evidence accepted")
			}
		})
	}
	for _, key := range []string{"core.https_address", "cluster.https_address", "core.debug_address", "core.metrics_address", "core.storage_buckets_address"} {
		t.Run(key, func(t *testing.T) {
			raw := strings.Replace(privateAdminSample, `"user.comment":"fixture"`, `"`+key+`":"127.0.0.1:8443"`, 1)
			if checkReportedPrivateAdminV2([]byte(raw)) == nil {
				t.Fatal("configured listener not vetoed")
			}
		})
	}
}

func TestReportedPrivateAdminV2RequiresHeldTransport(t *testing.T) {
	if (&Client{}).CheckReportedPrivateAdminV2(context.Background()) == nil {
		t.Fatal("zero client accepted")
	}
}
