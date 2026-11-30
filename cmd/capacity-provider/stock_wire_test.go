package main

import (
	common "github.com/cloudbase/garm-provider-common/params"
	"strings"
	"testing"
)

func TestStock022BootstrapWire(t *testing.T) {
	const empty = `"proxy_config":{"http_proxy":"","https_proxy":"","no_proxy":""}`
	for _, tc := range []struct {
		extra     string
		stock, ok bool
	}{
		{empty, true, true}, {empty, false, false}, {`"proxy_config":{}`, true, true},
		{`"proxy_config":null`, true, false}, {`"proxy_config":{"no_proxy":"PRIVATE"}`, true, false},
		{`"proxy_config":{"https_proxy":"secret"}`, true, false}, {`"proxy_config":{"http_proxy":"route"}`, true, false},
		{`"proxy_config":{"http_proxy":null}`, true, false}, {`"proxy_config":{"HTTP_PROXY":""}`, true, false},
		{`"proxy_config":{"http_proxy":"","http_proxy":""}`, true, false}, {empty + "," + empty, true, false},
		{empty + `,"name":"dup"`, true, false}, {empty + `,"unknown":1`, true, false},
	} {
		var got common.BootstrapInstance
		err := decodeBootstrap(strings.NewReader(`{"name":"r","pool_id":"p",`+tc.extra+`}`), &got, tc.stock)
		if (err == nil) != tc.ok || (err == nil && (got.Name != "r" || got.PoolID != "p")) {
			t.Fatalf("unexpected result for stock=%t, %s: %v", tc.stock, tc.extra, err)
		}
	}
}
