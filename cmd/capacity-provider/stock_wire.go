package main

import (
	"bytes"
	"encoding/json"
	"io"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	common "github.com/cloudbase/garm-provider-common/params"
)

// v0.2.2/provider-common v0.1.11 emits a proxy_config object even if none
// is configured. Accept this known no-op *only* at the stock provider's stdin
// boundary. All request sizes and strict duplicate/unknown-key checks remain.
// Configured proxies require their own digest, userdata and trust policy.
func decodeBootstrap(r io.Reader, out *common.BootstrapInstance, stock bool) error {
	if !stock {
		return gatewayrpc.Decode(r, out)
	}
	var fields map[string]json.RawMessage
	if err := gatewayrpc.Decode(r, &fields); err != nil || fields == nil {
		return gatewayrpc.ErrConfiguration
	}
	if raw, ok := fields["proxy_config"]; ok {
		var p struct {
			HTTP  string `json:"http_proxy"`
			HTTPS string `json:"https_proxy"`
			No    string `json:"no_proxy"`
		}
		if gatewayrpc.Decode(bytes.NewReader(raw), &p) != nil || p.HTTP != "" || p.HTTPS != "" || p.No != "" {
			return gatewayrpc.ErrConfiguration
		}
		delete(fields, "proxy_config")
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return gatewayrpc.ErrConfiguration
	}
	return gatewayrpc.Decode(bytes.NewReader(data), out)
}
