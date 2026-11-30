package main

import (
	"os"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	common "github.com/cloudbase/garm-provider-common/params"
)

// Golden emitted with the vendored provider-common v0.1.11 BootstrapInstance
// and exact Linux template from upstream cloudbase/garm commit
// fdb779af3b7e467cb71c6a77be2187e41bdfcef8. Credentials and URLs are synthetic.
// Tests the two separate ingress gates that a real v0.2.2 create must traverse.
func TestUpstream022DefaultBootstrapThroughProviderAndGatewayPolicy(t *testing.T) {
	f, err := os.Open("testdata/garm-v0.2.2-bootstrap.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var b common.BootstrapInstance
	if err = decodeBootstrap(f, &b, true); err != nil {
		t.Fatal("stock ABI gate rejected upstream v0.2.2 fixture", err)
	}
	if _, err = gateway.StockCommandDigest("controller-a", "stock-provider", b); err != nil {
		t.Fatal("gateway policy rejected upstream v0.2.2 fixture", err)
	}
}
