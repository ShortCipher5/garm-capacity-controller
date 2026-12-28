package managedgarm

import (
	"reflect"
	"strings"
	"testing"
)

func TestInitialPreparedExternalNetworkAndLoopbackDNS(t *testing.T) {
	spec, _ := topologyFixture()
	n := &InitialStockNetworkPreparation{Name: "disposable-c-network", NetworkID: strings.Repeat("a", 64), BridgeCIDR: "172.28.1.0/30", GatewayIPv4: "172.28.1.1", PeerIPv4: "172.28.1.2"}
	if !validInitialStockNetworkPreparation(n) {
		t.Fatal("valid network refused")
	}
	prep := Preparation{Directory: "/root/disposable-c-mount/deployment", GarmImage: spec.GarmImage, ControllerImage: spec.ControllerImage, IngressImage: spec.IngressImage, OmitIngressPublication: true, GuardedDirStagedGateway: true, InitialStockNetwork: n}
	doc := composeDocument(prep, strings.Repeat("b", 64))
	services := doc["services"].(map[string]any)
	garm := services["garm"].(map[string]any)
	if !reflect.DeepEqual(garm["dns"], []string{"127.0.0.1"}) || !reflect.DeepEqual(garm["networks"], map[string]any{"stock_pilot": map[string]any{"ipv4_address": n.PeerIPv4}}) || !reflect.DeepEqual(doc["networks"], map[string]any{"stock_pilot": map[string]any{"external": true, "name": n.Name}}) {
		t.Fatal("incorrect initial network plan")
	}
	for _, name := range []string{"controller", "ingress"} {
		v := services[name].(map[string]any)
		if v["network_mode"] != "service:garm" || v["dns"] != nil || v["networks"] != nil {
			t.Fatal("peer became independently networked", name)
		}
	}
	if garm["ports"] != nil {
		t.Fatal("stock port published")
	}
	if !reflect.DeepEqual(preparationMetadata(prep, "test", "pin").InitialStockNetwork, n) {
		t.Fatal("independent network intent missing")
	}
	for _, peer := range []string{"172.28.1.0", "172.28.1.1", "172.28.1.3", "172.28.2.2", "127.0.0.1"} {
		bad := *n
		bad.PeerIPv4 = peer
		if validInitialStockNetworkPreparation(&bad) {
			t.Fatal("invalid peer accepted", peer)
		}
	}
	bad := *n
	bad.Name = "../bridge"
	if validInitialStockNetworkPreparation(&bad) {
		t.Fatal("unsafe name accepted")
	}
}
