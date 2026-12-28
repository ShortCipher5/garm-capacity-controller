package managedgarm

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

func reviewStockConfig(t *testing.T) StockEgressConfig {
	t.Helper()
	return StockEgressConfig{Boundary: testPassthroughSpec(), Listen: "172.28.1.1:19446", Peer: "172.28.1.2", BridgeCIDR: "172.28.1.0/30", DestinationIPv4: "140.82.112.5", NetworkID: strings.Repeat("a", 64), ExpiresAt: time.Now().UTC().Add(time.Hour).Truncate(time.Second).Format(time.RFC3339)}
}
func TestStockEgressReviewedEssentialRoleRoutes(t *testing.T) {
	c := reviewStockConfig(t)
	c.WriterEndpoint = "172.28.1.1:19440"
	c.OwnerAEndpoint = "172.28.1.1:19443"
	c.OwnerBEndpoint = "172.28.1.1:19444"
	c.IngressPeer = "172.28.1.1"
	if c.validate() != nil {
		t.Fatal("valid approved routes")
	}
	want, e := stockExpectedFirewall(c)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(map[string]any{"nftables": want})
	if stockFirewallPolicy(raw, c) != nil {
		t.Fatal("exact role policy")
	}
	script, e := stockFirewallScript(c)
	if e != nil {
		t.Fatal(e)
	}
	for _, required := range []string{"ip daddr 127.0.0.11 drop", "meta skuid 65530 ip daddr 172.28.1.1 tcp dport 19446 accept", "meta skuid 65532 ip daddr 172.28.1.1 tcp dport 19440 accept", "meta skuid 65532 ip daddr 172.28.1.1 tcp dport 19443 accept", "meta skuid 65532 ip daddr 172.28.1.1 tcp dport 19444 accept", "meta skuid 65531 ip daddr 172.28.1.1 tcp sport 8443 ct state established ct direction reply accept"} {
		if !strings.Contains(string(script), required) {
			t.Fatal("missing exact rule", required)
		}
	}
	for _, bad := range []string{strings.Replace(string(raw), `"right":65532`, `"right":65530`, 1), strings.Replace(string(raw), `"right":"reply"`, `"right":"original"`, 1), strings.Replace(string(raw), `"right":"established"`, `"right":"new"`, 1), strings.Replace(string(raw), `"right":19443`, `"right":9443`, 1)} {
		if stockFirewallPolicy([]byte(bad), c) == nil {
			t.Fatal("role escape")
		}
	}
	for _, bad := range []func(*StockEgressConfig){func(x *StockEgressConfig) { x.WriterEndpoint = "172.28.1.1:9440" }, func(x *StockEgressConfig) { x.WriterEndpoint = "10.11.12.3:19440" }, func(x *StockEgressConfig) { x.OwnerAEndpoint = "8.8.8.8:9443" }, func(x *StockEgressConfig) { x.OwnerAEndpoint = "10.11.12.1:443" }, func(x *StockEgressConfig) { x.OwnerAEndpoint = x.OwnerBEndpoint }, func(x *StockEgressConfig) { x.IngressPeer = "0.0.0.0" }, func(x *StockEgressConfig) { x.ExpiresAt = time.Now().UTC().Add(-time.Second).Format(time.RFC3339) }, func(x *StockEgressConfig) { x.ExpiresAt = time.Now().UTC().Add(25 * time.Hour).Format(time.RFC3339) }} {
		x := c
		bad(&x)
		if x.validate() == nil {
			t.Fatal("invalid site route or expiry")
		}
	}
	initial := c
	initial.WriterEndpoint = ""
	initial.OwnerAEndpoint = ""
	initial.OwnerBEndpoint = ""
	initial.IngressPeer = ""
	if stockFirewallPolicy(raw, initial) == nil {
		t.Fatal("active rules accepted in initial stage")
	}
}
func TestStockEgressBootNetworkAndDNSBoundary(t *testing.T) {
	c := reviewStockConfig(t)
	raw := `{"Id":"` + c.NetworkID + `","Name":"fixture-private","Driver":"bridge","Scope":"local","Internal":true,"Labels":{"capacity.disposable-stock-egress":"true"},"IPAM":{"Driver":"default","Config":[{"Subnet":"172.28.1.0/30","Gateway":"172.28.1.1"}]},"Containers":{}}`
	var n stockBridgeNetwork
	if json.Unmarshal([]byte(raw), &n) != nil || !stockNetworkMatches(n, c, true) {
		t.Fatal("boot network")
	}
	for _, bad := range []string{strings.Replace(raw, `"Internal":true`, `"Internal":false`, 1), strings.Replace(raw, `"bridge"`, `"host"`, 1), strings.Replace(raw, `"Scope":"local"`, `"Scope":"swarm"`, 1), strings.Replace(raw, `"capacity.disposable-stock-egress":"true"`, `"capacity.disposable-stock-egress":"false"`, 1), strings.Replace(raw, `172.28.1.0/30`, `172.28.1.0/24`, 1), strings.Replace(raw, `"Containers":{}`, `"Containers":{"foreign":{"IPv4Address":"172.28.1.3/30"}}`, 1)} {
		var wrong stockBridgeNetwork
		if json.Unmarshal([]byte(bad), &wrong) != nil || stockNetworkMatches(wrong, c, true) {
			t.Fatal("unsafe network accepted")
		}
	}
	var v container
	boot := `{"Id":"` + c.Boundary.GarmID + `","Image":"` + c.Boundary.GarmImage + `","Config":{"User":"65530:65530","WorkingDir":"/","Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"Entrypoint":[],"Cmd":["/bin/garm","--config","/etc/garm/garm.toml"]},"State":{"Running":false},"HostConfig":{"NetworkMode":"fixture-private","ReadonlyRootfs":true,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true"],"PublishAllPorts":false,"Dns":["127.0.0.1"]},"NetworkSettings":{"Networks":{"fixture-private":{"NetworkID":"` + c.NetworkID + `","IPAMConfig":{"IPv4Address":"172.28.1.2"}}}}}`
	if json.Unmarshal([]byte(boot), &v) != nil || !stockBootContainerMatches(v, n, c) {
		t.Fatal("boot container")
	}
	for _, bad := range []string{strings.Replace(boot, `"Running":false`, `"Running":true`, 1), strings.Replace(boot, `"NetworkMode":"fixture-private"`, `"NetworkMode":"bridge"`, 1), strings.Replace(boot, `"IPv4Address":"172.28.1.2"`, `"IPv4Address":"172.28.1.3"`, 1), strings.Replace(boot, `"PublishAllPorts":false`, `"PublishAllPorts":true`, 1)} {
		var wrong container
		if json.Unmarshal([]byte(bad), &wrong) != nil || stockBootContainerMatches(wrong, n, c) {
			t.Fatal("unsafe boot container")
		}
	}
	dockerDNS := `{"nftables":[{"metainfo":{}},{"table":{"family":"ip","name":"nat"}},{"chain":{"family":"ip","table":"nat","name":"DOCKER_OUTPUT"}},{"rule":{"family":"ip","table":"nat","chain":"DOCKER_OUTPUT","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"127.0.0.11"}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":53}},{"dnat":{"addr":"127.0.0.11","port":50000}}]}}]}`
	if !stockBootRulesetSafe([]byte(dockerDNS)) || !stockBootRulesetSafe([]byte(`{"nftables":[{"metainfo":{}}]}`)) {
		t.Fatal("DNS boot ruleset")
	}
	for _, bad := range []string{strings.ReplaceAll(dockerDNS, "127.0.0.11", "8.8.8.8"), strings.Replace(dockerDNS, `"dnat"`, `"accept"`, 1), strings.Replace(dockerDNS, `"name":"nat"`, `"name":"filter"`, 1), strings.Replace(dockerDNS, `"DOCKER_OUTPUT"`, `"BOGUS"`, 1)} {
		if stockBootRulesetSafe([]byte(bad)) {
			t.Fatal("unexpected boot rules")
		}
	}
}
func TestStockEgressExpiryClosesExistingConnections(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveStockEgress(ctx, l, "127.0.0.1", func(context.Context) error { return nil }, func(net.Conn) error { return nil }, func(context.Context) (net.Conn, error) { t.Error("unexpected dial"); return nil, ErrBoundary })
	}()
	conn, e := net.Dial("tcp4", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(time.Second))
	var buf [1]byte
	if _, e = conn.Read(buf[:]); e == nil {
		t.Fatal("open connection after expiry")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("expiry did not stop listener")
	}
}
