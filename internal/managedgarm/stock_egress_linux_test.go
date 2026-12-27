package managedgarm

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestStockEgressStrictConnect(t *testing.T) {
	good := "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"
	if strictStockConnect(bufio.NewReader(strings.NewReader(good))) != nil {
		t.Fatal("stock CONNECT rejected")
	}
	for _, v := range []string{strings.ReplaceAll(good, "api.github.com", "github.com"), strings.ReplaceAll(good, "api.github.com", "api.github.com.evil.invalid"), strings.ReplaceAll(good, "api.github.com", "127.0.0.1"), strings.ReplaceAll(good, ":443", ":80"), strings.ReplaceAll(good, "api.github.com", "API.GITHUB.COM"), strings.Replace(good, "CONNECT ", "GET ", 1), strings.Replace(good, "Host: api.github.com:443\r\n", "", 1), strings.Replace(good, "Host: api.github.com:443\r\n", "Host: api.github.com:443\r\nHost: api.github.com:443\r\n", 1), strings.Replace(good, "User-Agent:", "Proxy-Authorization:", 1), strings.Replace(good, "User-Agent:", "Content-Length:", 1), strings.Replace(good, "Go-http-client/1.1", strings.Repeat("a", 9000), 1), strings.ReplaceAll(good, "\r\n", "\n")} {
		if strictStockConnect(bufio.NewReaderSize(strings.NewReader(v), 4096)) == nil {
			t.Fatal("CONNECT bypass")
		}
	}
}

func testGithubTLS(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: stockGitHubHost}, DNSNames: []string{stockGitHubHost}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) {
		t.Fatal("cert pool")
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// Real local TCP and end-to-end TLS (test-only injected dial and observation).
// No GitHub, credentials, external network, or provider host is contacted.
func TestStockEgressLocalTLSAndDrift(t *testing.T) {
	cert, pool := testGithubTLS(t)
	var requests atomic.Int32
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.TLS == nil {
			t.Error("not TLS")
		}
		fmt.Fprint(w, "fixture-reply")
	}))
	backend.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	backend.StartTLS()
	defer backend.Close()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var drift atomic.Bool
	var dials atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- serveStockEgress(ctx, l, "127.0.0.1", func(context.Context) error {
			if drift.Load() {
				return ErrBoundary
			}
			return nil
		}, func(net.Conn) error { return nil }, func(ctx context.Context) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp4", backend.Listener.Addr().String())
		})
	}()
	proxy, _ := url.Parse("http://" + l.Addr().String())
	transport := &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: stockGitHubHost, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second}
	res, e := client.Get("https://api.github.com/fixture")
	if e != nil {
		t.Fatal(e)
	}
	raw, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || string(raw) != "fixture-reply" || dials.Load() != 1 || requests.Load() != 1 {
		t.Fatalf("TLS round trip failed %q %v", raw, e)
	}
	// Exact permitted CONNECT but mismatched TLS SNI is rejected before dialing.
	rawConn, e := net.Dial("tcp4", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	rawConn.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprint(rawConn, "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n")
	r := bufio.NewReader(rawConn)
	status, e := r.ReadString('\n')
	if e != nil || !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status %q %v", status, e)
	}
	if _, e = r.ReadString('\n'); e != nil {
		t.Fatal(e)
	}
	wrong := tls.Client(rawConn, &tls.Config{ServerName: "other.invalid", MinVersion: tls.VersionTLS12, RootCAs: pool})
	if wrong.Handshake() == nil {
		t.Fatal("wrong SNI passed")
	}
	wrong.Close()
	if dials.Load() != 1 {
		t.Fatal("wrong SNI dialed")
	}
	// Existing idle transport is closed and listener revoked on drift.
	drift.Store(true)
	select {
	case e := <-done:
		if !errors.Is(e, ErrBoundary) {
			t.Fatalf("drift: %v", e)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("drift did not revoke listener")
	}
	if conn, e := net.DialTimeout("tcp4", l.Addr().String(), time.Second); e == nil {
		conn.Close()
		t.Fatal("revoked listener accepted")
	}
}

func TestStockEgressFirewallAndExactPeerEvidence(t *testing.T) {
	c := StockEgressConfig{Listen: "172.28.1.1:19446", Peer: "172.28.1.2", BridgeCIDR: "172.28.1.0/30"}
	policy := `{"nftables":[{"metainfo":{"version":"1.1"}},{"table":{"family":"inet","name":"garm_stock_egress","handle":1}},{"chain":{"family":"inet","table":"garm_stock_egress","name":"output","type":"filter","hook":"output","prio":300,"policy":"drop","handle":2}},{"rule":{"family":"inet","table":"garm_stock_egress","chain":"output","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"127.0.0.11"}},{"drop":null}],"handle":5}},{"rule":{"family":"inet","table":"garm_stock_egress","chain":"output","expr":[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"lo"}},{"accept":null}],"handle":3}},{"rule":{"family":"inet","table":"garm_stock_egress","chain":"output","expr":[{"match":{"op":"==","left":{"meta":{"key":"skuid"}},"right":65530}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"172.28.1.1"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":19446}},{"accept":null}],"handle":4}}]}`
	if stockFirewallPolicy([]byte(policy), c) != nil {
		t.Fatal("exact policy")
	}
	for _, changed := range []string{strings.Replace(policy, `"policy":"drop"`, `"policy":"accept"`, 1), strings.Replace(policy, `"prio":300`, `"prio":-300`, 1), strings.Replace(policy, `"right":65530`, `"right":0`, 1), strings.Replace(policy, `172.28.1.1`, `172.28.1.2`, 1), strings.Replace(policy, `19446`, `443`, 1), strings.Replace(policy, `"right":"lo"`, `"right":"eth0"`, 1), strings.Replace(policy, `"hook":"output"`, `"hook":"input"`, 1), strings.Replace(policy, `"handle":4`, `"handle":4,"comment":"extra"`, 1), strings.Replace(policy, `{"accept":null}],"handle":4}`, `{"accept":null},{"accept":null}],"handle":4}`, 1)} {
		if stockFirewallPolicy([]byte(changed), c) == nil {
			t.Fatal("policy bypass")
		}
	}
	addresses := `[{"ifindex":1,"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},{"ifindex":2,"ifname":"eth0","addr_info":[{"family":"inet","local":"172.28.1.2","prefixlen":30,"scope":"global"}]}]`
	if _, e := stockNamespaceAddress([]byte(addresses), c); e != nil {
		t.Fatal(e)
	}
	for _, changed := range []string{strings.Replace(addresses, "172.28.1.2", "172.28.1.3", 1), strings.Replace(addresses, `"prefixlen":30`, `"prefixlen":24`, 1), strings.Replace(addresses, "eth0", "eth1", 1)} {
		if _, e := stockNamespaceAddress([]byte(changed), c); e == nil {
			t.Fatal("address bypass")
		}
	}
	peer := netip.MustParseAddrPort("172.28.1.2:20000")
	listen := netip.MustParseAddrPort(c.Listen)
	socket := fmt.Sprintf("sl local_address rem_address st tx_queue tr retrnsmt uid timeout inode\n0: %s %s 01 0 0 0 65530 0 123\n", stockProcTCPAddress(peer), stockProcTCPAddress(listen))
	if !stockPeerSocket([]byte(socket), peer, listen) || stockPeerSocket([]byte(strings.Replace(socket, "65530", "65532", 1)), peer, listen) || stockPeerSocket([]byte(strings.Replace(socket, " 01 ", " 0A ", 1)), peer, listen) {
		t.Fatal("peer evidence")
	}
	for _, bad := range []string{"127.0.0.1", "10.2.1.1", "169.254.169.254", "100.64.0.1", "192.0.2.1", "198.18.0.1", "224.0.0.1", "240.0.0.1", "::1"} {
		if stockPublicIPv4(netip.MustParseAddr(bad)) {
			t.Fatal("nonpublic")
		}
	}
}
