package dircustody

import (
	"bytes"
	"crypto/ed25519"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestCommissionedCustodyAddress(t *testing.T) {
	const a = "172.31.254.1:9444"
	for _, tc := range []struct {
		addr, commissioned string
		want               bool
	}{
		{"127.0.0.1:9444", "", true},
		{"[::1]:9444", "", true},
		{a, "", false},
		{a, a, true},
		{a, "172.31.254.2:9444", false},
		{a, "172.31.254.1:9445", false},
		{"10.0.0.1:9444", "10.0.0.1:9444", true},
		{"192.168.0.1:9444", "192.168.0.1:9444", true},
		{"127.0.0.1:9444", "127.0.0.1:9444", false},
		{"0.0.0.0:9444", "0.0.0.0:9444", false},
		{"8.8.8.8:9444", "8.8.8.8:9444", false},
		{"169.254.1.1:9444", "169.254.1.1:9444", false},
		{"100.64.1.1:9444", "100.64.1.1:9444", false},
		{"localhost:9444", "localhost:9444", false},
		{"172.31.254.01:9444", "172.31.254.01:9444", false},
		{"172.31.254.1:09444", "172.31.254.1:09444", false},
		{"172.31.254.1:0", "172.31.254.1:0", false},
		{"[::ffff:172.31.254.1]:9444", "[::ffff:172.31.254.1]:9444", false},
	} {
		if got := CommissionedAddressOK(tc.addr, tc.commissioned); got != tc.want {
			t.Errorf("address=%q commissioned=%q got=%t", tc.addr, tc.commissioned, got)
		}
	}
	for _, endpoint := range []string{"http://" + a, "https://" + a + "/", "https://" + a + "?", "https://" + a + "#", "https://user@" + a, "https://" + a + "?arbitrary=1"} {
		if CommissionedEndpointOK(endpoint, a) {
			t.Errorf("accepted %q", endpoint)
		}
	}
	if !CommissionedEndpointOK("https://"+a, a) {
		t.Fatal("private endpoint held")
	}
}

func TestCommissionedCustodyConstructors(t *testing.T) {
	const a = "172.31.254.1:9444"
	st, ot, _, sp, op, rp := makeTestMTLS(t, net.ParseIP("172.31.254.1"))
	c := &Custodian{}
	if _, err := NewInventoryAwareServer(a, st, c, op, rp, ""); err == nil {
		t.Fatal("private bind without commissioning")
	}
	if _, err := NewClient("https://"+a, sp, ot); err == nil {
		t.Fatal("private client without commissioning")
	}
	if _, err := NewCommissionedInventoryAwareServer(a, a, st, c, op, rp, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCommissionedClient("https://"+a, a, sp, ot); err != nil {
		t.Fatal(err)
	}
	for _, roles := range [][]string{{op, op, ""}, {sp, rp, ""}, {op, rp, op}, {op, rp, sp}} {
		if _, err := NewCommissionedInventoryAwareServer(a, a, st, c, roles[0], roles[1], roles[2]); err == nil {
			t.Fatal("accepted role reuse")
		}
	}
	if _, err := NewCommissionedInventoryAwareServer(a, a, st, c, op, rp, "", op); err == nil {
		t.Fatal("accepted lease pin reuse")
	}
	if _, err := NewCommissionedClient("https://"+a, a, op, ot); err == nil {
		t.Fatal("accepted client as server")
	}
	noSAN, _, _, _, _, _ := makeTestMTLS(t)
	if _, err := NewCommissionedInventoryAwareServer(a, a, noSAN, c, op, rp, ""); err == nil {
		t.Fatal("accepted missing private IP SAN")
	}
}

// Run the same protocol over a real local private IPv4 interface. No network
// mutation, privileged setup, or external interface contact is needed.
func TestCommissionedCustodyPrivateMTLS(t *testing.T) {
	var ip net.IP
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skipf("private interface unavailable: %v", err)
	}
	for _, addr := range addrs {
		parsed, _, err := net.ParseCIDR(addr.String())
		if err == nil && parsed.To4() != nil && parsed.IsPrivate() {
			ip = parsed
			break
		}
	}
	if ip == nil {
		t.Skip("no local RFC1918 interface")
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	address := ln.Addr().String()
	ep := "https://" + address
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{41}, ed25519.SeedSize))
	enforcer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	keeper := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, ed25519.SeedSize))
	e, _ := testEnrollment()
	dir := makeExt4TempDir(t)
	if err := Provision(dir, e); err != nil {
		t.Fatal(err)
	}
	c, err := open(e, dir, &testAnchor{head: e.InitialHead}, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, ot, it, sp, op, inp := makeTestMTLS(t, ip)
	srv, err := NewCommissionedInventoryAwareServer(address, address, st, c, op, strings.Repeat("8", 64), inp)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	inv, err := NewCommissionedClient(ep, address, sp, it)
	if err != nil {
		t.Fatal(err)
	}
	res, err := inv.Status(t.Context())
	if err != nil || res.AllocationSHA256 != e.Allocation.Digest() {
		t.Fatalf("inventory status: %+v %v", res, err)
	}
	for _, route := range []string{"/v1/lease", "/v1/retire", "/v1/receipt", "/v1/checkpoint", "/v1/recover", "/v1/retirement-state"} {
		resp, err := inv.http.Post(ep+route, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", route, resp.StatusCode)
		}
	}
	wrongPin, err := NewCommissionedClient(ep, address, strings.Repeat("a", 64), it)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongPin.Status(t.Context()); err == nil {
		t.Fatal("wrong SPKI accepted")
	}
	own, err := NewCommissionedClient(ep, address, sp, ot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := own.Status(t.Context()); err == nil {
		t.Fatal("owner was allowed inventory status")
	}
}
