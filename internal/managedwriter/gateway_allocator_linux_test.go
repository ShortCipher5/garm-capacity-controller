//go:build linux

package managedwriter

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
)

func TestGatewayAllocatorScope(t *testing.T) {
	primary := [32]byte{9}
	g, e := checkGuardianOptions(guardianOptions([32]byte{1}, [32]byte{2}), primary)
	if e != nil {
		t.Fatal(e)
	}
	key := func(b byte) string { k := [32]byte{b}; return hex.EncodeToString(k[:]) }
	p, e := plannerPins([]string{key(3), key(4)}, g, primary)
	if e != nil {
		t.Fatal(e)
	}
	o := Options{ReadOnly: true, DormantStock022SHA256: managedgarm.StockGARM022AMD64SHA256, GatewayAllocatorLeaf: key(5), GatewayAllocatorSPKI: key(6)}
	if pin, e := gatewayAllocatorRole(o, g, p, primary); e != nil || pin == nil {
		t.Fatal("valid reader rejected")
	}
	for _, f := range []func(*Options){
		func(o *Options) { o.ReadOnly = false }, func(o *Options) { o.DormantStock022SHA256 = "" }, func(o *Options) { o.SiteAssignments = true },
		func(o *Options) { o.AdditionalScopesFile = "/tmp/path" }, func(o *Options) { o.GatewayAllocatorLeaf = key(9) }, func(o *Options) { o.GatewayAllocatorLeaf = key(1) },
		func(o *Options) { o.GatewayAllocatorLeaf = key(3) }, func(o *Options) { o.GatewayAllocatorSPKI = "" }, func(o *Options) { o.GatewayAllocatorSPKI = key(0) },
	} {
		bad := o
		f(&bad)
		if _, e := gatewayAllocatorRole(bad, g, p, primary); e == nil {
			t.Fatal("invalid reader admitted")
		}
	}
	if _, e := gatewayAllocatorRole(o, g, nil, primary); e == nil {
		t.Fatal("missing pair planners accepted")
	}
	if pin, e := gatewayAllocatorRole(Options{}, nil, nil, primary); e != nil || pin != nil {
		t.Fatal("default not off")
	}
}
func TestGatewayAllocatorRealTLSRouteIsolation(t *testing.T) {
	a, _ := readOnlyTLSLeaf(t, x509.ExtKeyUsageClientAuth)
	b, _ := readOnlyTLSLeaf(t, x509.ExtKeyUsageClientAuth)
	foreign, _ := readOnlyTLSLeaf(t, x509.ExtKeyUsageClientAuth)
	server, roots := readOnlyTLSLeaf(t, x509.ExtKeyUsageServerAuth)
	ca := x509.NewCertPool()
	for _, c := range []tls.Certificate{a, b, foreign} {
		leaf, e := x509.ParseCertificate(c.Certificate[0])
		if e != nil {
			t.Fatal(e)
		}
		ca.AddCert(leaf)
	}
	leaf, e := x509.ParseCertificate(a.Certificate[0])
	if e != nil {
		t.Fatal(e)
	}
	pin := &gatewayAllocatorPin{leaf: sha256.Sum256(leaf.Raw), spki: sha256.Sum256(leaf.RawSubjectPublicKeyInfo)}
	h := &Handler{gatewayAllocator: pin, leaf: [32]byte{9}}
	if h.SetSourceInspector(hex.EncodeToString(pin.leaf[:])) == nil {
		t.Fatal("reader became inspector")
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	cases := []struct {
		cert         tls.Certificate
		method, path string
		want         int
	}{
		{a, "GET", "/api/v1/jobs", 503}, {a, "GET", "/api/v1/pools", 503}, {a, "GET", "/api/v1/instances", 503},
		{a, "GET", "/api/v1/pools/" + guardianPoolA, 403}, {a, "GET", "/api/v1/jobs?", 403}, {a, "POST", "/api/v1/jobs", 403},
		{a, "GET", "/v1/managed/source", 403}, {a, "GET", "/v1/managed/dormant-inventory", 403}, {a, "GET", "/v1/managed/settings", 403},
		{a, "POST", "/v1/managed/metadata/secret", 403}, {a, "GET", "/v1/managed/status", 403}, {a, "PATCH", "/api/v1/pools/" + guardianPoolA, 403},
		{foreign, "GET", "/api/v1/jobs", 403}, {b, "GET", "/api/v1/instances", 403},
	}
	for _, tc := range cases {
		tr := &http.Transport{TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{tc.cert}, RootCAs: roots, MinVersion: tls.VersionTLS13}}
		req, e := http.NewRequest(tc.method, srv.URL+tc.path, nil)
		if e != nil {
			t.Fatal(e)
		}
		resp, e := (&http.Client{Transport: tr}).Do(req)
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		tr.CloseIdleConnections()
		if resp.StatusCode != tc.want {
			t.Fatalf("%s %s got %d want %d", tc.method, tc.path, resp.StatusCode, tc.want)
		}
	}
	// A malformed enrolled SPKI must not fall through to another role.
	wrong := *pin
	wrong.spki = [32]byte{8}
	h2 := &Handler{gatewayAllocator: &wrong, leaf: [32]byte{9}}
	req := httptest.NewRequest("GET", "https://localhost/api/v1/jobs", strings.NewReader(""))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	w := httptest.NewRecorder()
	h2.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal("wrong SPKI accepted")
	}
}
