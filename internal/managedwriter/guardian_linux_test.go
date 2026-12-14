package managedwriter

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedprojection"
)

const (
	guardianPoolA = "11111111-1111-4111-8111-111111111111"
	guardianPoolB = "22222222-2222-4222-8222-222222222222"
	guardianRepoA = "33333333-3333-4333-8333-333333333333"
	guardianRepoB = "44444444-4444-4444-8444-444444444444"
)

func guardianOptions(a, b [32]byte) Options {
	return Options{GuardianStockReaders: []GuardianStockReader{
		{Leaf: hex.EncodeToString(a[:]), PoolPin: managedprojection.PoolPin{Pool: guardianPoolA, Repository: guardianRepoA, Provider: "A"}},
		{Leaf: hex.EncodeToString(b[:]), PoolPin: managedprojection.PoolPin{Pool: guardianPoolB, Repository: guardianRepoB, Provider: "B"}},
	}}
}
func checkGuardianOptions(o Options, primary [32]byte) (map[[32]byte]GuardianStockReader, error) {
	return guardianPins(o, primary, map[string]bool{"A": true, "B": true}, map[string]bool{guardianPoolA: true, guardianPoolB: true}, map[string]bool{guardianRepoA: true, guardianRepoB: true})
}
func TestGuardianStockReaderPins(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*Options)
	}{
		{"count", func(o *Options) { o.GuardianStockReaders = o.GuardianStockReaders[:1] }},
		{"duplicate-leaf", func(o *Options) { o.GuardianStockReaders[1].Leaf = o.GuardianStockReaders[0].Leaf }},
		{"primary-leaf", func(o *Options) { p := [32]byte{9}; o.GuardianStockReaders[1].Leaf = hex.EncodeToString(p[:]) }},
		{"duplicate-pool", func(o *Options) { o.GuardianStockReaders[1].Pool = guardianPoolA }},
		{"duplicate-repo", func(o *Options) { o.GuardianStockReaders[1].Repository = guardianRepoA }},
		{"wrong-provider", func(o *Options) { o.GuardianStockReaders[1].Provider = "C" }},
		{"dynamic", func(o *Options) { o.AdditionalScopesFile = "/some/protected/path" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := guardianOptions([32]byte{1}, [32]byte{2})
			c.change(&o)
			if _, e := checkGuardianOptions(o, [32]byte{9}); e == nil {
				t.Fatal("invalid guardian role accepted")
			}
		})
	}
}
func TestGuardianStockReaderRealTLSRouteIsolation(t *testing.T) {
	a, _ := readOnlyTLSLeaf(t, x509.ExtKeyUsageClientAuth)
	b, _ := readOnlyTLSLeaf(t, x509.ExtKeyUsageClientAuth)
	pa, _ := readOnlyTLSLeaf(t, x509.ExtKeyUsageClientAuth)
	pb, _ := readOnlyTLSLeaf(t, x509.ExtKeyUsageClientAuth)
	foreign, _ := readOnlyTLSLeaf(t, x509.ExtKeyUsageClientAuth)
	serverCert, serverRoots := readOnlyTLSLeaf(t, x509.ExtKeyUsageServerAuth)
	pool := x509.NewCertPool()
	for _, cert := range []tls.Certificate{a, b, foreign, pa, pb} {
		leaf, e := x509.ParseCertificate(cert.Certificate[0])
		if e != nil {
			t.Fatal(e)
		}
		pool.AddCert(leaf)
	}
	pinA, pinB := sha256.Sum256(a.Certificate[0]), sha256.Sum256(b.Certificate[0])
	pins, e := checkGuardianOptions(guardianOptions(pinA, pinB), [32]byte{9})
	if e != nil {
		t.Fatal(e)
	}
	ka, kb := sha256.Sum256(pa.Certificate[0]), sha256.Sum256(pb.Certificate[0])
	planners, err := plannerPins([]string{hex.EncodeToString(ka[:]), hex.EncodeToString(kb[:])}, pins, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{planners: planners, guardians: pins, leaf: [32]byte{9}}
	if h.SetSourceInspector(hex.EncodeToString(ka[:])) == nil {
		t.Fatal("planner became inspector")
	}
	if h.SetSourceInspector(hex.EncodeToString(pinA[:])) == nil {
		t.Fatal("guardian also became inspector")
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	for _, tc := range []struct {
		cert         tls.Certificate
		method, path string
		want         int
	}{
		{pa, "GET", "/api/v1/jobs", 503}, {pb, "GET", "/api/v1/pools", 503}, {pa, "GET", "/api/v1/instances", 503},
		{pa, "GET", "/api/v1/pools/" + guardianPoolA, 403}, {pb, "GET", "/api/v1/jobs?", 403},
		{pb, "POST", "/api/v1/jobs", 403}, {pa, "POST", "/v1/managed/metadata/secret", 403}, {pb, "GET", "/v1/managed/source", 403},
		{a, "GET", "/api/v1/pools/" + guardianPoolA, 503}, {b, "GET", "/api/v1/pools/" + guardianPoolB, 503},
		{a, "GET", "/api/v1/instances", 503}, {a, "GET", "/api/v1/pools/" + guardianPoolB, 403},
		{b, "GET", "/api/v1/pools/" + guardianPoolA, 403}, {foreign, "GET", "/api/v1/instances", 403},
		{a, "GET", "/api/v1/instances?", 403}, {a, "GET", "/api/v1/instances/name", 403},
		{a, "GET", "/api/v1/repos", 403}, {a, "GET", "/api/v1/jobs", 403}, {a, "GET", "/api/v1/pools", 403},
		{a, "GET", "/v1/managed/settings", 403}, {a, "GET", "/v1/managed/status", 403},
		{a, "GET", "/v1/managed/source", 403}, {a, "GET", "/v1/managed/dormant-inventory", 403},
		{a, "GET", "/v1/managed/metadata/secret", 403}, {a, "POST", "/v1/managed/metadata/secret", 403},
		{a, "PUT", "/api/v1/pools/" + guardianPoolA, 403}, {a, "POST", "/api/v1/instances", 403},
	} {
		transport := &http.Transport{TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{tc.cert}, RootCAs: serverRoots, MinVersion: tls.VersionTLS13}}
		cli := &http.Client{Transport: transport}
		req, e := http.NewRequest(tc.method, srv.URL+tc.path, nil)
		if e != nil {
			t.Fatal(e)
		}
		resp, e := cli.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		transport.CloseIdleConnections()
		if resp.StatusCode != tc.want {
			t.Fatalf("%s %s: got %d, want %d", tc.method, tc.path, resp.StatusCode, tc.want)
		}
	}
}
