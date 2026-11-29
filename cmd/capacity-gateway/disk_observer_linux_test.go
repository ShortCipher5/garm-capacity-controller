package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/diskallocation"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type originalTestSource struct{ calls int }

func (s *originalTestSource) ObserveDiskAllocation(ctx context.Context, h, k string) (diskallocation.Receipt, error) {
	s.calls++
	return diskallocation.Receipt{Host: h, Reservation: k}, nil
}
func TestDiskObserverRoleIsExactlyOneReadAcrossRealTLS(t *testing.T) {
	var handler http.Handler
	srv, client, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	cert := srv.TLS.Certificates[0]
	hash := sha256.Sum256(client.Certificates[0].Certificate[0])
	pin := hex.EncodeToString(hash[:])
	a := diskObserverEnrollment{"alpha", strings.Repeat("2", 64)}
	c := configuration{DiskAllocationObservers: map[string]diskObserverEnrollment{pin: a}, Hosts: map[string]hostConfiguration{"alpha": {}}, PreparationPools: map[string]gateway.PreparationPoolPolicy{"p": {}}}
	orig := &originalTestSource{}
	var e error
	handler, e = withDiskObservers(c, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("disk credential escaped to other routes") }), orig, cert)
	if e != nil {
		t.Fatal(e)
	}
	transport := &http.Transport{TLSClientConfig: client, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	cl := &http.Client{Transport: transport}
	for _, tc := range []struct {
		method, path, nonce string
		status              int
	}{{"GET", diskallocation.Path, strings.Repeat("a", 64), 200}, {"GET", diskallocation.Path, "", 400}, {"POST", diskallocation.Path, strings.Repeat("a", 64), 403}, {"GET", diskallocation.Path + "?other=x", strings.Repeat("a", 64), 403}, {"GET", "/v1/create", "", 403}} {
		req, _ := http.NewRequest(tc.method, srv.URL+tc.path, nil)
		req.Header.Set("X-Disk-Proof-Nonce", tc.nonce)
		res, e := cl.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		if res.StatusCode != tc.status {
			t.Fatal(tc, res.StatusCode)
		}
		if tc.status == 200 {
			var v diskallocation.Receipt
			if json.NewDecoder(res.Body).Decode(&v) != nil || v.Host != a.Host || v.Reservation != a.Reservation || res.Header.Get("X-Disk-Proof-Nonce") != tc.nonce {
				t.Fatal("wrong projection")
			}
		}
		res.Body.Close()
	}
	if orig.calls != 1 {
		t.Fatal(orig.calls)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", diskallocation.Path, nil))
	if rec.Code != 403 {
		t.Fatal("anonymous read allowed")
	}
	c.ProviderFingerprints = []string{pin}
	if validateDiskObservers(c, cert) == nil || validateDiskObservers(c, tls.Certificate{}) == nil {
		t.Fatal("shared writer identity accepted")
	}
}
