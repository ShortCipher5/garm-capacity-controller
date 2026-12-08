//go:build linux

package managedwriter

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSiteCollectorCredentialCannotReachManagement(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("collector")}
	pin := sha256.Sum256(cert.Raw)
	h := &Handler{siteAssignments: true, siteCollector: &pin}
	for _, item := range []struct{ method, path string }{
		{http.MethodPost, siteAssignmentsPath},
		{http.MethodPost, "/v1/managed/metadata/runner"},
		{http.MethodPost, "/v1/managed/pools/pool/pause"},
		{http.MethodGet, "/v1/managed/settings"},
	} {
		r := httptest.NewRequest(item.method, item.path, nil)
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("collector reached %s %s: %d", item.method, item.path, w.Code)
		}
	}
}

func TestManagedSiteProjectionRefusesInventoryItWouldOtherwiseFilter(t *testing.T) {
	const pool = `{"id":"first","provider_name":"site-provider","repo_id":"repo"}`
	const other = `{"id":"second","provider_name":"site-provider","repo_id":"repo"}`
	providers := map[string]bool{"site-provider": true}
	repos := map[string]bool{"repo": true}
	pools := map[string]bool{"first": true, "second": true}
	complete := "[" + pool + "," + other + "]"
	if _, err := projectCompleteSite([]byte(complete), providers, repos, pools); err != nil {
		t.Fatal("complete inventory refused", err)
	}
	for _, raw := range []string{
		"[" + pool + "]",
		"[" + pool + "," + other + "," + pool + "]",
		"[" + pool + "," + pool + "]",
		strings.Replace(complete, `"second"`, `"unconfigured"`, 1),
		strings.Replace(complete, `"site-provider"`, `"different"`, 1),
		strings.Replace(complete, `"repo_id":"repo"`, `"repo_id":"different"`, 1),
		strings.Replace(complete, `"repo_id":"repo"`, `"repo_id":"repo","org_id":"org"`, 1),
	} {
		if out, err := projectCompleteSite([]byte(raw), providers, repos, pools); err == nil || out != nil {
			t.Fatal("filtered or ambiguous inventory returned installed assignment evidence")
		}
	}
}
