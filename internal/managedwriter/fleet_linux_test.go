package managedwriter

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAddedStockScopeDoesNotAuthorizeSettings(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("local fixture")}
	h := &Handler{leaf: sha256.Sum256(cert.Raw), additionalScopesFile: filepath.Join(t.TempDir(), "scopes"), pools: map[string]bool{"startup": true}}
	const pool = "44444444-4444-4444-8444-444444444444"
	if err := os.WriteFile(h.additionalScopesFile, []byte(`[{"pool_id":"`+pool+`","provider_name":"extra","repository_id":"33333333-3333-4333-8333-333333333333"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path     string
		readOnly bool
		want     int
	}{
		{"/pools/" + pool + "/pause", false, 404},
		{"/pools/" + pool + "/reduce-maximum", false, 403},
		{"/metadata/" + pool + "/runner/jit", true, 403},
	} {
		h.readOnly = tc.readOnly
		r := httptest.NewRequest("POST", "/v1/managed"+tc.path, strings.NewReader(`{"disable":true}`))
		r.Header.Set("Content-Type", "application/json")
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("%s got %d", tc.path, w.Code)
		}
	}
}
