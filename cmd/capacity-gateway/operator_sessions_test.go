package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOperatorGrantLifetimeAndWithdrawal(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cert := &x509.Certificate{Raw: []byte("synthetic"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	state := &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	s := &operatorSessions{Roster: filepath.Join(t.TempDir(), "roster")}
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(s.Roster, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	grant := func(d time.Duration) string {
		return fmt.Sprintf("reviewer %x %s %s\n", sha256.Sum256(cert.Raw), now.Format(time.RFC3339), now.Add(d).Format(time.RFC3339))
	}
	write(grant(time.Minute))
	if s.identify(state, now).actor != "reviewer" || s.identify(state, now.Add(time.Minute)).actor != "" || s.identify(state, now.Add(-time.Second)).actor != "" || s.identify(nil, now).actor != "" {
		t.Fatal("incorrect grant window")
	}
	calls := 0
	h := s.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; write(""); w.Write([]byte("private")) }))
	r := httptest.NewRequest("GET", "/admin/api/v1/overview", nil)
	r.TLS = state
	for _, code := range []int{503, 403} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != code || w.Body.Len() != 0 || calls != 1 {
			t.Fatal(w.Code, calls)
		}
	}
	for _, bad := range []string{grant(11 * time.Minute), grant(time.Minute) + grant(time.Minute), "invalid"} {
		write(bad)
		if _, err := s.load(); err == nil {
			t.Fatal("accepted malformed roster")
		}
	}
}
