package adminview

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOperatorGrantLifetimeAndWithdrawal(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cert := &x509.Certificate{Raw: []byte("synthetic"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	state := &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	dir := t.TempDir()
	s := &OperatorSessions{Roster: filepath.Join(dir, "roster"), Audit: filepath.Join(dir, "audit")}
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(s.Audit, operatorAuditHeader)
	start := now
	grant := func(d time.Duration, role string) string {
		return fmt.Sprintf("reviewer %x %s %s %s\n", sha256.Sum256(cert.Raw), start.Format(time.RFC3339), start.Add(d).Format(time.RFC3339), role)
	}
	for _, bad := range []string{grant(11*time.Minute, "read"), grant(time.Minute, "read") + grant(time.Minute, "read"), grant(time.Minute, "unknown"), "invalid"} {
		write(s.Roster, bad)
		if _, err := s.load(); err == nil {
			t.Fatal("malformed grant")
		}
	}
	write(s.Roster, grant(10*time.Minute, "operate"))
	if s.identify(state, now).actor != "reviewer" || s.identify(state, now.Add(10*time.Minute)).actor != "" || s.identify(state, now.Add(-time.Second)).actor != "" || s.identify(nil, now).actor != "" {
		t.Fatal("grant window")
	}
	calls := 0
	withdraw := false
	gate := s.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("X-Operator-Session") != "" {
			t.Fatal("session forwarded")
		}
		if withdraw {
			write(s.Roster, "")
		}
		w.Write([]byte("private"))
	})).(*operatorGate)
	gate.now = func() time.Time { return now }
	call := func(action, key string, code int) string {
		t.Helper()
		path, method := "/admin/session", "POST"
		if action == "read" || action == "write" {
			path = "/admin/api/v1/overview"
			if action == "read" {
				method = "GET"
			}
		}
		r := httptest.NewRequest(method, path, nil)
		r.TLS = state
		r.Header.Set("Origin", "https://"+r.Host)
		if action == "wrong-origin" {
			r.Header.Set("Origin", "null")
			action = "start"
		}
		r.Header.Set("X-Operator-Action", action)
		if key != "" {
			r.Header.Set("X-Operator-Session", key)
		}
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, r)
		if w.Code != code || code >= 400 && w.Body.Len() != 0 {
			t.Fatal(action, w.Code)
		}
		if action == "start" && code == 200 {
			var result struct{ Session string }
			if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Session == "" {
				t.Fatal("no key")
			}
			return result.Session
		}
		return ""
	}
	call("wrong-origin", "", 403)
	call("read", "", 403)
	a, b := call("start", "", 200), call("start", "", 200)
	call("read", a, 200)
	call("logout", b, 204)
	call("read", a, 403)
	c := call("start", "", 200)
	now = now.Add(time.Minute)
	call("status", c, 204)
	now = now.Add(time.Minute)
	call("read", c, 403)
	d := call("start", "", 200)
	write(s.Roster, grant(10*time.Minute, "read"))
	call("read", d, 403)
	e := call("start", "", 200)
	call("write", e, 403)
	now = now.Add(time.Minute)
	call("activity", e, 204)
	now = now.Add(time.Minute)
	withdraw = true
	call("read", e, 503)
	call("read", e, 403)
	audit, err := os.ReadFile(s.Audit)
	if err != nil || calls != 2 || !strings.Contains(string(audit), "reviewer") || strings.Contains(string(audit), e) {
		t.Fatal("audit or dispatch")
	}
}
