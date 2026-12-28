package pilotingress

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockingress"
)

const testController = "11111111-2222-3333-4444-555555555555"

func fixtureConfig() Config {
	return Config{
		Controller: testController,
		Scopes: []Scope{
			{ID: 42, Owner: "ExampleOwner", Name: "fixture-repo-a", Secret: []byte(strings.Repeat("a", 64))},
			{ID: 43, Owner: "ExampleOwner", Name: "fixture-repo-b", Secret: []byte(strings.Repeat("b", 64))},
		},
		PrivatePeers: []netip.Addr{netip.MustParseAddr("172.31.249.2"), netip.MustParseAddr("172.31.249.3")},
		ExpiresAt:    time.Now().Add(time.Hour),
	}
}

type fixtureTransport struct {
	calls  int
	r      *http.Request
	body   []byte
	status int
	reply  string
}

func (f *fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.calls++
	f.r = r
	f.body, _ = io.ReadAll(r.Body)
	status := f.status
	if status == 0 {
		status = 200
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}, "Location": {"https://outside.example/"}, "Set-Cookie": {"private-cookie"}}, Body: io.NopCloser(strings.NewReader(f.reply)), ContentLength: int64(len(f.reply))}, nil
}

func handlers(t *testing.T, c Config) (http.Handler, http.Handler, *fixtureTransport) {
	t.Helper()
	f := &fixtureTransport{reply: "private-upstream-response"}
	u, _ := url.Parse("https://10.54.20.2:18443")
	a, b, e := newHandlers(c, &http.Client{Transport: f, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, u)
	if e != nil {
		t.Fatal(e)
	}
	return a, b, f
}
func jobBody(s Scope) []byte {
	return []byte(`{"action":"queued","repository":{"id":` + strconv.FormatInt(s.ID, 10) + `,"name":"` + s.Name + `","full_name":"` + s.Owner + "/" + s.Name + `","owner":{"login":"` + s.Owner + `"}},"workflow_job":{"id":12,"run_id":13}}`)
}
func pingBody(s Scope) []byte {
	return []byte(`{"zen":"native signed ping","hook_id":55,"repository":{"id":` + strconv.FormatInt(s.ID, 10) + `,"name":"` + s.Name + `","full_name":"` + s.Owner + "/" + s.Name + `","owner":{"login":"` + s.Owner + `"}}}`)
}
func signedRequest(s Scope, body []byte, event string) *http.Request {
	r := httptest.NewRequest("POST", "/webhooks/"+testController, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-GitHub-Event", event)
	r.Header.Set("X-GitHub-Delivery", "delivery-123")
	r.Header.Set("X-GitHub-Hook-Installation-Target-Type", "repository")
	r.Header.Set("X-GitHub-Hook-Installation-Target-ID", strconv.FormatInt(s.ID, 10))
	mac := hmac.New(sha256.New, s.Secret)
	_, _ = mac.Write(body)
	r.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	return r
}
func TestPublicPreservesOnlyExactSignedTwoRepos(t *testing.T) {
	c := fixtureConfig()
	a, _, f := handlers(t, c)
	for _, s := range c.Scopes {
		for _, e := range []string{"workflow_job", "ping"} {
			body := jobBody(s)
			if e == "ping" {
				body = pingBody(s)
			}
			r := signedRequest(s, body, e)
			r.Header.Set("X-Forwarded-For", "forged")
			r.Header.Set("X-HTTP-Method-Override", "GET")
			r.Header.Set("Cookie", "unsafe")
			wantSig := r.Header.Get("X-Hub-Signature-256")
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			if w.Code != 200 || w.Body.Len() != 0 || !bytes.Equal(f.body, body) ||
				f.r.Header.Get("X-Hub-Signature-256") != wantSig || f.r.Header.Get("X-GitHub-Event") != e ||
				f.r.URL.String() != "https://10.54.20.2:18443/webhooks" ||
				f.r.Header.Get("X-Forwarded-For") != "" || f.r.Header.Get("X-HTTP-Method-Override") != "" ||
				f.r.Header.Get("Cookie") != "" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" {
				t.Fatal("valid payload not preserved or extra data accepted")
			}
			// Reconstruct the exact origin-form request that reaches the
			// immutable, prebootstrap inner ingress (Controller == "").
			// Its real allowlist must accept the verified public relay.
			inner := httptest.NewRequest(f.r.Method, f.r.URL.RequestURI(), bytes.NewReader(f.body))
			if !stockingress.Allowed(inner, "") {
				t.Fatal("verified delivery rejected by prebootstrap stock ingress")
			}
			original := httptest.NewRequest(r.Method, r.URL.RequestURI(), bytes.NewReader(body))
			if stockingress.Allowed(original, "") {
				t.Fatal("fixture does not reproduce controller-suffix rejection")
			}
		}
	}
	if f.calls != 4 {
		t.Fatal("wrong call count")
	}
}
func TestPublicRejectsUnsignedUnknownScopeAndAmbiguousPayload(t *testing.T) {
	c := fixtureConfig()
	a, _, f := handlers(t, c)
	s := c.Scopes[0]
	for name, change := range map[string]func(*http.Request){
		"unsigned":            func(r *http.Request) { r.Header.Del("X-Hub-Signature-256") },
		"bad-hmac":            func(r *http.Request) { r.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("0", 64)) },
		"uppercase-digest":    func(r *http.Request) { r.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("A", 64)) },
		"duplicate-signature": func(r *http.Request) { r.Header.Add("X-Hub-Signature-256", r.Header.Get("X-Hub-Signature-256")) },
		"duplicate-event":     func(r *http.Request) { r.Header.Add("X-GitHub-Event", "workflow_job") },
		"wrong-id":            func(r *http.Request) { r.Header.Set("X-GitHub-Hook-Installation-Target-ID", "43") },
		"unknown-id":          func(r *http.Request) { r.Header.Set("X-GitHub-Hook-Installation-Target-ID", "99") },
		"noncanonical-id":     func(r *http.Request) { r.Header.Set("X-GitHub-Hook-Installation-Target-ID", "042") },
		"wrong-target-type":   func(r *http.Request) { r.Header.Set("X-GitHub-Hook-Installation-Target-Type", "organization") },
		"unknown-event":       func(r *http.Request) { r.Header.Set("X-GitHub-Event", "push") },
		"relabel-ping":        func(r *http.Request) { r.Header.Set("X-GitHub-Event", "ping") },
		"query":               func(r *http.Request) { r.URL.RawQuery = "q=1"; r.RequestURI += "?q=1" },
		"bare-query":          func(r *http.Request) { r.URL.ForceQuery = true; r.RequestURI += "?" },
		"encoded":             func(r *http.Request) { r.URL.RawPath = "/%77ebhooks/" + testController; r.RequestURI = r.URL.RawPath },
		"admin":               func(r *http.Request) { r.URL.Path = "/api/v1/pools"; r.RequestURI = r.URL.Path },
		"private-callback":    func(r *http.Request) { r.URL.Path = "/api/v1/callbacks/status"; r.RequestURI = r.URL.Path },
		"trailing":            func(r *http.Request) { r.URL.Path += "/"; r.RequestURI = r.URL.Path },
		"bare-public":         func(r *http.Request) { r.URL.Path = "/webhooks"; r.RequestURI = r.URL.Path },
		"unknown-path":        func(r *http.Request) { r.URL.Path = "/webhooks/other"; r.RequestURI = r.URL.Path },
		"wrong-uuid": func(r *http.Request) {
			r.URL.Path = "/webhooks/22222222-2222-2222-2222-222222222222"
			r.RequestURI = r.URL.Path
		},
		"upgrade":                func(r *http.Request) { r.Header.Set("Upgrade", "websocket") },
		"connection-token":       func(r *http.Request) { r.Header.Set("Connection", "X-Hub-Signature-256") },
		"compressed":             func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
		"alternate-content-type": func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") },
		"auth":                   func(r *http.Request) { r.Header.Set("Authorization", "Bearer ignored") },
		"method":                 func(r *http.Request) { r.Method = "GET" },
	} {
		t.Run(name, func(t *testing.T) {
			r := signedRequest(s, jobBody(s), "workflow_job")
			change(r)
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			if w.Code != 404 {
				t.Fatalf("got %d", w.Code)
			}
		})
	}
	for name, body := range map[string][]byte{
		"duplicate-field":     bytes.Replace(jobBody(s), []byte(`"id":42`), []byte(`"id":99,"id":42`), 1),
		"duplicate-case":      bytes.Replace(jobBody(s), []byte(`"id":42`), []byte(`"ID":99,"id":42`), 1),
		"duplicate-top":       bytes.Replace(jobBody(s), []byte(`"repository":`), []byte(`"repository":null,"repository":`), 1),
		"numeric-string":      bytes.Replace(jobBody(s), []byte(`"id":42`), []byte(`"id":"42"`), 1),
		"fractional-id":       bytes.Replace(jobBody(s), []byte(`"id":42`), []byte(`"id":42.0`), 1),
		"wrong-repo-name":     bytes.Replace(jobBody(s), []byte(s.Name), []byte("wrong"), 1),
		"wrong-owner":         bytes.Replace(jobBody(s), []byte(s.Owner), []byte("Wrong"), 1),
		"wrong-full-name":     bytes.Replace(jobBody(s), []byte(s.Owner+"/"+s.Name), []byte("Wrong/name"), 1),
		"trailing-json":       append(jobBody(s), []byte("{}")...),
		"malformed-json":      []byte("{"),
		"ping-relabelled-job": pingBody(s),
	} {
		t.Run(name, func(t *testing.T) {
			r := signedRequest(s, body, "workflow_job")
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			if w.Code != 404 {
				t.Fatalf("got %d", w.Code)
			}
		})
	}
	r := signedRequest(s, pingBody(s), "ping")
	r.Header.Del("X-Hub-Signature-256")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 404 || f.calls != 0 {
		t.Fatal("invalid request reached upstream")
	}
}
func TestPublicPendingAndBoundedBody(t *testing.T) {
	c := fixtureConfig()
	a, _, f := handlers(t, c)
	s := c.Scopes[0]
	r := signedRequest(s, make([]byte, MaxRequestBytes+1), "workflow_job")
	r.ContentLength = -1
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 413 || f.calls != 0 {
		t.Fatal("oversized body allowed")
	}
	c.Pending = true
	c.Scopes[0].Secret = nil
	c.Scopes[1].Secret = nil
	a, _, f = handlers(t, c)
	w = httptest.NewRecorder()
	a.ServeHTTP(w, signedRequest(s, jobBody(s), "workflow_job"))
	if w.Code != 404 || f.calls != 0 {
		t.Fatal("pending activated")
	}
}
func TestPrivateRequiresExactPeerNativeAuthAndRoutes(t *testing.T) {
	_, p, f := handlers(t, fixtureConfig())
	request := func(method, path string) *http.Request {
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = "172.31.249.2:22222"
		r.Header.Set("Authorization", "Bearer native.jwt.token")
		return r
	}
	for _, q := range [][2]string{{"GET", "/api/v1/metadata/runner-metadata"}, {"GET", "/api/v1/metadata/tools/garm-agent/12/download"}, {"POST", "/api/v1/callbacks/status"}} {
		w := httptest.NewRecorder()
		p.ServeHTTP(w, request(q[0], q[1]))
		if w.Code != 200 || w.Body.String() != f.reply || f.r.Header.Get("Authorization") != "Bearer native.jwt.token" || f.r.URL.Path != q[1] || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("private allowed route broken")
		}
	}
	base := f.calls
	for _, q := range [][2]string{{"POST", "/webhooks/" + testController}, {"POST", "/webhooks"}, {"GET", "/api/v1/pools"}, {"POST", "/api/v1/first-run"}, {"POST", "/api/v1/metadata/runner-metadata"}, {"GET", "/api/v1/callbacks/status"}, {"GET", "/api/v1/metadata/runner-metadata/"}, {"GET", "/api/v1/metadata/runner-metadata?q=1"}, {"GET", "/api/v1/metadata/%72unner-metadata"}} {
		w := httptest.NewRecorder()
		p.ServeHTTP(w, request(q[0], q[1]))
		if w.Code != 404 {
			t.Fatalf("private path %s returned %d", q[1], w.Code)
		}
	}
	for name, change := range map[string]func(*http.Request){
		"wrong-peer": func(r *http.Request) {
			r.RemoteAddr = "172.31.249.4:22222"
			r.Header.Set("X-Forwarded-For", "172.31.249.2")
		},
		"public-peer":    func(r *http.Request) { r.RemoteAddr = "8.8.8.8:22222" },
		"missing-auth":   func(r *http.Request) { r.Header.Del("Authorization") },
		"duplicate-auth": func(r *http.Request) { r.Header.Add("Authorization", "Bearer second") },
		"basic":          func(r *http.Request) { r.Header.Set("Authorization", "Basic token") },
	} {
		t.Run(name, func(t *testing.T) {
			r := request("GET", "/api/v1/metadata/runner-metadata")
			change(r)
			w := httptest.NewRecorder()
			p.ServeHTTP(w, r)
			if w.Code != 404 && w.Code != 401 {
				t.Fatal("denial not enforced")
			}
		})
	}
	if f.calls != base {
		t.Fatal("invalid private request reached upstream")
	}
}
func TestNoRedirectOrResponseLeak(t *testing.T) {
	c := fixtureConfig()
	a, p, f := handlers(t, c)
	s := c.Scopes[0]
	f.status = 302
	w := httptest.NewRecorder()
	a.ServeHTTP(w, signedRequest(s, jobBody(s), "workflow_job"))
	if w.Code != 502 || f.calls != 1 || w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), f.reply) {
		t.Fatal("redirect leaked")
	}
	f.status = 401
	r := httptest.NewRequest("GET", "/api/v1/metadata/runner-metadata", nil)
	r.RemoteAddr = "172.31.249.2:22222"
	r.Header.Set("Authorization", "Bearer native")
	w = httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != 401 || w.Body.Len() != 0 || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("private auth error leaked")
	}
}
func TestInvalidScopeConfigAndExpiry(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"one-repo":             func(c *Config) { c.Scopes = c.Scopes[:1] },
		"duplicate-id":         func(c *Config) { c.Scopes[1].ID = c.Scopes[0].ID },
		"wrong-repo":           func(c *Config) { c.Scopes[1].Owner = "other" },
		"same-secret":          func(c *Config) { c.Scopes[1].Secret = c.Scopes[0].Secret },
		"partial-secret":       func(c *Config) { c.Scopes[1].Secret = nil },
		"pending-with-secrets": func(c *Config) { c.Pending = true },
		"no-peer":              func(c *Config) { c.PrivatePeers = nil },
		"public-peer":          func(c *Config) { c.PrivatePeers = []netip.Addr{netip.MustParseAddr("8.8.8.8")} },
		"expired":              func(c *Config) { c.ExpiresAt = time.Now().Add(-time.Second) },
		"unbounded":            func(c *Config) { c.ExpiresAt = time.Now().Add(25 * time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			c := fixtureConfig()
			change(&c)
			if validConfig(c, time.Now()) {
				t.Fatal("invalid config accepted")
			}
		})
	}
	for _, x := range []string{"0.0.0.0:18443", "127.0.0.2:18443", "8.8.8.8:18443", "10.54.20.2:9998", "localhost:18443", "https://10.54.20.2:18443"} {
		if _, ok := ValidUpstream(x); ok {
			t.Fatalf("accepted %s", x)
		}
	}
	for _, x := range []string{"127.0.0.1:18443", "10.54.20.2:18443"} {
		if _, ok := ValidUpstream(x); !ok {
			t.Fatal(x)
		}
	}
	if UniqueJSONObject([]byte(`{"x":{"foo":1,"FOO":2}}`)) || UniqueJSONObject([]byte(`{} {}`)) {
		t.Fatal("ambiguous config accepted")
	}
}
