// Package pilotingress is the disposable, two-repository stock ingress edge.
// It deliberately cannot forward administration, arbitrary routes or public
// metadata/callback traffic. Stock remains responsible for native authorization.
package pilotingress

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockingress"
)

var ErrConfiguration = errors.New("invalid disposable pilot ingress configuration")
var controllerID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var repositoryPart = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var deliveryID = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)
var bearerToken = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)

const MaxRequestBytes = 2 << 20
const maxResponseBytes = 64 << 20

type Scope struct {
	ID    int64
	Owner string
	Name  string
	// Secret is the exact 64-character lower-case ASCII hex string created
	// by native repository enrollment, NOT its decoded 32-byte value.
	Secret []byte
}

type Config struct {
	Controller string
	Scopes     []Scope
	// Pending explicitly keeps all public traffic denied. A new independently
	// reviewed invocation with both verified secrets is required to activate.
	Pending      bool
	PrivatePeers []netip.Addr
	ExpiresAt    time.Time
}

func ValidExpiry(now, expiry time.Time) bool {
	return !expiry.IsZero() && expiry.After(now) && expiry.Sub(now) <= 24*time.Hour
}

func validConfig(c Config, now time.Time) bool {
	if !controllerID.MatchString(c.Controller) || !ValidExpiry(now, c.ExpiresAt) ||
		len(c.Scopes) != 2 || len(c.PrivatePeers) < 1 || len(c.PrivatePeers) > 4 {
		return false
	}
	ids := map[int64]bool{}
	names := map[string]bool{}
	secrets := map[string]bool{}
	for _, s := range c.Scopes {
		// The separately approved configuration pins exactly two identities,
		// not a production multi-tenant service or caller-selected repositories.
		name := strings.ToLower(s.Owner + "/" + s.Name)
		if s.ID <= 0 || ids[s.ID] || names[name] ||
			!repositoryPart.MatchString(s.Owner) || !repositoryPart.MatchString(s.Name) ||
			s.Owner != c.Scopes[0].Owner {
			return false
		}
		ids[s.ID], names[name] = true, true
		if c.Pending {
			if len(s.Secret) != 0 {
				return false
			}
		} else {
			if !hex64.Match(s.Secret) || secrets[string(s.Secret)] {
				return false
			}
			secrets[string(s.Secret)] = true
		}
	}
	peers := map[netip.Addr]bool{}
	for _, a := range c.PrivatePeers {
		if !a.Is4() || !a.IsPrivate() || peers[a] {
			return false
		}
		peers[a] = true
	}
	return true
}

// ValidUpstream accepts only the explicitly commissioned private peer (or
// loopback) on the passthrough's fixed port, never a DNS name or public target.
func ValidUpstream(raw string) (netip.AddrPort, bool) {
	ep, err := netip.ParseAddrPort(raw)
	return ep, err == nil && ep.String() == raw && ep.Port() == 18443 && ep.Addr().Is4() &&
		(ep.Addr().IsPrivate() || ep.Addr() == netip.MustParseAddr("127.0.0.1"))
}

// New returns separate handlers, never a combined route. Upstream uses regular
// TLS validation with an independently pinned trust anchor AND leaf digest.
func New(c Config, upstream string, trust *tls.Config) (http.Handler, http.Handler, error) {
	ep, ok := ValidUpstream(upstream)
	if !ok || trust == nil || trust.InsecureSkipVerify || trust.RootCAs == nil ||
		trust.ServerName != "127.0.0.1" || trust.VerifyConnection == nil || trust.MinVersion < tls.VersionTLS13 {
		return nil, nil, ErrConfiguration
	}
	target := ep.String()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		Proxy: nil, TLSClientConfig: trust.Clone(), DisableCompression: true,
		ForceAttemptHTTP2: false, MaxIdleConns: 16, MaxIdleConnsPerHost: 8,
		MaxConnsPerHost: 16, IdleConnTimeout: 10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second, TLSHandshakeTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != target {
				return nil, ErrConfiguration
			}
			return dialer.DialContext(ctx, "tcp4", target)
		},
	}
	return newHandlers(c, &http.Client{
		Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, &url.URL{Scheme: "https", Host: target})
}

func newHandlers(c Config, client *http.Client, upstream *url.URL) (http.Handler, http.Handler, error) {
	if !validConfig(c, time.Now()) || client == nil || upstream == nil {
		return nil, nil, ErrConfiguration
	}
	scopes := make(map[int64]Scope, 2)
	for _, s := range c.Scopes {
		s.Secret = bytes.Clone(s.Secret)
		scopes[s.ID] = s
	}
	peers := make(map[netip.Addr]bool, len(c.PrivatePeers))
	for _, p := range c.PrivatePeers {
		peers[p] = true
	}
	sl := make(chan struct{}, 16)
	bounded := func(next http.HandlerFunc) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			now := time.Now()
			if !now.Before(c.ExpiresAt) || r.Context().Err() != nil {
				deny(w)
				return
			}
			select {
			case sl <- struct{}{}:
				defer func() { <-sl }()
			default:
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			ctx, cancel := context.WithDeadline(r.Context(), c.ExpiresAt)
			defer cancel()
			next(w, r.WithContext(ctx))
		})
	}
	public := bounded(func(w http.ResponseWriter, r *http.Request) {
		if c.Pending || !cleanRequest(r) || r.Method != http.MethodPost ||
			r.URL.Path != "/webhooks/"+c.Controller {
			deny(w)
			return
		}
		if _, ok := r.Header["Authorization"]; ok || len(r.Header.Values("X-Hub-Signature")) > 1 {
			deny(w)
			return
		}
		event := single(r.Header, "X-GitHub-Event")
		if event != "workflow_job" && event != "ping" {
			deny(w)
			return
		}
		if single(r.Header, "X-GitHub-Hook-Installation-Target-Type") != "repository" ||
			!deliveryID.MatchString(single(r.Header, "X-GitHub-Delivery")) {
			deny(w)
			return
		}
		rawID := single(r.Header, "X-GitHub-Hook-Installation-Target-Id")
		id, err := strconv.ParseInt(rawID, 10, 64)
		s, ok := scopes[id]
		if err != nil || strconv.FormatInt(id, 10) != rawID || !ok {
			deny(w)
			return
		}
		sig := single(r.Header, "X-Hub-Signature-256")
		if !strings.HasPrefix(sig, "sha256=") || !hex64.MatchString(sig[7:]) {
			deny(w)
			return
		}
		contentType := single(r.Header, "Content-Type")
		typ, _, e := mime.ParseMediaType(contentType)
		if e != nil || typ != "application/json" {
			deny(w)
			return
		}
		body, ok := boundedBody(w, r)
		if !ok {
			return
		}
		digest, _ := hex.DecodeString(sig[7:])
		mac := hmac.New(sha256.New, s.Secret)
		_, _ = mac.Write(body)
		if !hmac.Equal(digest, mac.Sum(nil)) || !matchesRepository(body, s, event) ||
			r.Context().Err() != nil {
			deny(w)
			return
		}
		// Explicit header allowlist; preserve the signed bytes and original
		// verified signature verbatim. No caller-controlled routing headers.
		headers := http.Header{}
		for _, k := range []string{"Content-Type", "X-GitHub-Event", "X-GitHub-Delivery",
			"X-GitHub-Hook-Installation-Target-Type", "X-GitHub-Hook-Installation-Target-Id", "X-Hub-Signature-256"} {
			headers.Set(k, single(r.Header, k))
		}
		// Upstream native stock can require hook ID but this is not an authority
		// signal; pass it only if singular canonical positive decimal.
		if vals := r.Header.Values("X-GitHub-Hook-Id"); len(vals) != 0 {
			h := single(r.Header, "X-GitHub-Hook-Id")
			n, e := strconv.ParseUint(h, 10, 64)
			if e != nil || n == 0 || strconv.FormatUint(n, 10) != h {
				deny(w)
				return
			}
			headers.Set("X-GitHub-Hook-Id", h)
		}
		relay(w, r, body, headers, client, upstream, true)
	})
	private := bounded(func(w http.ResponseWriter, r *http.Request) {
		remote, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !peers[remote.Addr()] || !cleanRequest(r) ||
			strings.HasSuffix(r.URL.Path, "/") || !stockingress.Allowed(r, c.Controller) ||
			!(r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/metadata/") ||
				r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/callbacks/")) {
			deny(w)
			return
		}
		auth := single(r.Header, "Authorization")
		if !strings.HasPrefix(auth, "Bearer ") || len(auth[7:]) > 8192 || !bearerToken.MatchString(auth[7:]) {
			// Keep this denial generic; no dummy metadata or auth forwarding.
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, ok := boundedBody(w, r)
		if !ok {
			return
		}
		if r.Method == http.MethodGet && len(body) != 0 {
			deny(w)
			return
		}
		headers := http.Header{}
		headers.Set("Authorization", auth)
		if v := single(r.Header, "Content-Type"); v != "" {
			headers.Set("Content-Type", v)
		}
		if v := single(r.Header, "Accept"); v != "" {
			headers.Set("Accept", v)
		}
		relay(w, r, body, headers, client, upstream, false)
	})
	return public, private, nil
}

func single(h http.Header, key string) string {
	v := h.Values(key)
	if len(v) != 1 || strings.ContainsAny(v[0], "\r\n\x00") {
		return ""
	}
	return v[0]
}

func cleanRequest(r *http.Request) bool {
	if r == nil || r.URL == nil || r.URL.Scheme != "" || r.URL.Host != "" || r.URL.User != nil ||
		r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Opaque != "" ||
		r.URL.Fragment != "" || r.RequestURI != r.URL.Path ||
		strings.ContainsAny(r.URL.Path, "%\\\x00") || strings.Contains(r.URL.Path, "//") ||
		len(r.Header.Values("Upgrade")) != 0 || len(r.Header.Values("Trailer")) != 0 ||
		len(r.Trailer) != 0 || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(r.Header.Values("Expect")) != 0 {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, t := range strings.Split(v, ",") {
			// Do not allow nomination/removal of any authenticated header.
			if !strings.EqualFold(strings.TrimSpace(t), "close") &&
				!strings.EqualFold(strings.TrimSpace(t), "keep-alive") {
				return false
			}
		}
	}
	return true
}
func deny(w http.ResponseWriter) { http.Error(w, "not found", http.StatusNotFound) }
func boundedBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.ContentLength > MaxRequestBytes {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return nil, false
	}
	if r.Body == nil {
		return nil, true
	}
	defer r.Body.Close()
	x, err := io.ReadAll(io.LimitReader(r.Body, MaxRequestBytes+1))
	if err != nil || len(x) > MaxRequestBytes {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return nil, false
	}
	if len(r.Trailer) != 0 {
		deny(w)
		return nil, false
	}
	return x, true
}

func matchesRepository(body []byte, s Scope, event string) bool {
	if !utf8.Valid(body) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	v, e := decodeUnique(d, 0)
	if e != nil {
		return false
	}
	if _, e = d.Token(); e != io.EOF {
		return false
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	repo, ok := m["repository"].(map[string]any)
	if !ok {
		return false
	}
	id, ok := repo["id"].(json.Number)
	if !ok || string(id) != strconv.FormatInt(s.ID, 10) {
		return false
	}
	owner, ok := repo["owner"].(map[string]any)
	if !ok || owner["login"] != s.Owner || repo["name"] != s.Name || repo["full_name"] != s.Owner+"/"+s.Name {
		return false
	}
	// Event headers are not HMAC-covered. Require the corresponding signed
	// body shape so an authentic ping cannot be relabelled a workflow job.
	if event == "workflow_job" {
		job, ok := m["workflow_job"].(map[string]any)
		action, _ := m["action"].(string)
		return ok && positiveJSONID(job["id"]) && positiveJSONID(job["run_id"]) &&
			(action == "queued" || action == "in_progress" || action == "completed" || action == "waiting")
	}
	_, zen := m["zen"].(string)
	return event == "ping" && zen && positiveJSONID(m["hook_id"]) && m["workflow_job"] == nil
}
func positiveJSONID(v any) bool {
	n, ok := v.(json.Number)
	if !ok {
		return false
	}
	id, e := strconv.ParseInt(string(n), 10, 64)
	return e == nil && id > 0 && strconv.FormatInt(id, 10) == string(n)
}

// Decode complete JSON, rejecting ambiguous duplicate keys at every depth.
// Keep original body separate; this representation never gets forwarded.
// UniqueJSONObject validates one complete JSON object with no duplicate fields.
func UniqueJSONObject(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, e := decodeUnique(d, 0)
	if e != nil {
		return false
	}
	if _, ok := v.(map[string]any); !ok {
		return false
	}
	_, e = d.Token()
	return e == io.EOF
}

func decodeUnique(d *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, ErrConfiguration
	}
	x, e := d.Token()
	if e != nil {
		return nil, e
	}
	q, ok := x.(json.Delim)
	if !ok {
		return x, nil
	}
	switch q {
	case '{':
		m := map[string]any{}
		seen := map[string]bool{}
		for d.More() {
			t, e := d.Token()
			k, ok := t.(string)
			if e != nil || !ok || seen[strings.ToLower(k)] {
				return nil, ErrConfiguration
			}
			seen[strings.ToLower(k)] = true
			v, e := decodeUnique(d, depth+1)
			if e != nil {
				return nil, e
			}
			m[k] = v
		}
		end, e := d.Token()
		if e != nil || end != json.Delim('}') {
			return nil, ErrConfiguration
		}
		return m, nil
	case '[':
		a := []any{}
		for d.More() {
			v, e := decodeUnique(d, depth+1)
			if e != nil {
				return nil, e
			}
			a = append(a, v)
		}
		end, e := d.Token()
		if e != nil || end != json.Delim(']') {
			return nil, ErrConfiguration
		}
		return a, nil
	default:
		return nil, ErrConfiguration
	}
}

func relay(w http.ResponseWriter, r *http.Request, body []byte, h http.Header, client *http.Client, target *url.URL, public bool) {
	u := *target
	u.Path = r.URL.Path
	if public {
		// The external handler already verified the exact controller suffix,
		// repository identity, signature and event. Stock v0.2.2 accepts
		// its native bare webhook route; that route also works through the
		// immutable prebootstrap stock ingress, whose controller is blank.
		// Never accept the bare route from a public caller or alter private
		// metadata/callback paths.
		u.Path = "/webhooks"
	}
	out, e := http.NewRequestWithContext(r.Context(), r.Method, u.String(), bytes.NewReader(body))
	if e != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	out.Header = h
	out.Host = u.Host
	out.Header.Set("User-Agent", "garm-disposable-pilot-edge")
	resp, e := client.Do(out)
	if e != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 || resp.StatusCode == http.StatusSwitchingProtocols ||
		resp.ContentLength > maxResponseBytes {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	// Public endpoint never discloses stock response body or headers. The
	// private endpoint relays successful native responses (including downloads)
	// but generic errors, never cookies, redirect/location or admin information.
	if public || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		w.WriteHeader(resp.StatusCode)
		return
	}
	for _, k := range []string{"Content-Type", "Content-Disposition"} {
		if v := single(resp.Header, k); v != "" {
			w.Header().Set(k, v)
		}
	}
	// Read bounded before writing headers, so an oversize response cannot
	// appear to be a partial successful file.
	b, e := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if e != nil || len(b) > maxResponseBytes {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(b)
}
