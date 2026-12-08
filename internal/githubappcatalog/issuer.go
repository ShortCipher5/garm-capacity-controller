// Package githubappcatalog contains a dormant, dedicated GitHub.com App
// credential issuer for repository-candidate discovery. It has no startup,
// installer, repository-operation, or gateway route registration.
package githubappcatalog

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	officialHost = "api.github.com"
	apiVersion   = "2026-03-10"
	maxBody      = 1 << 20
	exchangeTime = 15 * time.Second
)

var (
	ErrConfiguration = errors.New("GitHub App catalog issuer configuration invalid")
	ErrUnavailable   = errors.New("GitHub App catalog credential unavailable")
)

// Binding is fixed by independently reviewed startup configuration, not
// supplied by a browser, upstream URL, PAT, or ordinary GitHub job reader.
type Binding struct {
	AppID, InstallationID, OwnerID int64
	OwnerType                      string // GitHub's User or Organization
}

// LocalRS256Signer signs the fixed JWT's SHA-256 digest using the dedicated
// GitHub App's local RSA private key. Use only a reviewed context-bounded
// local signer; its errors are never exposed or logged by this library.
type LocalRS256Signer func(context.Context, [sha256.Size]byte) ([]byte, error)

// Issuer keeps its App JWT separate from the installation token and from the
// ordinary demand reader. Its only POST asks GitHub to issue a metadata token.
type Issuer struct {
	binding Binding
	public  rsa.PublicKey
	sign    LocalRS256Signer
	http    *http.Client
	now     func() time.Time
	busy    chan struct{}
}

// Snapshot is minted only by the issuer. The credential is held only in the
// private closure, never a recursively printable field. Formatting a wrapper
// with an unexported Snapshot field can bypass fmt.Formatter, so formatting is
// not the confidentiality boundary. The zero value is not usable.
type Snapshot struct {
	attach   func(*http.Request) error
	binding  Binding
	observed time.Time
	expires  time.Time
	deadline time.Time // Local monotonic budget captured when GitHub's expiry is received.
}

func (s Snapshot) current(ctx context.Context, now time.Time) bool {
	return ctx.Err() == nil && !now.UTC().Before(s.observed.UTC()) &&
		now.UTC().Before(s.expires) && now.Before(s.deadline)
}

// authorizeCatalogRead attaches a still-current credential to a fresh,
// exact catalog GET. The future consumer must also use the pinned client
// (including its redirect policy) and check expiry before delivering results.
func (s Snapshot) authorizeCatalogRead(r *http.Request) error {
	if s.attach == nil || r == nil || r.Method != http.MethodGet || r.Body != nil ||
		(r.Host != "" && r.Host != officialHost) || r.Header == nil || !catalogReadURL(r.URL) {
		return ErrUnavailable
	}
	for name := range r.Header {
		if strings.EqualFold(name, "Authorization") {
			return ErrUnavailable
		}
	}
	return s.attach(r)
}

func catalogReadURL(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.Host != officialHost || u.User != nil ||
		u.Opaque != "" || u.RawPath != "" || u.Fragment != "" || u.RawFragment != "" || u.ForceQuery {
		return false
	}
	if u.Path == "/installation/repositories" {
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil || len(q) != 2 || len(q["page"]) != 1 || len(q["per_page"]) != 1 || q.Get("per_page") != strconv.Itoa(catalogPerPage) {
			return false
		}
		page, err := strconv.Atoi(q.Get("page"))
		return err == nil && page >= 1 && page <= catalogPages && q.Get("page") == strconv.Itoa(page)
	}
	parts := strings.Split(u.Path, "/")
	return u.RawQuery == "" && len(parts) == 4 && parts[0] == "" && parts[1] == "repos" &&
		validCatalogSegment(parts[2], true) && validCatalogSegment(parts[3], false)
}

func validCatalogSegment(part string, owner bool) bool {
	if part == "" || len(part) > 100 || part == "." || part == ".." {
		return false
	}
	for i, ch := range part {
		alnum := ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9'
		if !alnum && (owner && i == 0 || ch != '.' && ch != '-' && ch != '_') {
			return false
		}
	}
	return true
}

// Format never releases secrets, including on inappropriate fmt verbs.
func (Issuer) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "[GitHub App catalog issuer]") }
func (Snapshot) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[GitHub App catalog snapshot]")
}

// New constructs a default-off issuer. PublicKey must be the separately
// approved public half of the installed App key. Signer's signature is always
// verified against a copy of that key before a JWT can reach GitHub.com.
func New(b Binding, publicKey *rsa.PublicKey, sign LocalRS256Signer, roots *x509.CertPool) (*Issuer, error) {
	if b.AppID <= 0 || b.InstallationID <= 0 || b.OwnerID <= 0 ||
		(b.OwnerType != "User" && b.OwnerType != "Organization") ||
		publicKey == nil || publicKey.N == nil || publicKey.N.Sign() <= 0 ||
		publicKey.N.BitLen() < 2048 || publicKey.N.BitLen() > 8192 ||
		publicKey.N.Bit(0) != 1 || publicKey.E != 65537 || sign == nil || roots == nil {
		return nil, ErrConfiguration
	}
	return &Issuer{
		binding: b, public: rsa.PublicKey{N: new(big.Int).Set(publicKey.N), E: publicKey.E},
		sign: sign, now: time.Now, busy: make(chan struct{}, 1),
		http: &http.Client{
			Timeout: exchangeTime,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				TLSClientConfig:       &tls.Config{ServerName: officialHost, RootCAs: roots.Clone(), MinVersion: tls.VersionTLS12},
				DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
				ResponseHeaderTimeout: 8 * time.Second, MaxResponseHeaderBytes: 1 << 20,
			},
		},
	}, nil
}

// CloseIdleConnections releases only this issuer's idle HTTP connections.
func (i *Issuer) CloseIdleConnections() {
	if i != nil && i.http != nil {
		i.http.CloseIdleConnections()
	}
}

func (i *Issuer) jwt(ctx context.Context, now time.Time) (string, error) {
	if now.IsZero() || now.Unix() <= 60 || ctx.Err() != nil {
		return "", ErrUnavailable
	}
	claims := struct {
		Issuer  string `json:"iss"`
		Issued  int64  `json:"iat"`
		Expires int64  `json:"exp"`
	}{strconv.FormatInt(i.binding.AppID, 10), now.Add(-60 * time.Second).Unix(), now.Add(2 * time.Minute).Unix()}
	body, err := json.Marshal(claims)
	if err != nil {
		return "", ErrUnavailable
	}
	enc := base64.RawURLEncoding
	signed := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(body)
	digest := sha256.Sum256([]byte(signed))
	sig, err := i.sign(ctx, digest)
	if err != nil || ctx.Err() != nil || len(sig) != i.public.Size() ||
		rsa.VerifyPKCS1v15(&i.public, crypto.SHA256, digest[:], sig) != nil {
		return "", ErrUnavailable
	}
	return signed + "." + enc.EncodeToString(sig), nil
}

// Mint verifies current App/installation/account identity, then requests a
// tenant-bounded metadata-only token once. It never follows redirects or
// uses an upstream URL and never accepts a raw token from the constructor.
// Requires a dedicated App and a selected-repositories installation.
func (i *Issuer) Mint(ctx context.Context) (*Snapshot, error) {
	ctx, release, err := i.begin(ctx, exchangeTime)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer release()
	return i.mint(ctx)
}

func (i *Issuer) begin(ctx context.Context, timeout time.Duration) (context.Context, func(), error) {
	if i == nil || i.http == nil || i.now == nil || i.busy == nil || ctx == nil || ctx.Err() != nil {
		return nil, nil, ErrUnavailable
	}
	select {
	case i.busy <- struct{}{}:
	default:
		return nil, nil, ErrUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, timeout)
	return bounded, func() { cancel(); <-i.busy }, nil
}

// mint operates only while the channel lease from begin is held.
func (i *Issuer) mint(ctx context.Context) (*Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, exchangeTime)
	defer cancel()
	start := i.now()
	jwt, err := i.jwt(ctx, start)
	if err != nil {
		return nil, ErrUnavailable
	}
	installPath := "/app/installations/" + strconv.FormatInt(i.binding.InstallationID, 10)
	rawInstall, err := i.exchange(ctx, http.MethodGet, installPath, jwt, "", http.StatusOK)
	if err != nil || !checkedInstallation(rawInstall, i.binding) {
		return nil, ErrUnavailable
	}
	rawToken, err := i.exchange(ctx, http.MethodPost, installPath+"/access_tokens", jwt, `{"permissions":{"metadata":"read"}}`, http.StatusCreated)
	if err != nil {
		return nil, ErrUnavailable
	}
	snapshot, ok := checkedToken(rawToken, i.binding, start, i.now)
	if !ok || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	return snapshot, nil
}

func (i *Issuer) exchange(ctx context.Context, method, path, jwt, body string, status int) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	var payload io.Reader
	if body != "" {
		payload = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+officialHost+path, payload)
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	result, err := i.readResponse(req, status)
	return result.body, err
}

type apiResponse struct {
	body  []byte
	links []string
}

func (i *Issuer) readResponse(req *http.Request, status int) (apiResponse, error) {
	res, err := i.http.Do(req)
	if err != nil {
		return apiResponse{}, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != status || res.Header.Get("Retry-After") != "" || res.Header.Get("X-RateLimit-Remaining") == "0" ||
		res.ContentLength > maxBody {
		return apiResponse{}, ErrUnavailable
	}
	buf, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil || len(buf) > maxBody || req.Context().Err() != nil {
		return apiResponse{}, ErrUnavailable
	}
	var links []string
	for name, values := range res.Header {
		if strings.EqualFold(name, "Link") {
			if len(values) == 0 {
				return apiResponse{}, ErrUnavailable
			}
			links = append(links, values...)
		}
	}
	return apiResponse{body: buf, links: links}, nil
}

type fields map[string]json.RawMessage

func object(raw []byte) (fields, bool) {
	if len(raw) > maxBody || !utf8.Valid(raw) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if first, err := d.Token(); err != nil || first != json.Delim('{') {
		return nil, false
	}
	m := fields{}
	for d.More() {
		k, err := d.Token()
		name, ok := k.(string)
		if err != nil || !ok || name == "" || len(name) > 128 || len(m) >= 128 {
			return nil, false
		}
		for old := range m {
			if strings.EqualFold(old, name) {
				return nil, false
			}
		}
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return nil, false
		}
		m[name] = raw
	}
	if last, err := d.Token(); err != nil || last != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return nil, false
	}
	return m, true
}

func exactString(raw json.RawMessage, want string) bool {
	var value string
	return json.Unmarshal(raw, &value) == nil && value == want
}

func numericID(raw json.RawMessage, want int64) bool {
	var value int64
	return json.Unmarshal(raw, &value) == nil && value == want
}

func metadataReadOnly(raw json.RawMessage) bool {
	m, ok := object(raw)
	return ok && len(m) == 1 && exactString(m["metadata"], "read")
}

func checkedInstallation(raw []byte, b Binding) bool {
	m, ok := object(raw)
	if !ok || !numericID(m["id"], b.InstallationID) || !numericID(m["app_id"], b.AppID) ||
		!numericID(m["target_id"], b.OwnerID) || !exactString(m["target_type"], b.OwnerType) ||
		strings.TrimSpace(string(m["suspended_at"])) != "null" ||
		!exactString(m["repository_selection"], "selected") || !metadataReadOnly(m["permissions"]) {
		return false
	}
	account, ok := object(m["account"])
	return ok && numericID(account["id"], b.OwnerID)
}

func validBearer(s string) bool {
	if len(s) < 20 || len(s) > 16384 {
		return false
	}
	// Opaque token syntax only. Provenance comes from the official JWT
	// exchange, not a prefix or classification guessed from its text.
	return !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '-' || r == '_' || r == '.')
	})
}

func checkedToken(raw []byte, b Binding, start time.Time, clock func() time.Time) (*Snapshot, bool) {
	now := clock()
	m, ok := object(raw)
	if !ok || now.UTC().Before(start.UTC()) || !metadataReadOnly(m["permissions"]) ||
		!exactString(m["repository_selection"], "selected") {
		return nil, false
	}
	var token, expiry string
	if json.Unmarshal(m["token"], &token) != nil || !validBearer(token) ||
		json.Unmarshal(m["expires_at"], &expiry) != nil {
		return nil, false
	}
	expires, err := time.Parse(time.RFC3339, expiry)
	if err != nil || expires.Format(time.RFC3339) != expiry || !expires.After(now.Add(time.Minute)) ||
		expires.After(start.Add(61*time.Minute)) {
		return nil, false
	}
	snapshot := &Snapshot{binding: b, observed: start, expires: expires, deadline: now.Add(expires.Sub(now))}
	snapshot.attach = func(r *http.Request) error {
		if !snapshot.current(r.Context(), clock()) {
			return ErrUnavailable
		}
		r.Header.Set("Authorization", "Bearer "+token)
		return nil
	}
	return snapshot, true
}
