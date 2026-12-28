//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type appEnrollmentExchange func(context.Context, string, string, string, []byte, int) ([]byte, error)

func readEnrollmentAppKey(p RepositoryEnrollment) (*rsa.PrivateKey, error) {
	if !p.validBase() || ValidateSupervisorFilePath(p.AppKeyFile) != nil {
		return nil, ErrBoundary
	}
	raw, e := securefiles.Read(p.AppKeyFile, 32768)
	if e != nil {
		return nil, ErrBoundary
	}
	defer clear(raw)
	block, rest := pem.Decode(raw)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrBoundary
	}
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, e = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, e = x509.ParsePKCS8PrivateKey(block.Bytes)
		key, _ = parsed.(*rsa.PrivateKey)
	default:
		return nil, ErrBoundary
	}
	if e != nil || key == nil || key.N.BitLen() < 2048 || key.N.BitLen() > 8192 || key.E != 65537 || key.Validate() != nil {
		return nil, ErrBoundary
	}
	pub, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if e != nil || fmt.Sprintf("%x", sha256.Sum256(pub)) != p.AppPublicKeySHA256 {
		return nil, ErrBoundary
	}
	return key, nil
}
func verifyEnrollmentApp(ctx context.Context, p RepositoryEnrollment) error {
	key, e := readEnrollmentAppKey(p)
	if e != nil {
		return ErrBoundary
	}
	return verifyEnrollmentAppWithKey(ctx, p, key)
}
func verifyEnrollmentAppWithKey(ctx context.Context, p RepositoryEnrollment, key *rsa.PrivateKey) error {
	now := time.Now()
	claims, _ := json.Marshal(struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}{strconv.FormatInt(p.AppID, 10), now.Add(-time.Minute).Unix(), now.Add(2 * time.Minute).Unix()})
	enc := base64.RawURLEncoding
	base := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(claims)
	hash := sha256.Sum256([]byte(base))
	sig, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if e != nil {
		return ErrBoundary
	}
	jwt := base + "." + enc.EncodeToString(sig)
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{ServerName: "api.github.com", MinVersion: tls.VersionTLS12}, ResponseHeaderTimeout: 8 * time.Second, MaxResponseHeaderBytes: 1 << 20}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrBoundary }}
	exchange := func(ctx context.Context, method, path, token string, body []byte, status int) ([]byte, error) {
		req, e := http.NewRequestWithContext(ctx, method, "https://api.github.com"+path, bytes.NewReader(body))
		if e != nil {
			return nil, ErrBoundary
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2026-03-10")
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		response, e := client.Do(req)
		if e != nil {
			return nil, ErrBoundary
		}
		defer response.Body.Close()
		if response.StatusCode != status || response.Header.Get("Link") != "" {
			return nil, ErrBoundary
		}
		raw, e := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		if e != nil || len(raw) > 1<<20 {
			return nil, ErrBoundary
		}
		return raw, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	return verifyEnrollmentAppScope(ctx, p, jwt, exchange)
}

func verifyEnrollmentAppScope(ctx context.Context, p RepositoryEnrollment, jwt string, x appEnrollmentExchange) error {
	path := "/app/installations/" + strconv.FormatInt(p.InstallationID, 10)
	raw, e := x(ctx, http.MethodGet, path, jwt, nil, 200)
	f, de := keyedJSONObject(raw, true)
	account, ae := keyedJSONObject(f["account"], true)
	permissions, pe := keyedJSONObject(f["permissions"], true)
	if e != nil || de != nil || ae != nil || pe != nil || !enrollmentNumber(f, "id", uint64(p.InstallationID)) ||
		!enrollmentNumber(f, "app_id", uint64(p.AppID)) || !enrollmentNumber(f, "target_id", uint64(p.OwnerID)) ||
		!enrollmentText(f, "target_type", p.OwnerType) || !enrollmentText(f, "repository_selection", "selected") ||
		strings.TrimSpace(string(f["suspended_at"])) != "null" || !enrollmentNumber(account, "id", uint64(p.OwnerID)) ||
		!enrollmentText(account, "login", p.Owner) || !enrollmentText(permissions, "metadata", "read") {
		return ErrBoundary
	}
	// Request a metadata-only token across the entire selected installation;
	// never pass repository_ids, which could hide an excessive install scope.
	raw, e = x(ctx, http.MethodPost, path+"/access_tokens", jwt, []byte(`{"permissions":{"metadata":"read"}}`), 201)
	f, de = keyedJSONObject(raw, true)
	permissions, pe = keyedJSONObject(f["permissions"], true)
	var token string
	var expiry time.Time
	if e != nil || de != nil || pe != nil || len(permissions) != 1 || !enrollmentText(permissions, "metadata", "read") ||
		!enrollmentText(f, "repository_selection", "selected") || json.Unmarshal(f["expires_at"], &expiry) != nil ||
		!expiry.After(time.Now().Add(time.Minute)) || expiry.After(time.Now().Add(61*time.Minute)) ||
		json.Unmarshal(f["token"], &token) != nil || len(token) < 20 || len(token) > 16384 || strings.ContainsFunc(token, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.')
	}) {
		return ErrBoundary
	}
	raw, e = x(ctx, http.MethodGet, "/installation/repositories?per_page=100&page=1", token, nil, 200)
	f, de = keyedJSONObject(raw, true)
	repos, re := enrollmentArray(f["repositories"])
	if e != nil || de != nil || re != nil || !enrollmentNumber(f, "total_count", 2) || len(repos) != 2 {
		return ErrBoundary
	}
	expected := map[int64]string{}
	for _, r := range p.Repositories {
		expected[r.ID] = r.Name
	}
	for _, repo := range repos {
		obj, e := keyedJSONObject(repo, true)
		var id int64
		if e != nil || json.Unmarshal(obj["id"], &id) != nil {
			return ErrBoundary
		}
		name, ok := expected[id]
		own, e := keyedJSONObject(obj["owner"], true)
		if !ok || e != nil || !enrollmentNumber(own, "id", uint64(p.OwnerID)) || !enrollmentText(own, "login", p.Owner) ||
			!enrollmentText(obj, "name", name) || !enrollmentText(obj, "full_name", p.Owner+"/"+name) {
			return ErrBoundary
		}
		for field, want := range map[string]bool{"private": true, "archived": false, "disabled": false} {
			var b *bool
			if json.Unmarshal(obj[field], &b) != nil || b == nil || *b != want {
				return ErrBoundary
			}
		}
		delete(expected, id)
	}
	if len(expected) != 0 || ctx.Err() != nil || !expiry.After(time.Now()) {
		return ErrBoundary
	}
	return nil
}
