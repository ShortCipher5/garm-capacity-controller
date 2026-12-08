package githubappcatalog

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const (
	validInstallation = `{"id":42,"app_id":12,"target_id":926,"target_type":"Organization","account":{"id":926},"suspended_at":null,"repository_selection":"selected","permissions":{"metadata":"read"},"access_tokens_url":"https://ignored.invalid"}`
	testBearer        = "synthetic-catalog-only-authorizer"
	testEpoch         = 1767360000
)

func fixtureToken(t time.Time) string {
	return fmt.Sprintf(`{"token":%q,"expires_at":%q,"permissions":{"metadata":"read"},"repository_selection":"selected"}`, testBearer, t.UTC().Format(time.RFC3339))
}

func fixtureResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func fixtureIssuer(t *testing.T, key *rsa.PrivateKey, tr fixtureTransport) *Issuer {
	t.Helper()
	i, err := New(
		Binding{AppID: 12, InstallationID: 42, OwnerID: 926, OwnerType: "Organization"},
		&key.PublicKey,
		func(_ context.Context, sum [sha256.Size]byte) ([]byte, error) {
			return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		}, x509.NewCertPool())
	if err != nil {
		t.Fatal(err)
	}
	i.http.Transport = tr
	i.now = func() time.Time { return time.Unix(testEpoch, 0).UTC() }
	return i
}

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func verifyFixtureJWT(t *testing.T, header string, key *rsa.PublicKey) {
	t.Helper()
	parts := strings.Split(strings.TrimPrefix(header, "Bearer "), ".")
	if !strings.HasPrefix(header, "Bearer ") || len(parts) != 3 {
		t.Fatal("expected an App JWT, not a token")
	}
	codec := base64.RawURLEncoding
	h, e1 := codec.DecodeString(parts[0])
	b, e2 := codec.DecodeString(parts[1])
	sig, e3 := codec.DecodeString(parts[2])
	payload := map[string]any{}
	digest := sha256.Sum256([]byte(strings.Join(parts[:2], ".")))
	if string(h) != `{"alg":"RS256","typ":"JWT"}` || e1 != nil || e2 != nil || e3 != nil ||
		json.Unmarshal(b, &payload) != nil || len(payload) != 3 ||
		payload["iss"] != "12" || payload["iat"] != float64(testEpoch-60) || payload["exp"] != float64(testEpoch+120) ||
		rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) != nil {
		t.Fatal("App JWT did not match signed identity and bounded lifetime")
	}
}

func TestMintExactJWTAndMetadataScope(t *testing.T) {
	key := testKey(t)
	var jwt string
	n := 0
	now := time.Unix(testEpoch, 0).UTC()
	i := fixtureIssuer(t, key, func(req *http.Request) (*http.Response, error) {
		n++
		if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" || (n < 3 && req.URL.RawQuery != "") ||
			req.Header.Get("X-GitHub-Api-Version") != "2026-03-10" ||
			req.Header.Get("Accept") != "application/vnd.github+json" {
			t.Fatal("unexpected API boundary")
		}
		auth := req.Header.Get("Authorization")
		if n == 3 {
			if req.Method != http.MethodGet || req.URL.Path != "/installation/repositories" ||
				req.URL.Query().Get("per_page") != "100" || req.URL.Query().Get("page") != "1" ||
				auth != "Bearer "+testBearer || auth == jwt {
				t.Fatal("catalog read did not receive its narrow credential")
			}
			return fixtureResponse(http.StatusOK, "synthetic read success"), nil
		}
		verifyFixtureJWT(t, auth, &key.PublicKey)
		switch n {
		case 1:
			if req.Method != http.MethodGet || req.URL.Path != "/app/installations/42" || req.Body != nil {
				t.Fatal("did not verify fixed installation first")
			}
			jwt = auth
			return fixtureResponse(http.StatusOK, validInstallation), nil
		case 2:
			if req.Method != http.MethodPost || req.URL.Path != "/app/installations/42/access_tokens" ||
				req.Body == nil || req.Header.Get("Content-Type") != "application/json" || auth != jwt {
				t.Fatal("did not request exact lower-privilege operation with the same App JWT")
			}
			raw, err := io.ReadAll(req.Body)
			if err != nil || string(raw) != `{"permissions":{"metadata":"read"}}` {
				t.Fatal("requested unexpected scope")
			}
			return fixtureResponse(http.StatusCreated, fixtureToken(time.Unix(testEpoch, 0).Add(time.Hour))), nil
		default:
			t.Fatal("unexpected request")
			return nil, ErrUnavailable
		}
	})
	i.now = func() time.Time { return now }
	s, err := i.Mint(context.Background())
	if err != nil || n != 2 || s == nil || s.binding != i.binding ||
		!s.expires.Equal(i.now().Add(time.Hour)) {
		t.Fatal("the exact selected-installation snapshot did not survive issuance")
	}
	type privateValue struct{ snapshot Snapshot }
	type privatePointer struct{ snapshot *Snapshot }
	for _, v := range []any{s, *s, i, *i, privateValue{*s}, privatePointer{s},
		struct{ child privateValue }{privateValue{*s}}} {
		raw, err := json.Marshal(v)
		if err != nil || string(raw) != "{}" {
			t.Fatal("opaque state escaped via JSON")
		}
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q"} {
			if got := fmt.Sprintf(format, v); strings.Contains(got, testBearer) || strings.Contains(got, "synthetic") {
				t.Fatal("opaque state escaped via formatting")
			}
		}
	}
	ctx := context.Background()
	makeReq := func(ctx context.Context, raw string) *http.Request {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-GitHub-Api-Version", apiVersion)
		req.Header.Set("Accept", "application/vnd.github+json")
		return req
	}
	const list = "https://api.github.com/installation/repositories?per_page=100&page=1"
	req := makeReq(ctx, list)
	if err := s.authorizeCatalogRead(req); err != nil {
		t.Fatal("eligible catalog GET had no authorization")
	}
	res, err := i.http.Do(req) // Fixture transport only, never a live call.
	if err != nil || res.StatusCode != http.StatusOK || n != 3 {
		t.Fatal("mocked authorized GET did not complete")
	}
	defer res.Body.Close()
	if raw, err := io.ReadAll(res.Body); err != nil || string(raw) != "synthetic read success" {
		t.Fatal("mocked GET returned unexpected result")
	}
	for _, target := range []string{
		"https://other.invalid/installation/repositories?per_page=100&page=1",
		"https://api.github.com:443/installation/repositories?per_page=100&page=1",
		"https://api.github.com/app/installations/42",
		"https://api.github.com/user/repos",
		"https://api.github.com/installation/repositories?per_page=100&page=1&page=2",
		"https://api.github.com/installation/repositories?per_page=100&page=11",
		"https://api.github.com/repos/owner/name/actions", "https://api.github.com/repos/owner/%2F",
	} {
		other := makeReq(ctx, target)
		if err := s.authorizeCatalogRead(other); err != ErrUnavailable || other.Header.Get("Authorization") != "" {
			t.Fatal("out-of-scope request obtained authorization")
		}
	}
	preexisting := makeReq(ctx, list)
	preexisting.Header["authorization"] = []string{"unrelated"}
	if err := s.authorizeCatalogRead(preexisting); err != ErrUnavailable || preexisting.Header.Get("Authorization") != "" {
		t.Fatal("ambiguous existing authorization overwritten")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.authorizeCatalogRead(makeReq(canceled, list)); err != ErrUnavailable {
		t.Fatal("canceled request obtained authorization")
	}
	now = s.expires
	expired := makeReq(ctx, list)
	if err := s.authorizeCatalogRead(expired); err != ErrUnavailable || expired.Header.Get("Authorization") != "" {
		t.Fatal("expired request obtained authorization")
	}
}

func TestMintRefusesBeforeIssuance(t *testing.T) {
	key := testKey(t)
	for _, tc := range []struct{ name, before, after string }{
		{"different app", `"app_id":12`, `"app_id":13`},
		{"different installation", `"id":42`, `"id":43`},
		{"different target", `"target_id":926`, `"target_id":927`},
		{"different account", `"account":{"id":926}`, `"account":{"id":927}`},
		{"wrong type", `"Organization"`, `"Enterprise"`},
		{"suspended", `"suspended_at":null`, `"suspended_at":"2026-01-01T00:00:00Z"`},
		{"no suspension evidence", `"suspended_at":null,`, ""},
		{"all repositories", `"selected"`, `"all"`},
		{"capability enlargement", `"metadata":"read"`, `"metadata":"read","actions":"write"`},
		{"case-aliased nested account", `"account":{"id":926}`, `"account":{"ID":926,"id":926}`},
		{"number coercion", `"target_id":926`, `"target_id":926.0`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			i := fixtureIssuer(t, key, func(req *http.Request) (*http.Response, error) {
				n++
				if req.Method != http.MethodGet {
					t.Fatal("issued a token for mismatched installation")
				}
				return fixtureResponse(http.StatusOK, strings.Replace(validInstallation, tc.before, tc.after, 1)), nil
			})
			if s, err := i.Mint(context.Background()); s != nil || err != ErrUnavailable || n != 1 {
				t.Fatal("failed closed incorrectly")
			}
		})
	}
}

func TestMintDiscardsUnqualifiedCredentials(t *testing.T) {
	key := testKey(t)
	now := time.Unix(testEpoch, 0)
	ok := fixtureToken(now.Add(time.Hour))
	for _, tc := range []struct{ name, response string }{
		{"nearly expired", fixtureToken(now.Add(time.Minute))},
		{"overlong", fixtureToken(now.Add(62 * time.Minute))},
		{"broader", strings.Replace(ok, `"metadata":"read"`, `"metadata":"read","contents":"read"`, 1)},
		{"missing permission evidence", strings.Replace(ok, `"permissions":{"metadata":"read"},`, "", 1)},
		{"wrong scope", strings.Replace(ok, `"selected"`, `"all"`, 1)},
		{"duplicate token", strings.Replace(ok, `"token":`, `"Token":"fake","token":`, 1)},
		{"empty credential", strings.Replace(ok, testBearer, "", 1)},
		{"malformed credential", strings.Replace(ok, testBearer, `synthetic-catalog-\r\nauthorizer`, 1)},
		{"oversized response", ok + strings.Repeat(" ", maxBody)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			i := fixtureIssuer(t, key, func(req *http.Request) (*http.Response, error) {
				n++
				if req.Method == http.MethodGet {
					return fixtureResponse(http.StatusOK, validInstallation), nil
				}
				return fixtureResponse(http.StatusCreated, tc.response), nil
			})
			if s, err := i.Mint(context.Background()); s != nil || err != ErrUnavailable || n != 2 {
				t.Fatal("unqualified credential was not withheld")
			}
		})
	}
}

func TestMintNoRedirectRateRetryOrSecretErrors(t *testing.T) {
	key := testKey(t)
	for _, tc := range []struct {
		name          string
		post          bool
		status        int
		header, value string
	}{
		{"GET redirect", false, http.StatusFound, "Location", "https://other.invalid/"},
		{"POST redirect", true, http.StatusTemporaryRedirect, "Location", "https://other.invalid/"},
		{"rate hold", false, http.StatusOK, "Retry-After", "2"},
		{"POST forbidden", true, http.StatusForbidden, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := 0
			i := fixtureIssuer(t, key, func(req *http.Request) (*http.Response, error) {
				seen++
				if req.URL.Host != "api.github.com" {
					t.Fatal("credential left the pinned API")
				}
				if tc.post && req.Method == http.MethodGet {
					return fixtureResponse(http.StatusOK, validInstallation), nil
				}
				res := fixtureResponse(tc.status, testBearer)
				if tc.header != "" {
					res.Header.Set(tc.header, tc.value)
				}
				return res, nil
			})
			n := 1
			if tc.post {
				n = 2
			}
			if s, err := i.Mint(context.Background()); s != nil || err != ErrUnavailable || seen != n {
				t.Fatal("unexpected response, retry, or secret-bearing error")
			}
		})
	}
}

func TestMintSignerPinAndCancellationBeforePost(t *testing.T) {
	key := testKey(t)
	other := testKey(t)
	n := 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	i := fixtureIssuer(t, key, func(req *http.Request) (*http.Response, error) {
		n++
		if req.Method != http.MethodGet {
			t.Fatal("credential issued after cancellation")
		}
		cancel()
		return fixtureResponse(http.StatusOK, validInstallation), nil
	})
	original := i.sign
	i.sign = func(_ context.Context, sum [sha256.Size]byte) ([]byte, error) {
		return rsa.SignPKCS1v15(rand.Reader, other, crypto.SHA256, sum[:])
	}
	if s, err := i.Mint(context.Background()); s != nil || err != ErrUnavailable || n != 0 {
		t.Fatal("wrong App signing key reached the transport")
	}
	i.sign = func(context.Context, [sha256.Size]byte) ([]byte, error) { return nil, errors.New(testBearer) }
	if s, err := i.Mint(context.Background()); s != nil || err != ErrUnavailable || n != 0 {
		t.Fatal("signer secret escaped or crossed the transport")
	}
	i.sign = original
	if s, err := i.Mint(ctx); s != nil || err != ErrUnavailable || n != 1 {
		t.Fatal("canceled exchange delivered a credential")
	}
	if s, err := i.Mint(ctx); s != nil || err != ErrUnavailable || n != 1 {
		t.Fatal("pre-canceled exchange reached the transport")
	}
}

func TestNewPinsOnlyTrustedTransportAndReviewedConfiguration(t *testing.T) {
	key := testKey(t)
	b := Binding{AppID: 12, InstallationID: 42, OwnerID: 926, OwnerType: "Organization"}
	sign := func(context.Context, [sha256.Size]byte) ([]byte, error) { return nil, nil }
	root := x509.NewCertPool()
	i, err := New(b, &key.PublicKey, sign, root)
	if err != nil {
		t.Fatal(err)
	}
	cfg, ok := i.http.Transport.(*http.Transport)
	if !ok || cfg.Proxy != nil || cfg.TLSClientConfig.ServerName != "api.github.com" ||
		cfg.TLSClientConfig.InsecureSkipVerify || cfg.TLSClientConfig.RootCAs == root ||
		cfg.TLSClientConfig.MinVersion < tls.VersionTLS12 || i.public.N == key.PublicKey.N ||
		i.http.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("transport or trust is not independently pinned")
	}
	for _, tc := range []Binding{{}, {AppID: 12, InstallationID: 0, OwnerID: 926, OwnerType: "User"},
		{AppID: 12, InstallationID: 42, OwnerID: 926, OwnerType: "Enterprise"}} {
		if i, err := New(tc, &key.PublicKey, sign, root); i != nil || err != ErrConfiguration {
			t.Fatal("invalid binding enabled an issuer")
		}
	}
	if i, err := New(b, &key.PublicKey, nil, root); i != nil || err != ErrConfiguration {
		t.Fatal("unconfigured signer enabled an issuer")
	}
}
