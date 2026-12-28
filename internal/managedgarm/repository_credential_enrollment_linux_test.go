//go:build linux

package managedgarm

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func credentialEnrollmentFixture(t *testing.T, key *rsa.PrivateKey) (RepositoryEnrollment, *bootstrapFiles) {
	t.Helper()
	p, f := enrollmentFixture(t)
	a, b := credentialEnrollmentPaths(p)
	if f.root.Remove(a) != nil || f.root.Remove(b) != nil {
		t.Fatal("fixture remove")
	}
	p.CredentialID = 0
	p.CredentialUpdatedAt = time.Time{}
	pub, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	p.AppPublicKeySHA256 = fmt.Sprintf("%x", sha256.Sum256(pub))
	return p, f
}

func TestReviewedCredentialOriginAndAmbiguousHold(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"", "null-empty", "null-on-readback", "other-null", "lost-before", "lost-after", "wrong-ack", "extra-existing", "global-instance", "proof-rejected"} {
		t.Run(mode, func(t *testing.T) {
			p, f := credentialEnrollmentFixture(t, key)
			endpoint := map[string]any{"name": p.ForgeEndpoint, "endpoint_type": "github", "base_url": "https://github.com", "api_base_url": "https://api.github.com"}
			revision := time.Date(2026, 2, 2, 1, 1, 1, 0, time.UTC)
			row := map[string]any{"id": 6, "name": p.CredentialName, "endpoint": endpoint, "forge_type": "github", "auth-type": "app", "updated_at": revision}
			posts := 0
			stored := false
			var payloadHash string
			x := func(ctx context.Context, method, path string, body any, complete bool) ([]byte, error) {
				if method == http.MethodPost {
					posts++
					if path != "/api/v1/github/credentials" || complete || posts != 1 {
						t.Fatal("unexpected create")
					}
					req, ok := body.(credentialEnrollmentRequest)
					if !ok || req.App.AppID != p.AppID || req.App.InstallationID != p.InstallationID || req.Name != p.CredentialName || req.Endpoint != p.ForgeEndpoint || req.AuthType != "app" {
						t.Fatal("wrong typed payload")
					}
					raw, err := json.Marshal(req)
					if err != nil {
						t.Fatal(err)
					}
					payloadHash = fmt.Sprintf("%x", sha256.Sum256(raw))
					clear(raw)
					block, _ := pem.Decode(req.App.PrivateKeyBytes)
					if block == nil || block.Type != "RSA PRIVATE KEY" {
						t.Fatal("wrong key encoding")
					}
					actual, e := x509.ParsePKCS1PrivateKey(block.Bytes)
					if e != nil || !actual.Equal(key) {
						t.Fatal("wrong payload key")
					}
					if mode == "lost-before" {
						return nil, ErrBoundary
					}
					stored = true
					if mode == "lost-after" {
						return nil, ErrBoundary
					}
					if mode == "wrong-ack" {
						row["auth-type"] = "pat"
					}
					return json.Marshal(row)
				}
				switch path {
				case "/api/v1/controller":
					return json.Marshal(map[string]string{"controller_id": p.ControllerID, "version": "0.2.2"})
				case "/api/v1/pools", "/api/v1/repositories", "/api/v1/scalesets", "/api/v1/instances":
					if !complete {
						t.Fatal("incomplete inventory")
					}
					if mode == "other-null" && path == "/api/v1/pools" {
						return []byte("null"), nil
					}
					if mode == "global-instance" && path == "/api/v1/instances" {
						return []byte(`[{"id":"unexpected"}]`), nil
					}
					return []byte("[]"), nil
				case "/api/v1/github/credentials":
					if !complete {
						t.Fatal("incomplete credential inventory")
					}
					if mode == "null-on-readback" && stored {
						return []byte("null"), nil
					}
					if mode == "null-empty" && !stored {
						return []byte(" null\n"), nil
					}
					if stored || mode == "extra-existing" {
						return json.Marshal([]any{row})
					}
					return []byte("[]"), nil
				case "/api/v1/github/credentials/6":
					if !stored {
						return nil, ErrBoundary
					}
					return json.Marshal(row)
				default:
					t.Fatal("unexpected path", path)
				}
				return nil, ErrBoundary
			}
			proof := func(ctx context.Context, p RepositoryEnrollment, actual *rsa.PrivateKey) error {
				if !actual.Equal(key) {
					t.Fatal("App proof differs from native key")
				}
				if mode == "proof-rejected" {
					return ErrBoundary
				}
				return nil
			}
			for i := 0; i < 2; i++ {
				receipt, e := enrollCredential(context.Background(), f, p, key, x, proof)
				if mode == "" || mode == "null-empty" {
					if e != nil || receipt.CredentialID != 6 || !receipt.CredentialUpdatedAt.Equal(revision) || receipt.AppID != p.AppID || receipt.InstallationID != p.InstallationID || receipt.AppPublicKeySHA256 != p.AppPublicKeySHA256 || receipt.PayloadSHA256 != payloadHash || !digest.MatchString(receipt.PayloadSHA256) {
						t.Fatal("bad retained creation receipt", e)
					}
					withPin := p
					withPin.CredentialID = receipt.CredentialID
					withPin.CredentialUpdatedAt = receipt.CredentialUpdatedAt
					if verifyCredentialReceipt(f, withPin) != nil {
						t.Fatal("receipt verification rejected")
					}
					withPin.AppID++
					if verifyCredentialReceipt(f, withPin) == nil {
						t.Fatal("receipt reused for another App")
					}
				} else if e == nil {
					t.Fatal("bad receipt accepted")
				}
			}
			want := 1
			if mode == "extra-existing" || mode == "global-instance" || mode == "proof-rejected" || mode == "other-null" {
				want = 0
			}
			if posts != want {
				t.Fatal("credential re-post", posts)
			}
		})
	}
}
func TestReviewedRepositoryRejectsMissingOrWrongCredentialCreationReceipt(t *testing.T) {
	for _, mode := range []string{"absent", "wrong-app", "wrong-installation", "wrong-spki", "wrong-stock-id", "wrong-stock-revision", "wrong-generation", "wrong-payload"} {
		t.Run(mode, func(t *testing.T) {
			p, f := enrollmentFixture(t)
			_, b := credentialEnrollmentPaths(p)
			switch mode {
			case "absent":
				if f.root.Remove(b) != nil {
					t.Fatal("fixture")
				}
			case "wrong-app":
				p.AppID++
			case "wrong-installation":
				p.InstallationID++
			case "wrong-stock-id":
				p.CredentialID++
			case "wrong-stock-revision":
				p.CredentialUpdatedAt = p.CredentialUpdatedAt.Add(time.Second)
			case "wrong-spki":
				p.AppPublicKeySHA256 = fmt.Sprintf("%064d", 1)
			case "wrong-generation":
				p.Generation = fmt.Sprintf("%064d", 2)
			case "wrong-payload":
				var r CredentialEnrollmentReceipt
				if f.read(b, &r) != nil || f.root.Remove(b) != nil {
					t.Fatal("fixture")
				}
				r.PayloadSHA256 = fmt.Sprintf("%064d", 3)
				if f.create(b, r) != nil {
					t.Fatal("fixture")
				}
			}
			x := func(context.Context, string, string, any, bool) ([]byte, error) {
				t.Fatal("missing credential provenance reached native endpoint")
				return nil, ErrBoundary
			}
			if _, e := enrollRepositories(context.Background(), f, p, x, func(context.Context, RepositoryEnrollment) error { return nil }); e == nil {
				t.Fatal("unproven credential accepted")
			}
		})
	}
}

func TestReviewedCredentialPostRechecksAndCannotExtendOriginalDeadline(t *testing.T) {
	now := time.Now()
	original := now.Add(time.Minute)
	calls := 0
	ctx, cancel, err := boundReviewedCredentialPost(context.Background(), original, func() (time.Time, error) { calls++; return now.Add(time.Hour), nil })
	if err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	defer cancel()
	deadline, _ := ctx.Deadline()
	if !deadline.Equal(original) {
		t.Fatal("refreshed review extended operation", deadline)
	}
	if _, _, err := boundReviewedCredentialPost(context.Background(), original, func() (time.Time, error) { return time.Time{}, ErrBoundary }); err == nil {
		t.Fatal("unverified route allowed")
	}
	if _, _, err := boundReviewedCredentialPost(context.Background(), now.Add(-time.Second), func() (time.Time, error) { t.Fatal("expired operation revalidated"); return now, nil }); err == nil {
		t.Fatal("expired operation accepted")
	}
	short := time.Now().Add(20 * time.Millisecond)
	if _, _, err := boundReviewedCredentialPost(context.Background(), short, func() (time.Time, error) { time.Sleep(30 * time.Millisecond); return time.Now().Add(time.Hour), nil }); err == nil {
		t.Fatal("operation expired during recheck accepted")
	}
}
