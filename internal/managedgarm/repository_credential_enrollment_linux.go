//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"
)

// CredentialEnrollmentReceipt is an authenticated root-operator journal
// record. The stock server does not reveal its App payload on GET; we retain
// the original typed POST's payload hash and exact returned revision instead.
// It is never synthesized from a matching credential name or later GET.
type CredentialEnrollmentReceipt struct {
	PlanSHA256, PayloadSHA256, ControllerID, Generation, AppPublicKeySHA256 string
	AppID, InstallationID                                                   int64
	CredentialID                                                            uint64
	CredentialUpdatedAt                                                     time.Time
	PostValidated                                                           bool
}
type credentialEnrollmentAttempt struct {
	PlanSHA256, PayloadSHA256, ControllerID, Generation, AppPublicKeySHA256 string
	AppID, InstallationID                                                   int64
}
type credentialEnrollmentRequest struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	AuthType string `json:"auth_type"`
	App      struct {
		AppID           int64  `json:"app_id"`
		InstallationID  int64  `json:"installation_id"`
		PrivateKeyBytes []byte `json:"private_key_bytes"`
	} `json:"app"`
}

func credentialEnrollmentHash(p RepositoryEnrollment) string {
	p.CredentialID = 0
	p.CredentialUpdatedAt = time.Time{}
	return enrollmentHash(p)
}
func credentialEnrollmentPaths(p RepositoryEnrollment) (string, string) {
	base := fmt.Sprintf("native-credential-%x", sha256.Sum256([]byte("native-credential/v1\x00"+p.ControllerID)))
	return base + "-attempt.json", base + "-receipt.json"
}
func credentialAttemptBinding(p RepositoryEnrollment, hash string) credentialEnrollmentAttempt {
	return credentialEnrollmentAttempt{credentialEnrollmentHash(p), hash, p.ControllerID, p.Generation, p.AppPublicKeySHA256, p.AppID, p.InstallationID}
}
func readCredentialEnrollmentReceipt(f *bootstrapFiles, p RepositoryEnrollment) (CredentialEnrollmentReceipt, error) {
	a, b := credentialEnrollmentPaths(p)
	var receipt CredentialEnrollmentReceipt
	if e := f.read(b, &receipt); e != nil {
		return receipt, e
	}
	var attempt credentialEnrollmentAttempt
	if f.read(a, &attempt) != nil || !digest.MatchString(attempt.PayloadSHA256) ||
		attempt != credentialAttemptBinding(p, attempt.PayloadSHA256) ||
		receipt.PlanSHA256 != attempt.PlanSHA256 || receipt.PayloadSHA256 != attempt.PayloadSHA256 ||
		receipt.ControllerID != attempt.ControllerID || receipt.Generation != attempt.Generation ||
		receipt.AppPublicKeySHA256 != attempt.AppPublicKeySHA256 || receipt.AppID != attempt.AppID ||
		receipt.InstallationID != attempt.InstallationID || !receipt.PostValidated ||
		receipt.CredentialID == 0 || receipt.CredentialID >= 1<<53 || receipt.CredentialUpdatedAt.IsZero() {
		return receipt, ErrBoundary
	}
	return receipt, nil
}
func verifyCredentialReceipt(f *bootstrapFiles, p RepositoryEnrollment) error {
	rec, e := readCredentialEnrollmentReceipt(f, p)
	if e != nil || rec.CredentialID != p.CredentialID || !rec.CredentialUpdatedAt.Equal(p.CredentialUpdatedAt) {
		return ErrBoundary
	}
	return nil
}
func verifyEnrollmentEmptyCapacity(ctx context.Context, x enrollmentExchange) error {
	for _, path := range []string{"/api/v1/pools", "/api/v1/instances", "/api/v1/scalesets"} {
		raw, e := x(ctx, http.MethodGet, path, nil, true)
		rows, de := enrollmentArray(raw)
		if e != nil || de != nil || len(rows) != 0 {
			return ErrBoundary
		}
	}
	return nil
}
func verifyCredentialInventory(ctx context.Context, p RepositoryEnrollment, empty bool, x enrollmentExchange) error {
	raw, e := x(ctx, http.MethodGet, "/api/v1/github/credentials", nil, true)
	// Stock v0.2.2 ListCredentials declares a nil slice before appending.
	// Only the empty initial credential collection may encode that as null.
	// Confirmed readback must contain the exact single credential, and no
	// other collection reader accepts null as an empty inventory.
	if e == nil && empty && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	rows, de := enrollmentArray(raw)
	if e != nil || de != nil {
		return ErrBoundary
	}
	if empty && len(rows) == 0 {
		return nil
	}
	if empty || len(rows) != 1 || !enrollmentCredential(rows[0], p) {
		return ErrBoundary
	}
	return nil
}
func verifyCredentialReadback(ctx context.Context, p RepositoryEnrollment, receipt CredentialEnrollmentReceipt, x enrollmentExchange) error {
	p.CredentialID = receipt.CredentialID
	p.CredentialUpdatedAt = receipt.CredentialUpdatedAt
	if enrollmentStockController(ctx, p, x) != nil || verifyCredentialInventory(ctx, p, false, x) != nil || verifyEnrollmentEmptyCapacity(ctx, x) != nil {
		return ErrBoundary
	}
	return nil
}
func enrollCredential(ctx context.Context, f *bootstrapFiles, p RepositoryEnrollment, key *rsa.PrivateKey, x enrollmentExchange, proof func(context.Context, RepositoryEnrollment, *rsa.PrivateKey) error) (CredentialEnrollmentReceipt, error) {
	var empty CredentialEnrollmentReceipt
	if !p.validBase() || p.CredentialID != 0 || !p.CredentialUpdatedAt.IsZero() || ctx == nil || ctx.Err() != nil || key == nil || proof == nil {
		return empty, ErrBoundary
	}
	pub, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if e != nil || fmt.Sprintf("%x", sha256.Sum256(pub)) != p.AppPublicKeySHA256 || key.N.BitLen() < 2048 || key.E != 65537 || key.Validate() != nil {
		return empty, ErrBoundary
	}
	if proof(ctx, p, key) != nil || enrollmentControllerIdentity(ctx, p, x) != nil || verifyEnrollmentEmptyCapacity(ctx, x) != nil {
		return empty, ErrBoundary
	}
	raw, e := x(ctx, http.MethodGet, "/api/v1/repositories", nil, true)
	repos, de := enrollmentArray(raw)
	if e != nil || de != nil || len(repos) != 0 {
		return empty, ErrBoundary
	}
	rec, e := readCredentialEnrollmentReceipt(f, p)
	if e == nil {
		if verifyCredentialReadback(ctx, p, rec, x) != nil {
			return empty, ErrBoundary
		}
		return rec, nil
	}
	if !errors.Is(e, os.ErrNotExist) || verifyCredentialInventory(ctx, p, true, x) != nil {
		return empty, ErrBoundary
	}
	// The native default endpoint name/authority must be independently read
	// before spending the one-shot credential journal. A successful original
	// receipt retains its existing readback semantics; a rejected preflight
	// does not create or remove any journal file and cannot authorize replay.
	if e := verifyCredentialEndpoint(ctx, p, x); e != nil {
		return empty, e
	}
	// The exact same already SPKI-verified key is used for the GitHub App proof
	// and for the native payload. Stock v0.2.2 specifically accepts PKCS#1 PEM.
	req := credentialEnrollmentRequest{Name: p.CredentialName, Endpoint: p.ForgeEndpoint, AuthType: "app"}
	req.App.AppID = p.AppID
	req.App.InstallationID = p.InstallationID
	der := x509.MarshalPKCS1PrivateKey(key)
	defer clear(der)
	req.App.PrivateKeyBytes = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})
	defer clear(req.App.PrivateKeyBytes)
	serialized, e := json.Marshal(req)
	if e != nil {
		return empty, ErrBoundary
	}
	payloadHash := fmt.Sprintf("%x", sha256.Sum256(serialized))
	clear(serialized)
	attempt := credentialAttemptBinding(p, payloadHash)
	attemptFile, receiptFile := credentialEnrollmentPaths(p)
	if ctx.Err() != nil || f.create(attemptFile, attempt) != nil {
		return empty, ErrBoundary
	}
	raw, e = x(ctx, http.MethodPost, "/api/v1/github/credentials", req, false)
	fields, de := keyedJSONObject(raw, true)
	var stockID uint64
	var stockRevision time.Time
	if e != nil || de != nil || json.Unmarshal(fields["id"], &stockID) != nil || stockID == 0 || stockID >= 1<<53 ||
		json.Unmarshal(fields["updated_at"], &stockRevision) != nil || stockRevision.IsZero() {
		return empty, ErrBoundary
	}
	p.CredentialID = stockID
	p.CredentialUpdatedAt = stockRevision
	rec = CredentialEnrollmentReceipt{attempt.PlanSHA256, attempt.PayloadSHA256, attempt.ControllerID, attempt.Generation, attempt.AppPublicKeySHA256, attempt.AppID, attempt.InstallationID, stockID, stockRevision, enrollmentCredential(raw, p)}
	// Even a malformed acknowledged revision must remain held, without re-post.
	if f.create(receiptFile, rec) != nil || !rec.PostValidated || verifyCredentialReadback(ctx, p, rec, x) != nil || proof(ctx, p, key) != nil {
		return empty, ErrBoundary
	}
	return rec, nil
}

// EnrollReviewedCredential is a distinct root-only command. No raw administrator
// API is exported. Its durable receipt is mandatory before native repository
// creation and cannot be minted from independently asserted stock IDs.
func EnrollReviewedCredential(ctx context.Context, p RepositoryEnrollment) (out CredentialEnrollmentReceipt, err error) {
	if os.Geteuid() != 0 || ctx == nil || !p.validBase() || p.CredentialID != 0 || !p.CredentialUpdatedAt.IsZero() {
		return out, ErrBoundary
	}
	key, e := readEnrollmentAppKey(p)
	if e != nil {
		return out, ErrBoundary
	}
	err = withEnrollmentSession(ctx, p, func(runCtx context.Context, f *bootstrapFiles, x enrollmentExchange) error {
		out, e = enrollCredential(runCtx, f, p, key, x, verifyEnrollmentAppWithKey)
		return e
	})
	return
}
