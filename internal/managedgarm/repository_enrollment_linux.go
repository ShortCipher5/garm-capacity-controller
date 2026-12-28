//go:build linux

package managedgarm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// RepositoryEnrollment is an independently reviewed, root-owned site plan.
// The native stock credential pin must come from the actual App credential
// commissioning receipt: stock deliberately never exposes its private payload.
// No repository is activated, no pools are created, and no webhook is installed.
type RepositoryEnrollment struct {
	Boundary                                         Specification
	Generation, ControllerID                         string
	AppID, InstallationID, OwnerID                   int64
	Owner, OwnerType, AppKeyFile, AppPublicKeySHA256 string
	CredentialID                                     uint64
	CredentialName, ForgeEndpoint                    string
	CredentialUpdatedAt                              time.Time
	Repositories                                     []EnrollmentRepository
}
type EnrollmentRepository struct {
	ID   int64
	Name string
}
type enrollmentAttempt struct {
	PlanSHA256    string
	RepositoryID  int64
	WebhookSecret string
}
type EnrollmentReceipt struct {
	PlanSHA256         string
	GitHubRepositoryID int64
	UUID               string
	PostValidated      bool
}
type enrollmentExchange func(context.Context, string, string, any, bool) ([]byte, error)
type enrollmentProof func(context.Context, RepositoryEnrollment) error

func enrollmentName(s string) bool {
	if len(s) == 0 || len(s) > 100 || s == "." || s == ".." {
		return false
	}
	for i, c := range s {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || i > 0 && (c == '.' || c == '_' || c == '-') {
			continue
		}
		return false
	}
	return true
}
func (p RepositoryEnrollment) validBase() bool {
	return p.Boundary.RequireUnpublishedIngress && validSpec(p.Boundary) &&
		digest.MatchString(p.Generation) && stockUUID(p.ControllerID) &&
		p.AppID > 0 && p.InstallationID > 0 && p.OwnerID > 0 &&
		(p.OwnerType == "User" || p.OwnerType == "Organization") && enrollmentName(p.Owner) &&
		p.AppKeyFile != "" && digest.MatchString(p.AppPublicKeySHA256) &&
		enrollmentName(p.CredentialName) && enrollmentName(p.ForgeEndpoint) &&
		len(p.Repositories) == 2 && p.Repositories[0].ID > 0 && p.Repositories[1].ID > p.Repositories[0].ID &&
		enrollmentName(p.Repositories[0].Name) && enrollmentName(p.Repositories[1].Name) &&
		!strings.EqualFold(p.Repositories[0].Name, p.Repositories[1].Name)
}
func (p RepositoryEnrollment) valid() bool {
	return p.validBase() && p.CredentialID > 0 && p.CredentialID < 1<<53 && !p.CredentialUpdatedAt.IsZero()
}
func enrollmentHash(p RepositoryEnrollment) string {
	raw, _ := json.Marshal(p)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
func enrollmentPaths(p RepositoryEnrollment, r EnrollmentRepository) (string, string) {
	// Key by original stock controller and GitHub repository identity, not by
	// changing inputs (generation, credential, or slug). Never retry by changing
	// the reviewed plan. The original data directory must be retained.
	h := sha256.Sum256([]byte("native-repository/v1\x00" + p.ControllerID + "\x00" + strconv.FormatInt(r.ID, 10)))
	base := "native-repo-" + hex.EncodeToString(h[:])
	return base + "-attempt.json", base + "-receipt.json"
}
func enrollmentText(f map[string]json.RawMessage, k, w string) bool {
	var s string
	return json.Unmarshal(f[k], &s) == nil && s == w
}
func enrollmentNumber(f map[string]json.RawMessage, k string, w uint64) bool {
	var n uint64
	return json.Unmarshal(f[k], &n) == nil && n == w
}
func enrollmentEndpoint(raw []byte, p RepositoryEnrollment) bool {
	v, e := keyedJSONObject(raw, true)
	return e == nil && enrollmentText(v, "name", p.ForgeEndpoint) && enrollmentText(v, "endpoint_type", "github") &&
		(enrollmentText(v, "api_base_url", "https://api.github.com") || enrollmentText(v, "api_base_url", "https://api.github.com/")) && (enrollmentText(v, "base_url", "https://github.com") || enrollmentText(v, "base_url", "https://github.com/"))
}
func enrollmentCredential(raw []byte, p RepositoryEnrollment) bool {
	f, e := keyedJSONObject(raw, true)
	if e != nil || !enrollmentNumber(f, "id", p.CredentialID) || !enrollmentText(f, "name", p.CredentialName) ||
		!enrollmentText(f, "forge_type", "github") || !enrollmentText(f, "auth-type", "app") ||
		!enrollmentEndpoint(f["endpoint"], p) {
		return false
	}
	var t time.Time
	return json.Unmarshal(f["updated_at"], &t) == nil && t.Equal(p.CredentialUpdatedAt)
}
func enrollmentRow(raw []byte, p RepositoryEnrollment, r EnrollmentRepository, id string) bool {
	return enrollmentRepositoryMatches(raw, p, r, id, "")
}
func enrollmentRepositoryMatches(raw []byte, p RepositoryEnrollment, r EnrollmentRepository, id, expectedPool string) bool {
	f, e := keyedJSONObject(raw, true)
	if e != nil || !enrollmentText(f, "id", id) || !enrollmentText(f, "owner", p.Owner) || !enrollmentText(f, "name", r.Name) ||
		!enrollmentText(f, "credentials_name", p.CredentialName) || !enrollmentNumber(f, "credentials_id", p.CredentialID) ||
		!enrollmentEndpoint(f["endpoint"], p) || !enrollmentCredential(f["credentials"], p) {
		return false
	}
	var agent *bool
	if json.Unmarshal(f["agent_mode"], &agent) != nil || agent == nil || *agent {
		return false
	}
	var pools []json.RawMessage
	if len(f["pool"]) == 0 {
		return true
	} // Stock list responses omit nested pools.
	if json.Unmarshal(f["pool"], &pools) != nil {
		return false
	}
	if expectedPool == "" {
		return len(pools) == 0
	}
	if len(pools) != 1 {
		return false
	}
	pool, err := keyedJSONObject(pools[0], true)
	return err == nil && enrollmentText(pool, "id", expectedPool) && enrollmentText(pool, "repo_id", id)
}
func enrollmentArray(raw []byte) ([]json.RawMessage, error) {
	var out []json.RawMessage
	if json.Unmarshal(raw, &out) != nil || out == nil {
		return nil, ErrBoundary
	}
	return out, nil
}
func enrollmentControllerIdentity(ctx context.Context, p RepositoryEnrollment, x enrollmentExchange) error {
	raw, e := x(ctx, http.MethodGet, "/api/v1/controller", nil, false)
	f, de := keyedJSONObject(raw, true)
	if e != nil || de != nil || !enrollmentText(f, "controller_id", p.ControllerID) ||
		!(enrollmentText(f, "version", "v0.2.2") || enrollmentText(f, "version", "0.2.2")) {
		return ErrBoundary
	}
	return nil
}
func enrollmentStockController(ctx context.Context, p RepositoryEnrollment, x enrollmentExchange) error {
	if enrollmentControllerIdentity(ctx, p, x) != nil {
		return ErrBoundary
	}
	raw, e := x(ctx, http.MethodGet, "/api/v1/github/credentials/"+strconv.FormatUint(p.CredentialID, 10), nil, false)
	if e != nil || !enrollmentCredential(raw, p) {
		return ErrBoundary
	}
	return nil
}
func enrollmentReceiptRead(f *bootstrapFiles, p RepositoryEnrollment, r EnrollmentRepository) (EnrollmentReceipt, error) {
	a, b := enrollmentPaths(p, r)
	var rr EnrollmentReceipt
	var at enrollmentAttempt
	// Missing receipt alone does not mean safe to create.
	e := f.read(b, &rr)
	if e != nil {
		return rr, e
	}
	if f.read(a, &at) != nil || at.PlanSHA256 != enrollmentHash(p) || at.RepositoryID != r.ID ||
		!digest.MatchString(at.WebhookSecret) || rr.PlanSHA256 != at.PlanSHA256 || rr.GitHubRepositoryID != r.ID || !rr.PostValidated || !stockUUID(rr.UUID) {
		return rr, ErrBoundary
	}
	return rr, nil
}
func verifyEnrollmentInventory(ctx context.Context, f *bootstrapFiles, p RepositoryEnrollment, x enrollmentExchange) error {
	if verifyEnrollmentEmptyCapacity(ctx, x) != nil {
		return ErrBoundary
	}
	raw, e := x(ctx, http.MethodGet, "/api/v1/repositories", nil, true)
	rows, de := enrollmentArray(raw)
	if e != nil || de != nil || len(rows) > 2 {
		return ErrBoundary
	}
	expected := map[string]EnrollmentRepository{}
	for _, r := range p.Repositories {
		receipt, re := enrollmentReceiptRead(f, p, r)
		if re == nil {
			if _, ok := expected[receipt.UUID]; ok {
				return ErrBoundary
			}
			if verifyEnrollmentReceipt(ctx, p, r, receipt, x) != nil {
				return ErrBoundary
			}
			expected[receipt.UUID] = r
		} else if !errors.Is(re, os.ErrNotExist) {
			return ErrBoundary
		}
	}
	if len(expected) != len(rows) {
		return ErrBoundary
	}
	for _, row := range rows {
		obj, e := keyedJSONObject(row, true)
		var id string
		if e != nil || json.Unmarshal(obj["id"], &id) != nil {
			return ErrBoundary
		}
		r, ok := expected[id]
		if !ok || !enrollmentRow(row, p, r, id) {
			return ErrBoundary
		}
		delete(expected, id)
	}
	return nil
}
func verifyEnrollmentReceipt(ctx context.Context, p RepositoryEnrollment, r EnrollmentRepository, rec EnrollmentReceipt, x enrollmentExchange) error {
	base := "/api/v1/repositories/" + rec.UUID
	raw, e := x(ctx, http.MethodGet, base, nil, false)
	if e != nil || !enrollmentRow(raw, p, r, rec.UUID) {
		return ErrBoundary
	}
	for _, suffix := range []string{"/pools", "/scalesets", "/instances"} {
		raw, e = x(ctx, http.MethodGet, base+suffix, nil, true)
		list, de := enrollmentArray(raw)
		if e != nil || de != nil || len(list) != 0 {
			return ErrBoundary
		}
	}
	return enrollmentStockController(ctx, p, x)
}
func enrollRepositories(ctx context.Context, f *bootstrapFiles, p RepositoryEnrollment, x enrollmentExchange, proof enrollmentProof) ([]EnrollmentReceipt, error) {
	if !p.valid() || ctx == nil || ctx.Err() != nil || proof == nil || verifyCredentialReceipt(f, p) != nil {
		return nil, ErrBoundary
	}
	receipts := make([]EnrollmentReceipt, 0, 2)
	for _, r := range p.Repositories {
		// Re-prove exact installed App scope before each native action and each
		// readback, with no generic write proxy and no caller-controlled API URL.
		if proof(ctx, p) != nil || enrollmentStockController(ctx, p, x) != nil || verifyCredentialInventory(ctx, p, false, x) != nil || verifyEnrollmentInventory(ctx, f, p, x) != nil {
			return nil, ErrBoundary
		}
		attemptFile, receiptFile := enrollmentPaths(p, r)
		receipt, e := enrollmentReceiptRead(f, p, r)
		if errors.Is(e, os.ErrNotExist) {
			var nonce [32]byte
			if _, e = rand.Read(nonce[:]); e != nil {
				return nil, ErrBoundary
			}
			at := enrollmentAttempt{enrollmentHash(p), r.ID, hex.EncodeToString(nonce[:])}
			if ctx.Err() != nil || f.create(attemptFile, at) != nil {
				return nil, ErrBoundary
			}
			// Stock v0.2.2 acknowledges the original UUID in its HTTP 200 response.
			// An ambiguous/lost response leaves the attempt marker forever; no replay.
			body := struct {
				Owner         string `json:"owner"`
				Name          string `json:"name"`
				Credential    string `json:"credentials_name"`
				WebhookSecret string `json:"webhook_secret"`
				ForgeType     string `json:"forge_type"`
				AgentMode     bool   `json:"agent_mode"`
			}{p.Owner, r.Name, p.CredentialName, at.WebhookSecret, "github", false}
			raw, pe := x(ctx, http.MethodPost, "/api/v1/repositories", body, false)
			fields, de := keyedJSONObject(raw, true)
			var id string
			if pe != nil || de != nil || json.Unmarshal(fields["id"], &id) != nil || !stockUUID(id) {
				return nil, ErrBoundary
			}
			receipt = EnrollmentReceipt{at.PlanSHA256, r.ID, id, enrollmentRow(raw, p, r, id)}
			// Persist the original acknowledgement BEFORE checking readback, including
			// if a later verification or context expiry prevents confirmation.
			if f.create(receiptFile, receipt) != nil || !receipt.PostValidated {
				return nil, ErrBoundary
			}
		} else if e != nil {
			return nil, ErrBoundary
		}
		if verifyEnrollmentReceipt(ctx, p, r, receipt, x) != nil || proof(ctx, p) != nil || verifyEnrollmentInventory(ctx, f, p, x) != nil {
			return nil, ErrBoundary
		}
		receipts = append(receipts, receipt)
	}
	return receipts, nil
}

// EnrollReviewedRepositories is not exposed by the gateway or Session's
// RoundTrip. Only the root operator command can obtain a session, and every
// exchange is fenced on both sides to the explicitly reviewed generation.
func EnrollReviewedRepositories(ctx context.Context, p RepositoryEnrollment) (out []EnrollmentReceipt, err error) {
	if !p.valid() {
		return nil, ErrBoundary
	}
	err = withEnrollmentSession(ctx, p, func(runCtx context.Context, f *bootstrapFiles, x enrollmentExchange) error {
		var e error
		out, e = enrollRepositories(runCtx, f, p, x, verifyEnrollmentApp)
		return e
	})
	return
}
func withEnrollmentSession(ctx context.Context, p RepositoryEnrollment, run func(context.Context, *bootstrapFiles, enrollmentExchange) error) error {
	if os.Geteuid() != 0 || !p.validBase() || ctx == nil || run == nil {
		return ErrBoundary
	}
	f, e := openBootstrapFiles(p.Boundary.AdminSecretDirectory, 0)
	if e != nil {
		return ErrBoundary
	}
	defer f.root.Close()
	lock, e := lockProviderTransition(f)
	if e != nil {
		return ErrBoundary
	}
	defer lock.Close()
	s, e := OpenSession(ctx, p.Boundary)
	if e != nil {
		return ErrBoundary
	}
	defer s.Close()
	// Stock's fresh provider transition must be fully complete while the
	// site has zero credentials, before the first credential POST. This
	// verifier consumes the original protected transition receipt and
	// independently rechecks live loaded providers and process generation.
	// Repository enrollment has the separately authenticated credential
	// creation receipt bound to this same generation; repeating the initial
	// zero-credential verification after that receipt would be incorrect.
	credentialMutation := false
	var routeDeadline time.Time
	if p.CredentialID == 0 {
		_, receiptErr := readCredentialEnrollmentReceipt(f, p)
		if receiptErr != nil {
			if !errors.Is(receiptErr, os.ErrNotExist) || verifyInitialProviderTransitionComplete(ctx, s) != nil {
				return ErrBoundary
			}
			routeDeadline, e = initialControllerURLReceiptDeadline(ctx, s, false)
			if e != nil || !time.Now().Before(routeDeadline) {
				return ErrBoundary
			}
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, routeDeadline)
			defer cancel()
			credentialMutation = true
		}
	}
	if s.ControllerID() != p.ControllerID {
		return ErrBoundary
	}
	return run(ctx, f, s.enrollmentTransport(p.Generation, credentialMutation, routeDeadline))
}

func (s *Session) enrollmentTransport(generation string, credentialMutation bool, routeDeadline time.Time) enrollmentExchange {
	check := func(ctx context.Context) bool {
		o, e := s.check(ctx)
		if e != nil {
			return false
		}
		g, e := passthroughGeneration(o)
		return e == nil && g == generation
	}
	exchange := func(ctx context.Context, method, path string, body any, collection bool) ([]byte, error) {
		if method == http.MethodPost && path == "/api/v1/github/credentials" {
			if !credentialMutation {
				return nil, ErrBoundary
			}
			var cancel context.CancelFunc
			var err error
			ctx, cancel, err = boundReviewedCredentialPost(ctx, routeDeadline, func() (time.Time, error) { return initialControllerURLReceiptDeadline(ctx, s, false) })
			if err != nil {
				return nil, ErrBoundary
			}
			defer cancel()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if ctx.Err() != nil || !check(ctx) {
			return nil, ErrBoundary
		}
		raw, e := s.exchangeCollection(ctx, method, path, s.token, body, collection)
		if e != nil || !check(ctx) {
			return nil, ErrBoundary
		}
		return raw, nil
	}
	return exchange
}

// Revalidate the actual reviewed successor immediately before issuing the
// one-shot credential POST, and never extend the original operation deadline.
func boundReviewedCredentialPost(ctx context.Context, original time.Time, review func() (time.Time, error)) (context.Context, context.CancelFunc, error) {
	if ctx == nil || ctx.Err() != nil || review == nil || original.IsZero() || !time.Now().Before(original) {
		return nil, nil, ErrBoundary
	}
	fresh, err := review()
	if err != nil || fresh.IsZero() || !time.Now().Before(fresh) || !time.Now().Before(original) || ctx.Err() != nil {
		return nil, nil, ErrBoundary
	}
	if fresh.Before(original) {
		original = fresh
	}
	bound, cancel := context.WithDeadline(ctx, original)
	if bound.Err() != nil {
		cancel()
		return nil, nil, ErrBoundary
	}
	return bound, cancel, nil
}
