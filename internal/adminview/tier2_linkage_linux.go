//go:build linux

package adminview

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

const (
	tier2LinkageTTL        = 2 * time.Minute
	tier2LinkageOperation  = 10 * time.Second
	tier2LinkageMaxTargets = 32
	tier2LinkStatusPath    = "/admin/api/v1/incus-setup/link/status"
)

// Tier2DormantLinkageTarget is private startup configuration; never decode
// it from an HTTP request. Actor names a deployment-authenticated principal
// (which may be a credential, not a person). CheckReview must verify live
// local enrollment, project and exact saved group revision before stock I/O.
// A guided target instead fixes HostID and ConnectionID and supplies
// ResolveReview, which must perform the same local checks and construct
// the exact trusted linker for the active enrollment without stock I/O.
type Tier2DormantLinkageTarget struct {
	ID, Project, Provider, Actor, GroupID string
	GroupRevision                         int64
	HostID, ConnectionID, Endpoint        string
	ResolveReview                         func(context.Context) (admission.Tier2LinkEnrollmentRef, *garmmanagement.Tier2DormantPoolLinker, tier2LinkGroupState, int64, error)
	Enrollment                            admission.Tier2LinkEnrollmentRef
	CheckReview                           func(context.Context) error
	Linker                                *garmmanagement.Tier2DormantPoolLinker
}

type tier2LinkBackend interface {
	ReviewStockPins(context.Context) (admission.Tier2LinkStockPins, error)
	Commit(context.Context, string, admission.Tier2DormantPoolLinkRequest) (admission.Tier2DormantPoolLink, error)
}

type tier2LinkGroupState string

const (
	tier2LinkGroupPresent        tier2LinkGroupState = "membership_present"
	tier2LinkGroupPolicyRequired tier2LinkGroupState = "policy_review_required"
)

type tier2LinkResolver func(context.Context) (admission.Tier2LinkEnrollmentRef, tier2LinkBackend, tier2LinkGroupState, int64, error)

type tier2LinkTarget struct {
	Tier2DormantLinkageTarget
	resolve   tier2LinkResolver
	mu        sync.Mutex
	pending   tier2LinkReview
	lastToken string
	last      tier2LinkReceipt
}

type tier2LinkReview struct {
	groupState tier2LinkGroupState
	token      string
	expires    time.Time
	req        admission.Tier2DormantPoolLinkRequest
	backend    tier2LinkBackend
}

type tier2LinkReceipt struct {
	HostID              string    `json:"host_id"`
	Endpoint            string    `json:"endpoint,omitempty"`
	GroupPolicyRevision int64     `json:"group_policy_revision"`
	Target              string    `json:"target"`
	Repository          string    `json:"repository"`
	Pool                string    `json:"pool"`
	Group               string    `json:"group"`
	Status              string    `json:"status"`
	RecordedAt          time.Time `json:"recorded_at"`
	NeedsPolicyReview   bool      `json:"needs_policy_review"`
}

// Tier2DormantLinkage exposes dormant bookkeeping, not host, provider or
// broker writes. Nothing is mounted by this constructor. The injected
// authorization must require management access AND verified same origin.
type Tier2DormantLinkage struct {
	history      func(context.Context) (admission.Tier2DormantPoolLink, bool, error)
	dynamicStage bool
	targets      map[string]*tier2LinkTarget
	authorize    func(*http.Request) (string, bool)
	now          func() time.Time
}

func NewTier2DormantLinkage(targets []Tier2DormantLinkageTarget, authorize func(*http.Request) (string, bool)) (*Tier2DormantLinkage, error) {
	return newTier2DormantLinkage(targets, authorize, func(t Tier2DormantLinkageTarget) tier2LinkBackend {
		if t.Linker == nil {
			return nil
		}
		return t.Linker
	}, func(t Tier2DormantLinkageTarget) tier2LinkResolver {
		if t.ResolveReview == nil {
			return nil
		}
		return func(ctx context.Context) (admission.Tier2LinkEnrollmentRef, tier2LinkBackend, tier2LinkGroupState, int64, error) {
			e, l, groupState, revision, err := t.ResolveReview(ctx)
			if l == nil {
				return e, nil, "", 0, err
			}
			return e, l, groupState, revision, err
		}
	})
}

func newTier2DormantLinkage(targets []Tier2DormantLinkageTarget, authorize func(*http.Request) (string, bool), backend func(Tier2DormantLinkageTarget) tier2LinkBackend, dynamic func(Tier2DormantLinkageTarget) tier2LinkResolver) (*Tier2DormantLinkage, error) {
	if authorize == nil || len(targets) == 0 || len(targets) > tier2LinkageMaxTargets {
		return nil, ErrConfiguration
	}
	h := &Tier2DormantLinkage{targets: make(map[string]*tier2LinkTarget, len(targets)), authorize: authorize, now: time.Now}
	for _, t := range targets {
		if !admission.ValidOnboardingProfileID(t.ID) || !admission.ValidConnectionProject(t.Project) ||
			!tier2LinkLabel(t.Provider) || !tier2LinkLabel(t.Actor) || !admission.ValidOnboardingRequestID(t.GroupID) ||
			t.GroupID == "00000000-0000-0000-0000-000000000000" || t.GroupRevision < 0 || h.targets[t.ID] != nil {
			return nil, ErrConfiguration
		}
		var resolve tier2LinkResolver
		if dynamic != nil {
			resolve = dynamic(t)
		}
		if resolve != nil {
			if !tier2LinkLabel(t.HostID) || !admission.ValidOnboardingProfileID(t.ConnectionID) || !admission.ValidConnectionEndpoint(t.Endpoint) ||
				t.Enrollment != (admission.Tier2LinkEnrollmentRef{}) || t.Linker != nil || t.CheckReview != nil {
				return nil, ErrConfiguration
			}
		} else {
			b := backend(t)
			if t.ResolveReview != nil || t.HostID != "" || t.ConnectionID != "" || t.Endpoint != "" || t.CheckReview == nil || b == nil ||
				!validTier2LinkEnrollment(t.Enrollment) {
				return nil, ErrConfiguration
			}
			t.HostID, t.ConnectionID = t.Enrollment.HostID, t.Enrollment.ConnectionID
			resolve = func(ctx context.Context) (admission.Tier2LinkEnrollmentRef, tier2LinkBackend, tier2LinkGroupState, int64, error) {
				err := t.CheckReview(ctx)
				return t.Enrollment, b, "", t.GroupRevision, err
			}
		}
		h.targets[t.ID] = &tier2LinkTarget{Tier2DormantLinkageTarget: t, resolve: resolve}
	}
	return h, nil
}

func validTier2LinkEnrollment(e admission.Tier2LinkEnrollmentRef) bool {
	return tier2LinkLabel(e.HostID) && admission.ValidOnboardingProfileID(e.ConnectionID) && e.ConnectionRevision > 0 &&
		admission.ValidOnboardingRequestID(e.ReviewID) && tier2LinkDigest(e.ID) && tier2LinkDigest(e.ReviewRevision) &&
		tier2LinkDigest(e.OriginSHA256) && tier2LinkDigest(e.ScopeSHA256) && tier2LinkDigest(e.DaemonSPKISHA256)
}

func tier2LinkLabel(s string) bool {
	if s == "" || len(s) > 128 || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r < ' ' || r > '~' {
			return false
		}
	}
	return true
}

func tier2LinkDigest(s string) bool {
	if len(s) != 64 || s == strings.Repeat("0", 64) || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func tier2LinkRespond(w http.ResponseWriter, code int, data any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}

func tier2LinkError(w http.ResponseWriter, code int, label string) {
	tier2LinkRespond(w, code, map[string]string{"status": label})
}

type tier2LinkInput struct {
	Target  string `json:"target"`
	Token   string `json:"review_token"`
	Confirm bool   `json:"confirm"`
}

func (h *Tier2DormantLinkage) start(w http.ResponseWriter, r *http.Request, confirm bool) (*tier2LinkTarget, tier2LinkInput) {
	var in tier2LinkInput
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		tier2LinkError(w, 405, "post_required")
		return nil, in
	}
	if h == nil || h.authorize == nil {
		tier2LinkError(w, 404, "unavailable")
		return nil, in
	}
	actor, ok := h.authorize(r)
	if !ok || actor == "" {
		tier2LinkError(w, 403, "denied")
		return nil, in
	}
	ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || ct != "application/json" || len(r.Header.Values("Content-Type")) != 1 || r.Body == nil || r.URL.RawQuery != "" {
		tier2LinkError(w, 400, "invalid_request")
		return nil, in
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	if err != nil || !uniqueJSON(body) {
		tier2LinkError(w, 400, "invalid_request")
		return nil, in
	}
	var exact map[string]json.RawMessage
	err = json.Unmarshal(body, &exact)
	if err != nil || json.Unmarshal(body, &in) != nil || exact["target"] == nil ||
		(!confirm && len(exact) != 1) ||
		(confirm && (len(exact) != 3 || exact["review_token"] == nil || exact["confirm"] == nil || !in.Confirm || !tier2LinkDigest(in.Token))) ||
		!admission.ValidOnboardingProfileID(in.Target) {
		tier2LinkError(w, 400, "invalid_request")
		return nil, in
	}
	t := h.targets[in.Target]
	if t == nil || t.Actor != actor {
		tier2LinkError(w, 404, "unavailable")
		return nil, in
	}
	if !t.mu.TryLock() {
		tier2LinkError(w, 409, "operation_in_progress")
		return nil, in
	}
	return t, in
}

func tier2LinkUnavailable(w http.ResponseWriter, err error) {
	if errors.Is(err, admission.ErrTier2LinkConflict) {
		tier2LinkError(w, 409, "review_conflict")
	} else {
		tier2LinkError(w, 503, "exact_link_unavailable")
	}
}

// The token authenticates short-lived intent; this ID only deduplicates
// an already authenticated identical request across process restarts.
// Keep the domain/version and encoded field order stable for durable replay.
func tier2LinkRequestID(t Tier2DormantLinkageTarget, req admission.Tier2DormantPoolLinkRequest) string {
	req.RequestID, req.Actor = "", t.Actor
	b, _ := json.Marshal(struct {
		Target, Project, Provider string
		Request                   admission.Tier2DormantPoolLinkRequest
	}{t.ID, t.Project, t.Provider, req})
	id := sha256.Sum256(append([]byte("garm/adminview/tier2-dormant-link/request-id/v1\x00"), b...))
	id[6] = (id[6] & 0x0f) | 0x80 // RFC 9562 v8: application-specific hash.
	id[8] = (id[8] & 0x3f) | 0x80
	h := hex.EncodeToString(id[:16])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// Review obtains fresh local and upstream evidence, but does not mutate
// either system. One pending token per target bounds memory and concurrency.
func (h *Tier2DormantLinkage) Review(w http.ResponseWriter, r *http.Request) {
	t, _ := h.start(w, r, false)
	if t == nil {
		return
	}
	defer t.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), tier2LinkageOperation)
	defer cancel()
	enrollment, backend, groupState, revision, err := t.resolve(ctx)
	if err != nil || ctx.Err() != nil || backend == nil || revision < 0 || !validTier2LinkEnrollment(enrollment) ||
		enrollment.HostID != t.HostID || enrollment.ConnectionID != t.ConnectionID ||
		(t.Endpoint != "" && groupState != tier2LinkGroupPresent && groupState != tier2LinkGroupPolicyRequired) {
		tier2LinkUnavailable(w, err)
		return
	}
	pins, err := backend.ReviewStockPins(ctx)
	if err != nil || ctx.Err() != nil || pins.ProviderName != t.Provider ||
		!admission.ValidOnboardingRequestID(pins.RepositoryID) || !admission.ValidOnboardingRequestID(pins.PoolID) {
		tier2LinkUnavailable(w, err)
		return
	}
	if t.pending.token == "" || !h.now().Before(t.pending.expires) || t.pending.req.Stock != pins || t.pending.req.Enrollment != enrollment || t.pending.groupState != groupState || t.pending.req.GroupPolicyRevision != revision {
		var token [32]byte
		if _, err = rand.Read(token[:]); err != nil {
			tier2LinkUnavailable(w, err)
			return
		}
		req := admission.Tier2DormantPoolLinkRequest{
			GroupID: t.GroupID, GroupPolicyRevision: revision, Enrollment: enrollment, Stock: pins,
		}
		req.RequestID = tier2LinkRequestID(t.Tier2DormantLinkageTarget, req)
		t.pending = tier2LinkReview{groupState: groupState, token: hex.EncodeToString(token[:]), expires: h.now().Add(tier2LinkageTTL), req: req, backend: backend}
	}
	tier2LinkRespond(w, 200, struct {
		Target              string              `json:"target"`
		HostID              string              `json:"host_id"`
		Endpoint            string              `json:"endpoint,omitempty"`
		ReviewToken         string              `json:"review_token"`
		ExpiresAt           time.Time           `json:"expires_at"`
		Repository          string              `json:"repository"`
		Pool                string              `json:"pool"`
		Group               string              `json:"group"`
		GroupPolicyRevision int64               `json:"group_policy_revision"`
		GroupMembership     tier2LinkGroupState `json:"group_membership,omitempty"`
		Status              string              `json:"status"`
	}{t.ID, t.pending.req.Enrollment.HostID, t.Endpoint, t.pending.token, t.pending.expires.UTC(), pins.RepositoryID, pins.PoolID, t.GroupID, t.pending.req.GroupPolicyRevision, t.pending.groupState, "reviewed_dormant_only"})
}

func tier2LinkMatches(a, b string) bool {
	return len(a) == 64 && len(b) == 64 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Confirm revalidates inside the linker before a fresh commit. Successful
// exact repeats return a historical receipt only (even after token expiry).
// Tokens are process-local; a restart invalidates old confirmation tokens.
// Fresh proof and a new token can recover an identical durable receipt.
func (h *Tier2DormantLinkage) Confirm(w http.ResponseWriter, r *http.Request) {
	t, in := h.start(w, r, true)
	if t == nil {
		return
	}
	defer t.mu.Unlock()
	if tier2LinkMatches(t.lastToken, in.Token) {
		tier2LinkRespond(w, 200, t.last)
		return
	}
	p := t.pending
	if !tier2LinkMatches(p.token, in.Token) || !h.now().Before(p.expires) {
		tier2LinkError(w, 409, "review_required")
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), p.expires)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, tier2LinkageOperation)
	defer stop()
	out, err := p.backend.Commit(ctx, t.Actor, p.req)
	if err != nil {
		tier2LinkUnavailable(w, err)
		return
	}
	expected := p.req
	expected.Actor = t.Actor
	if out.Request != expected || out.AuditSequence <= 0 || out.RecordedAt.IsZero() {
		tier2LinkUnavailable(w, nil)
		return
	}
	t.lastToken = in.Token
	t.last = tier2LinkHistoricalReceipt(t, out)
	t.pending = tier2LinkReview{}
	tier2LinkRespond(w, 200, t.last)
}

func tier2LinkHistoricalReceipt(t *tier2LinkTarget, out admission.Tier2DormantPoolLink) tier2LinkReceipt {
	p := out.Request
	return tier2LinkReceipt{
		Target: t.ID, HostID: p.Enrollment.HostID, Endpoint: t.Endpoint, Repository: p.Stock.RepositoryID,
		Pool: p.Stock.PoolID, Group: p.GroupID, GroupPolicyRevision: p.GroupPolicyRevision, Status: "historical_dormant_link",
		RecordedAt: out.RecordedAt.UTC(), NeedsPolicyReview: out.NeedsPolicyReview,
	}
}

// Status authenticates the configured target and reads the exact original
// durable record only. It neither reauthorizes a withdrawn enrollment nor
// creates a review, repeats a confirmation, or contacts the stock service.
func (h *Tier2DormantLinkage) Status(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") == "" || !sameOrigin(r) {
		tier2LinkError(w, 403, "denied")
		return
	}
	if r.URL.ForceQuery || r.URL.EscapedPath() != r.URL.Path {
		tier2LinkError(w, 400, "invalid_request")
		return
	}
	t, _ := h.start(w, r, false)
	if t == nil {
		return
	}
	defer t.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), tier2LinkageOperation)
	defer cancel()
	if h.history == nil {
		tier2LinkError(w, 409, "no_verified_link_receipt_hold")
		return
	}
	out, found, err := h.history(ctx)
	p := out.Request
	if err != nil || ctx.Err() != nil || !found || p.Actor != t.Actor || p.GroupID != t.GroupID ||
		p.Enrollment.HostID != t.HostID || p.Enrollment.ConnectionID != t.ConnectionID || p.Stock.ProviderName != t.Provider ||
		p.GroupPolicyRevision < 0 || !validTier2LinkEnrollment(p.Enrollment) || !admission.ValidOnboardingRequestID(p.Stock.RepositoryID) ||
		!admission.ValidOnboardingRequestID(p.Stock.PoolID) || out.AuditSequence <= 0 || out.RecordedAt.IsZero() {
		tier2LinkError(w, 409, "no_verified_link_receipt_hold")
		return
	}
	tier2LinkRespond(w, 200, tier2LinkHistoricalReceipt(t, out))
}
