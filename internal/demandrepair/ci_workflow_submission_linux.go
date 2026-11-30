package demandrepair

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const ciWorkflowSubmissionPath = "/internal/ci/workflow-evidence"
const ciWorkflowSubmissionTimeout = 30 * time.Second

// ciWorkflowSubmissionHandler is an opt-in adapter, not a mounted route.
// Its zero value is disabled. Every instance belongs to one owner-reviewed
// workflow. The service must refresh immutable key snapshots out of band and
// supply transport timeouts and ingress controls before exposing it.
type ciWorkflowSubmissionHandler struct {
	enabled    bool
	source     *CIHealthSource
	files      *ciWorkflowFileReader
	keys       *atomic.Pointer[ciOIDCKeys]
	enrollment *ciMetadataEnrollment
	store      *ciMetadataReceiptStore
	busy       sync.Mutex
}

func newCIWorkflowSubmissionHandler(enabled bool, source *CIHealthSource, files *ciWorkflowFileReader, keys *atomic.Pointer[ciOIDCKeys], enrollment *ciMetadataEnrollment, store *ciMetadataReceiptStore) (*ciWorkflowSubmissionHandler, error) {
	if !enabled {
		return new(ciWorkflowSubmissionHandler), nil
	}
	if source == nil || source.client == nil || files == nil || files.client == nil || keys == nil || enrollment == nil || store == nil || store.db == nil ||
		source.client.base != ciDefinitionGitHubAPI || files.client.base != ciDefinitionGitHubAPI || source.client == files.client || source.client.ref == files.client.ref {
		return nil, ErrObservation
	}
	return &ciWorkflowSubmissionHandler{enabled: true, source: source, files: files, keys: keys, enrollment: enrollment, store: store}, nil
}

func (h *ciWorkflowSubmissionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h == nil || !h.enabled || r.URL == nil || r.URL.Path != ciWorkflowSubmissionPath || r.URL.RawPath != "" || r.URL.Host != "" || r.URL.Scheme != "" || r.URL.Opaque != "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	// There is no payload schema, URL selector, cookie or forwarded credential.
	// Zero is the body limit. Reject unknown lengths, compression, and even an
	// empty chunked stream. The HTTP parser, not the handler, owns request framing.
	if r.TLS == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		r.Body != nil && r.Body != http.NoBody || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 ||
		len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Origin")) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	unauthorized := func() { w.Header().Set("WWW-Authenticate", "Bearer"); w.WriteHeader(http.StatusUnauthorized) }
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || len(auth[0]) <= 7 || len(auth[0]) > 7+ciOIDCMaxJWT || !strings.EqualFold(auth[0][:7], "Bearer ") || !ciOIDCText(auth[0][7:], ciOIDCMaxJWT) {
		unauthorized()
		return
	}
	// Only one submission may use the scoped readers/transaction at once. Do
	// not queue an unbounded number of slow requests behind the shared store.
	if !h.busy.TryLock() {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	defer h.busy.Unlock()
	token := auth[0][7:]
	h.enrollment.mu.RLock()
	scope := h.enrollment.scope
	h.enrollment.mu.RUnlock()
	if scope == nil || scope.sourceID != h.source.id {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	ctx := r.Context()
	e := scope.oidc
	repo, ok := h.source.enrolled(ctx, e.Repo.GarmID)
	if !ok || repo != e.Repo {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	now := ciArtifactNow()
	keys := h.keys.Load()
	verified, err := keys.verify(token, e, now.wall)
	if err != nil || !h.pinsAllow(scope, verified.claims) {
		unauthorized()
		return
	}
	// Only claims verified against the server-owned scope select the numeric
	// attempt. Restrict the whole operation to the remaining request lease.
	remaining := min(verified.expires.Sub(now.wall), keys.fetched.Add(ciOIDCKeyTTL).Sub(now.wall), ciWorkflowSubmissionTimeout)
	if remaining <= 0 {
		unauthorized()
		return
	}
	ctx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	current := func() bool {
		h.enrollment.mu.RLock()
		defer h.enrollment.mu.RUnlock()
		return ctx.Err() == nil && h.enrollment.scope == scope
	}
	fail := func() { w.WriteHeader(http.StatusServiceUnavailable) }
	if !current() {
		fail()
		return
	}
	a, err := h.source.ReadCIAttempt(ctx, e.Repo.GarmID, verified.claims.runID, verified.claims.attempt)
	if err != nil || a.run.WorkflowID != scope.workflowID || !current() {
		fail()
		return
	}
	// The resolver re-verifies signature and expiry after the first network
	// read and binds the numeric jobs, pins and actual bytes as one handoff.
	resolved, err := ciResolveWorkflowEvidence(ctx, h.source, h.files, keys, e, a, token)
	if err != nil || !current() {
		fail()
		return
	}
	// This writer holds the live authorization through the SQLite transaction.
	// Exact already-committed retries and new inserts are externally identical.
	if _, err := h.store.acceptResolved(ctx, h.enrollment, resolved); err != nil {
		fail()
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *ciWorkflowSubmissionHandler) pinsAllow(s *ciMetadataEnrollmentScope, c ciAuthenticatedWorkflowClaims) bool {
	pin := func(ref, sha string) (CIRepository, bool) {
		loc, _, ok := ciParseWorkflowLocator(ref, sha)
		if !ok {
			return CIRepository{}, false
		}
		loc = ciMetadataLocatorKey(loc)
		approved, ok := s.files[loc]
		return approved, ok && h.files.pins[loc] == approved && h.files.client.scope[approved.GarmID] == approved.Repository
	}
	caller, ok := pin(c.workflowRef, c.workflowSHA)
	if !ok || caller != s.oidc.Repo {
		return false
	}
	if c.jobWorkflowRef != "" || c.jobWorkflowSHA != "" {
		called, ok := pin(c.jobWorkflowRef, c.jobWorkflowSHA)
		return ok && ciDistinctOrSameWorkflowRepo(called, caller)
	}
	return true
}
