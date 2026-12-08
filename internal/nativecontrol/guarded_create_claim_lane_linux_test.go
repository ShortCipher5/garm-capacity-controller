package nativecontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

const guardedCreateDispatchPath = "/v1/native/claims/guarded-create-dispatch"

// guardedCreateClaimLane exists only for a disposable private constructor.
// The ordinary claims service never exposes this route.
type guardedCreateClaimLane struct{ store *admission.SQLiteStore }

func (lane *guardedCreateClaimLane) serve(w http.ResponseWriter, r *http.Request, auth admission.NativeOwnerAuthority) {
	if r.Method != http.MethodPost || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "exact canonical POST required", http.StatusBadRequest)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	var in admission.GuardedCreateDispatchRequest
	if err != nil || len(raw) > 4096 || decodeCanonical(raw, &in) != nil || !permitID(in.PermitID) ||
		!hash(in.ClaimID) || !hash(in.RequestDigest) || !hash(in.OwnerScope) {
		http.Error(w, "invalid guarded dispatch", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	grant, err := lane.store.CommitGuardedCreateDispatch(ctx, auth, in)
	if err != nil {
		http.Error(w, "guarded generation not available; retain charge", http.StatusConflict)
		return
	}
	respond(w, http.StatusCreated, grant)
}

// commitGuardedCreate binds the private caller's exact running envelope to the
// one newly committed response from the separately pinned claims authority.
// Lost responses never authorize local delivery and are never fetched again.
func (c *ClaimClient) commitGuardedCreate(ctx context.Context, parent admission.FreshNativeClaim, claim admission.NativeOperationClaim, scope string) error {
	if ctx == nil || ctx.Err() != nil || c == nil || c.client == nil || !hash(scope) || !hash(claim.ID) ||
		parent.Envelope.DomainID != c.config.DomainID || parent.Envelope.PolicyDigest != c.config.PolicyDigest ||
		claim.Step != admission.NativeCreateStopped || claim.PermitID != parent.Envelope.PermitID ||
		claim.ParentClaimID != parent.ClaimID || claim.EnvelopeDigest != parent.EnvelopeDigest ||
		claim.RequestDigest != parent.Envelope.BodyDigest {
		return ErrControl
	}
	in := admission.GuardedCreateDispatchRequest{ClaimID: claim.ID, PermitID: claim.PermitID, RequestDigest: claim.RequestDigest, OwnerScope: scope}
	raw, _ := json.Marshal(in)
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.endpoint, ClaimPath)+guardedCreateDispatchPath, bytes.NewReader(raw))
	if err != nil {
		return ErrControl
	}
	r.Header.Set("Content-Type", "application/json")
	began := time.Now().UTC()
	response, err := c.client.Do(r)
	if err != nil {
		return ErrControl
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated || !peer(response.TLS, c.config.ControllerServerLeaf) {
		return ErrControl
	}
	raw, err = io.ReadAll(io.LimitReader(response.Body, 8193))
	var grant admission.GuardedCreateDispatchGrant
	if err != nil || len(raw) > 8192 || decodeCanonical(raw, &grant) != nil || grant.Request != in ||
		grant.DomainID != parent.Envelope.DomainID || grant.PolicyDigest != parent.Envelope.PolicyDigest ||
		grant.EnrolledGeneration != parent.Envelope.DomainBindingSequence || grant.ReconciliationEpoch != parent.Envelope.ReconciliationEpoch ||
		grant.GrantedAt.Before(began.Add(-30*time.Second)) || grant.GrantedAt.After(time.Now().Add(30*time.Second)) || ctx.Err() != nil {
		return ErrControl
	}
	return nil
}
