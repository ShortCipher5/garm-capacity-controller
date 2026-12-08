//go:build linux

package nativecontrol

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativequota"
)

const maxOwnerEpochChallenges = 65536

type ownerFenceState struct {
	fenced          atomic.Bool
	surfaceMu       sync.Mutex
	challengeMu     sync.Mutex
	seenChallenges  map[[32]byte]struct{}
	requireExplicit bool
	// surfaceVerify is nil in production; unit tests within nativecontrol may
	// inject pre/post boundary checks to exercise post-operation fence failures.
	surfaceVerify func(context.Context) error
}

// NewGuardedExecutionServer constructs the installed execution owner with
// mandatory in-memory CSPRNG owner-epoch custody, private Incus admin-listener
// verification, permanent drift fencing, serialized Incus surface mutation,
// and explicit owner-epoch headers required on every mutating and read route.
func NewGuardedExecutionServer(api *nativeapi.Client, policy nativeapi.Policy, claims *ClaimClient, quota *nativequota.Reader, pools *nativequota.PoolReader, serverTLS, claimTLS *tls.Config, controllerLeaf string) (*http.Server, error) {
	return buildExecutionServer(api, policy, claims, quota, pools, serverTLS, claimTLS, controllerLeaf, true, nil, nil)
}

func (o *executionOwner) fence() {
	if o != nil {
		o.fenceState.fenced.Store(true)
		o.counters.Fence()
	}
}

func (o *executionOwner) isFenced() bool {
	return o == nil || o.fenceState.fenced.Load()
}

func (o *executionOwner) takeEpochChallenge(raw string) ([32]byte, bool) {
	var challenge [32]byte
	if !hash(raw) || raw == strings.Repeat("0", 64) {
		return challenge, false
	}
	if _, err := hex.Decode(challenge[:], []byte(raw)); err != nil || challenge == ([32]byte{}) {
		return [32]byte{}, false
	}
	o.fenceState.challengeMu.Lock()
	defer o.fenceState.challengeMu.Unlock()
	if o.fenceState.seenChallenges == nil {
		o.fenceState.seenChallenges = make(map[[32]byte]struct{})
	}
	if len(o.fenceState.seenChallenges) >= maxOwnerEpochChallenges {
		return [32]byte{}, false
	}
	if _, exists := o.fenceState.seenChallenges[challenge]; exists {
		return [32]byte{}, false
	}
	o.fenceState.seenChallenges[challenge] = struct{}{}
	return challenge, true
}

func (o *executionOwner) setEpochHeaders(w http.ResponseWriter) {
	if o == nil || !o.epoch.scope.valid() || !hash(o.epoch.incarnation) {
		return
	}
	if scope := o.epoch.scope.scopeHash(); hash(scope) {
		w.Header().Set(nativeidentity.OwnerEpochHeader, o.epoch.incarnation)
		w.Header().Set(nativeidentity.OwnerEpochScopeHeader, scope)
	}
}

// verifyLiveOwnerSurface validates that the owner process, its bound native
// boundary, Unix socket peer/inode continuity, and Incus identity remain
// intact. If a non-canceled check fails, the owner permanently fences itself
// so no subsequent mutation can succeed; existing charges remain untouched.
func (o *executionOwner) verifyLiveOwnerSurface(parent context.Context) (nativeapi.Identity, error) {
	if o == nil || parent == nil || o.isFenced() || o.api == nil {
		return nativeapi.Identity{}, ErrControl
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return nativeapi.Identity{}, ErrControl
	}
	if o.epoch.scope.valid() && (!o.holdsOwnerEpochScope(o.epoch.scope) ||
		!o.api.MatchesCapsuleOwner(o.epoch.incarnation, o.epoch.scope.scopeHash())) {
		o.fence()
		return nativeapi.Identity{}, ErrControl
	}
	if err := o.api.CheckBoundary(ctx); err != nil {
		if parent.Err() == nil {
			o.fence()
		}
		return nativeapi.Identity{}, ErrControl
	}
	if o.fenceState.requireExplicit {
		if err := o.api.CheckReportedPrivateAdminV2(ctx); err != nil {
			if parent.Err() == nil {
				o.fence()
			}
			return nativeapi.Identity{}, ErrControl
		}
	}
	identity, err := o.api.Identity(ctx)
	if err != nil || !identity.Valid() || identity.DomainID() != o.policy.DomainID() {
		if parent.Err() == nil {
			o.fence()
		}
		return nativeapi.Identity{}, ErrControl
	}
	if err := o.api.CheckBoundary(ctx); err != nil {
		if parent.Err() == nil {
			o.fence()
		}
		return nativeapi.Identity{}, ErrControl
	}
	if o.epoch.scope.valid() && !o.holdsOwnerEpochScope(o.epoch.scope) {
		o.fence()
		return nativeapi.Identity{}, ErrControl
	}
	return identity, nil
}

func (o *executionOwner) checkManagedSurface(ctx context.Context) error {
	if o == nil || ctx == nil || ctx.Err() != nil || o.isFenced() {
		return ErrControl
	}
	if o.fenceState.surfaceVerify != nil {
		if err := o.fenceState.surfaceVerify(ctx); err != nil {
			if ctx.Err() == nil {
				o.fence()
			}
			return ErrControl
		}
		if o.isFenced() {
			return ErrControl
		}
		return nil
	}
	if o.api != nil {
		if _, err := o.verifyLiveOwnerSurface(ctx); err != nil {
			return ErrControl
		}
	}
	if o.isFenced() {
		return ErrControl
	}
	return nil
}

// withManagedSurface serializes mutations and sensitive reads across the
// managed Incus surface so at most one owner operation can mutate the private
// daemon at a time, while rechecking ownership, boundary, and daemon continuity
// on BOTH sides of the operation. A failed post-operation check ALWAYS returns
// ErrControl (never discarded) so callers cannot confirm success or publish
// identity/proof after drift; any non-canceled failure permanently latches the
// owner fence while preserving existing identifiers and ledger charges.
func (o *executionOwner) withManagedSurface(ctx context.Context, fn func() error) error {
	if o == nil || fn == nil || ctx == nil || ctx.Err() != nil || o.isFenced() {
		return ErrControl
	}
	o.fenceState.surfaceMu.Lock()
	defer o.fenceState.surfaceMu.Unlock()
	if ctx.Err() != nil || o.isFenced() {
		return ErrControl
	}
	if err := o.checkManagedSurface(ctx); err != nil {
		return ErrControl
	}
	opErr := fn()
	if ctx.Err() != nil {
		return ErrControl
	}
	if postErr := o.checkManagedSurface(ctx); postErr != nil || o.isFenced() {
		return ErrControl
	}
	return opErr
}

// fencedOperationRecord is a strictly read-only reconciliation view of a
// preserved original operation after a post-operation fence failure. It never
// confirms success, authorizes release, or permits retrying CREATE/STOP/DELETE.
type fencedOperationRecord struct {
	Version           string `json:"version"`
	Fenced            bool   `json:"fenced"`
	MutationDenied    bool   `json:"mutation_denied"`
	ReleaseAuthorized bool   `json:"release_authorized"`
	PermitID          string `json:"permit_id"`
	Step              string `json:"step"`
	StepClaimID       string `json:"step_claim_id"`
	OperationID       string `json:"operation_id"`
	ResourceID        string `json:"resource_id,omitempty"`
	Outcome           string `json:"outcome"`
}

func (o *executionOwner) preservedOperation(claimID string) (fencedOperationRecord, bool) {
	if o == nil || !hash(claimID) {
		return fencedOperationRecord{}, false
	}
	o.mu.Lock()
	execution := o.steps[claimID]
	retExecution := o.retirementSteps[claimID]
	o.mu.Unlock()
	if execution != nil {
		execution.mu.Lock()
		defer execution.mu.Unlock()
		step := execution.create
		if step == nil || step.claim.ID != claimID {
			step = execution.start
		}
		if step != nil && step.claim.ID == claimID {
			opID := step.current.OperationID
			if opID == "" {
				opID = step.accepted.OperationID
			}
			resID := step.current.ResourceID
			if resID == "" {
				resID = step.accepted.ResourceID
			}
			outcome := step.current.Outcome
			if o.isFenced() {
				outcome = "unknown"
			}
			return fencedOperationRecord{
				Version:           "native-fenced-operation/v1",
				Fenced:            o.isFenced(),
				MutationDenied:    o.isFenced(),
				ReleaseAuthorized: false,
				PermitID:          step.claim.PermitID,
				Step:              step.claim.Step,
				StepClaimID:       step.claim.ID,
				OperationID:       opID,
				ResourceID:        resID,
				Outcome:           outcome,
			}, true
		}
	}
	if retExecution != nil {
		retExecution.mu.Lock()
		defer retExecution.mu.Unlock()
		if retExecution.retirement != nil {
			for _, candidate := range []*ownerRetirementStep{retExecution.retirement.stop, retExecution.retirement.deleted} {
				if candidate != nil && candidate.claim.ID == claimID {
					opID := candidate.current.OperationID
					if opID == "" {
						opID = candidate.accepted.OperationID
					}
					outcome := candidate.current.Outcome
					if o.isFenced() {
						outcome = "unknown"
					}
					return fencedOperationRecord{
						Version:           "native-fenced-operation/v1",
						Fenced:            o.isFenced(),
						MutationDenied:    o.isFenced(),
						ReleaseAuthorized: false,
						PermitID:          candidate.claim.PermitID,
						Step:              candidate.claim.Step,
						StepClaimID:       candidate.claim.ID,
						OperationID:       opID,
						ResourceID:        candidate.current.ResourceID,
						Outcome:           outcome,
					}, true
				}
			}
		}
	}
	return fencedOperationRecord{}, false
}

func (o *executionOwner) serveFencedOperation(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/native/fenced-operations/") {
		return false
	}
	o.setEpochHeaders(w)
	claimID := strings.TrimPrefix(r.URL.Path, "/v1/native/fenced-operations/")
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || !hash(claimID) {
		http.Error(w, "exact fenced-operation GET required", http.StatusBadRequest)
		return true
	}
	rec, ok := o.preservedOperation(claimID)
	if !ok {
		http.NotFound(w, r)
		return true
	}
	respond(w, http.StatusOK, rec)
	return true
}

func (o *executionOwner) enforceRequestEpoch(w http.ResponseWriter, r *http.Request) bool {
	o.setEpochHeaders(w)
	if o.isFenced() {
		http.Error(w, "native owner fenced; retain charges", http.StatusConflict)
		return false
	}
	epochVals := r.Header.Values(nativeidentity.OwnerEpochHeader)
	scopeVals := r.Header.Values(nativeidentity.OwnerEpochScopeHeader)
	if !o.fenceState.requireExplicit && len(epochVals) == 0 && len(scopeVals) == 0 {
		return true
	}
	scopeHash := o.epoch.scope.scopeHash()
	if !o.epoch.scope.valid() || !hash(o.epoch.incarnation) || !hash(scopeHash) {
		http.Error(w, "native owner epoch unavailable; retain charges", http.StatusConflict)
		return false
	}
	if len(epochVals) != 1 || epochVals[0] != o.epoch.incarnation {
		http.Error(w, "explicit matching owner epoch required; retain charges", http.StatusConflict)
		return false
	}
	if (o.fenceState.requireExplicit || len(scopeVals) > 0) && (len(scopeVals) != 1 || scopeVals[0] != scopeHash) {
		http.Error(w, "explicit matching owner scope required; retain charges", http.StatusConflict)
		return false
	}
	if _, err := o.verifyLiveOwnerSurface(r.Context()); err != nil {
		http.Error(w, "native owner surface unavailable or fenced; retain charges", http.StatusConflict)
		return false
	}
	return true
}

func (o *executionOwner) serveOwnerEpoch(w http.ResponseWriter, r *http.Request, serverLeaf, claimLeaf string) bool {
	if r.URL.Path != nativeidentity.OwnerEpochPath {
		return false
	}
	o.setEpochHeaders(w)
	if r.Method != http.MethodGet || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 {
		http.Error(w, "exact owner-epoch GET required", http.StatusBadRequest)
		return true
	}
	challenges := r.Header.Values(nativeidentity.OwnerEpochChallengeHeader)
	if len(challenges) != 1 {
		http.Error(w, "single owner-epoch challenge required", http.StatusBadRequest)
		return true
	}
	challenge, ok := o.takeEpochChallenge(challenges[0])
	if !ok {
		http.Error(w, "invalid or replayed owner-epoch challenge", http.StatusConflict)
		return true
	}
	scopeHash := o.epoch.scope.scopeHash()
	if o.isFenced() || !o.epoch.scope.valid() || !hash(o.epoch.incarnation) || !hash(scopeHash) {
		http.Error(w, "owner epoch unavailable; retain charges", http.StatusConflict)
		return true
	}
	if epochVals := r.Header.Values(nativeidentity.OwnerEpochHeader); len(epochVals) > 0 {
		if len(epochVals) != 1 || epochVals[0] != o.epoch.incarnation {
			http.Error(w, "owner epoch mismatch; retain charges", http.StatusConflict)
			return true
		}
	}
	if scopeVals := r.Header.Values(nativeidentity.OwnerEpochScopeHeader); len(scopeVals) > 0 {
		if len(scopeVals) != 1 || scopeVals[0] != scopeHash {
			http.Error(w, "owner scope mismatch; retain charges", http.StatusConflict)
			return true
		}
	}
	snapshot, err := o.snapshotOwnerEpoch(r.Context(), o.epoch.scope, o.epoch.incarnation, challenge)
	if err != nil || snapshot.challenge != challenge || !snapshot.epoch.matches(o.epoch.scope, o.epoch.incarnation, challenge) {
		if r.Context().Err() == nil {
			o.fence()
		}
		http.Error(w, "owner epoch snapshot unavailable; retain charges", http.StatusConflict)
		return true
	}
	identity, err := o.verifyLiveOwnerSurface(r.Context())
	if err != nil {
		http.Error(w, "owner surface fenced; retain charges", http.StatusConflict)
		return true
	}
	record := nativeidentity.OwnerEpochRecord{
		Version:             nativeidentity.OwnerEpochVersion,
		DomainID:            identity.DomainID(),
		PolicyDigest:        o.api.PolicyDigest(),
		OwnerClientLeaf:     claimLeaf,
		OwnerServerLeaf:     serverLeaf,
		ScopeSHA256:         scopeHash,
		Incarnation:         o.epoch.incarnation,
		Challenge:           challenges[0],
		NativeServerKey:     identity.ServerKey(),
		NativeOrigin:        identity.Origin(),
		NativeScope:         identity.Scope(),
		NativeServerName:    identity.ServerName(),
		NativeServerVersion: identity.ServerVersion(),
	}
	if !record.Valid() {
		o.fence()
		http.Error(w, "owner epoch record invalid; retain charges", http.StatusConflict)
		return true
	}
	raw, err := json.Marshal(record)
	if err != nil || r.Context().Err() != nil {
		http.Error(w, "owner epoch encoding unavailable", http.StatusServiceUnavailable)
		return true
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
	return true
}
