//go:build linux

package tier1writer

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	common "github.com/cloudbase/garm-provider-common/params"
)

const (
	// Owner-role operation-scoped claim routes matching nativecontrol.ClaimClient
	// so cmd/capacity-native-domain authenticates directly to capacity-tier1-writer
	// without ever opening the canonical active ledger.
	RouteOwnerClaimExecution    = "/v1/native/claims"
	RouteOwnerClaimCreate       = "/v1/native/claims/create-stopped"
	RouteOwnerClaimBootstrap    = "/v1/native/claims/bootstrap"
	RouteOwnerClaimStart        = "/v1/native/claims/start"
	RouteOwnerClaimRetireStop   = "/v1/native/claims/retire-stop"
	RouteOwnerClaimRetireDelete = "/v1/native/claims/retire-delete"

	// Gateway-role guarded runner lifecycle routes.
	RouteGatewayCreate  = "/v1/tier1/gateway/create"
	RouteGatewayRecover = "/v1/tier1/gateway/recover"
	RouteGatewayGet     = "/v1/tier1/gateway/get"
	RouteGatewayList    = "/v1/tier1/gateway/list"
	RouteGatewayDelete  = "/v1/tier1/gateway/delete"

	gatewayCreateRecoveryRequired = "original_create_recovery_required"
	guardedDirPreAdmissionRetry   = "dir_pre_admission_retry"
)

var (
	errGatewayCreateRecoveryRequired = errors.New("exact original CREATE requires readback")
	errGuardedDirPreAdmissionRetry   = fmt.Errorf("%w: original dir registration is pending admission", ErrConflict)
	errGatewayCreateTransport        = fmt.Errorf("%w: guarded CREATE transport interrupted", ErrUnavailable)
)

type GatewayCreateRequest struct {
	MutationHeader
	Bootstrap common.BootstrapInstance         `json:"bootstrap"`
	Authority admission.StockProviderAuthority `json:"authority"`
}

type GatewayCreateResponse struct {
	MutationReceipt
	Instance common.ProviderInstance `json:"instance"`
}

type GatewayRecoverRequest struct {
	Generation uint64                           `json:"generation"`
	Bootstrap  common.BootstrapInstance         `json:"bootstrap"`
	Authority  admission.StockProviderAuthority `json:"authority"`
}

type GatewayRecoverResponse struct {
	Generation uint64                             `json:"generation"`
	Record     admission.GuardedStockCreateRecord `json:"record"`
	Handle     string                             `json:"handle"`
	Dir        *GatewayDirRecoverIdentity         `json:"dir,omitempty"`
}

type GatewayDirRecoverIdentity struct {
	Authority  admission.StockProviderAuthority `json:"authority"`
	NativeName string                           `json:"native_name"`
}

type GatewayGetRequest struct {
	Handle    string                           `json:"handle"`
	Authority admission.StockProviderAuthority `json:"authority"`
}

type GatewayListRequest struct {
	Authority admission.StockProviderAuthority `json:"authority"`
}

type GatewayDeleteRequest struct {
	MutationHeader
	Handle    string                           `json:"handle"`
	Authority admission.StockProviderAuthority `json:"authority"`
}

type GatewayDeleteResponse struct {
	MutationReceipt
	Receipt        gateway.DeletionReceipt          `json:"receipt"`
	BlockedReason  gateway.NativeStockBlockedReason `json:"blocked_reason,omitempty"`
	OperatorAction string                           `json:"operator_action,omitempty"`
}

type ownerClaimExecReq struct {
	PermitID       string `json:"permit_id"`
	EnvelopeDigest string `json:"envelope_digest"`
}

type ownerClaimStepReq struct {
	PermitID       string `json:"permit_id"`
	EnvelopeDigest string `json:"envelope_digest"`
	ParentClaimID  string `json:"parent_claim_id"`
}

type ownerClaimRetireReq struct {
	PermitID     string `json:"permit_id"`
	IntentDigest string `json:"intent_digest"`
}

func decodeCanonicalOwnerBody(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) {
		return ErrConflict
	}
	canonical, err := json.Marshal(dst)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) {
		return ErrConflict
	}
	return nil
}

func isHexLen(s string, wantBytes int) bool {
	if len(s) != wantBytes*2 {
		return false
	}
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == wantBytes && hex.EncodeToString(raw) == s
}

// AttachActiveNativeStock attaches the writer's active-ledger guarded
// NativeStock facade (constructed strictly via gateway.NewActiveGuardedNativeStock).
func (s *Server) AttachActiveNativeStock(ns *gateway.NativeStock) error {
	if s == nil || ns == nil || !ns.ActiveGuarded() {
		return ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nativeStock = ns
	return nil
}

func (s *Server) activeNativeStock() *gateway.NativeStock {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nativeStock
}

// serveOwnerClaim handles exact nativecontrol.ClaimClient operation-scoped
// claims checked directly at the owner mTLS boundary against the active writer
// authority and canonical v33 active ledger.
func (s *Server) serveOwnerClaim(w http.ResponseWriter, r *http.Request, role admission.Tier1WriterRole, auth admission.Tier1WriterAuthorityState) bool {
	switch r.URL.Path {
	case RouteOwnerClaimExecution, RouteOwnerClaimCreate, RouteOwnerClaimBootstrap, RouteOwnerClaimStart, RouteOwnerClaimRetireStop, RouteOwnerClaimRetireDelete:
	default:
		return false
	}
	if role != admission.Tier1RoleOwner {
		writeError(w, http.StatusForbidden, "role_forbidden", "owner role required")
		return true
	}
	if auth.Status != "active" {
		writeError(w, http.StatusConflict, "fenced_or_inactive", "writer authority not active")
		return true
	}
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
		writeError(w, http.StatusBadRequest, "bad_request", "canonical POST JSON required")
		return true
	}
	ownerAuth, err := admission.AuthenticateNativeOwner(r.TLS)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "owner_auth_failed", "verified native owner TLS required")
		return true
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	if err != nil || len(raw) == 0 || len(raw) > 4096 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid claim body")
		return true
	}

	var out any
	switch r.URL.Path {
	case RouteOwnerClaimExecution:
		var in ownerClaimExecReq
		if decodeCanonicalOwnerBody(raw, &in) != nil || !isHexLen(in.PermitID, 16) || !isHexLen(in.EnvelopeDigest, 32) {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid execution claim")
			return true
		}
		out, err = s.store.ConsumeNativeExecution(r.Context(), ownerAuth, in.PermitID, in.EnvelopeDigest)
	case RouteOwnerClaimCreate:
		var in ownerClaimStepReq
		if decodeCanonicalOwnerBody(raw, &in) != nil || !isHexLen(in.PermitID, 16) || !isHexLen(in.EnvelopeDigest, 32) || !isHexLen(in.ParentClaimID, 32) {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid create claim")
			return true
		}
		out, err = s.store.ClaimNativeCreate(r.Context(), ownerAuth, in.PermitID, in.EnvelopeDigest, in.ParentClaimID)
	case RouteOwnerClaimBootstrap:
		var in ownerClaimStepReq
		if decodeCanonicalOwnerBody(raw, &in) != nil || !isHexLen(in.PermitID, 16) || !isHexLen(in.EnvelopeDigest, 32) || !isHexLen(in.ParentClaimID, 32) {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid bootstrap claim")
			return true
		}
		out, err = s.store.ClaimNativeBootstrap(r.Context(), ownerAuth, in.PermitID, in.EnvelopeDigest, in.ParentClaimID)
	case RouteOwnerClaimStart:
		var in ownerClaimStepReq
		if decodeCanonicalOwnerBody(raw, &in) != nil || !isHexLen(in.PermitID, 16) || !isHexLen(in.EnvelopeDigest, 32) || !isHexLen(in.ParentClaimID, 32) {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid start claim")
			return true
		}
		out, err = s.store.ClaimNativeStart(r.Context(), ownerAuth, in.PermitID, in.EnvelopeDigest, in.ParentClaimID)
	case RouteOwnerClaimRetireStop:
		var in ownerClaimRetireReq
		if decodeCanonicalOwnerBody(raw, &in) != nil || !isHexLen(in.PermitID, 16) || !isHexLen(in.IntentDigest, 32) {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid retire-stop claim")
			return true
		}
		out, err = s.store.ClaimNativeRetirement(r.Context(), ownerAuth, in.PermitID, in.IntentDigest, admission.NativeRetireStop)
	case RouteOwnerClaimRetireDelete:
		var in ownerClaimRetireReq
		if decodeCanonicalOwnerBody(raw, &in) != nil || !isHexLen(in.PermitID, 16) || !isHexLen(in.IntentDigest, 32) {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid retire-delete claim")
			return true
		}
		out, err = s.store.ClaimNativeRetirement(r.Context(), ownerAuth, in.PermitID, in.IntentDigest, admission.NativeRetireDelete)
	}
	if err != nil {
		writeError(w, http.StatusConflict, "claim_refused", "operation claim unavailable or already consumed")
		return true
	}
	// Exact canonical JSON response expected by nativecontrol.ClaimClient.
	payload, err := json.Marshal(out)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "claim encoding failed")
		return true
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(payload)
	return true
}

func scopeAuthorized(act admission.Tier1ActivationRecord, auth admission.StockProviderAuthority) bool {
	for _, sc := range act.Spec.Scopes {
		if sc.Authority == auth && sc.PoolID == auth.PoolID && !act.Spec.IsPoolDetached(sc.PoolID) {
			return true
		}
	}
	return false
}

// serveGatewayLifecycle dispatches gateway-role guarded CREATE, read-only
// Recover, Get, List, and drained/ZFS-proved Delete through the writer's
// canonical active NativeStock coordinator.
func gatewayCreateIdentity(b common.BootstrapInstance, authority admission.StockProviderAuthority) (admission.Tier1GatewayCreateIdentity, error) {
	if b.PoolID != authority.PoolID {
		return admission.Tier1GatewayCreateIdentity{}, gateway.ErrPolicy
	}
	digest, err := gateway.StockCommandDigest(authority.Controller, authority.ProviderName, b)
	if err != nil {
		return admission.Tier1GatewayCreateIdentity{}, err
	}
	return admission.Tier1GatewayCreateIdentity{
		Authority: authority, RunnerName: b.Name, StockCommandDigest: digest,
	}, nil
}

func (s *Server) serveGatewayLifecycle(w http.ResponseWriter, r *http.Request, role admission.Tier1WriterRole, peerFP string, act admission.Tier1ActivationRecord, auth admission.Tier1WriterAuthorityState) bool {
	switch r.URL.Path {
	case RouteGatewayCreate, RouteGatewayRecover, RouteGatewayGet, RouteGatewayList, RouteGatewayDelete:
	default:
		return false
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return true
	}
	if role != admission.Tier1RoleGateway {
		writeError(w, http.StatusForbidden, "role_forbidden", "gateway role required")
		return true
	}
	ns := s.activeNativeStock()

	switch r.URL.Path {
	case RouteGatewayCreate:
		var req GatewayCreateRequest
		if _, err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return true
		}
		if auth.Status != "active" {
			writeError(w, http.StatusConflict, "fenced_or_inactive", "writer authority fenced or inactive")
			return true
		}
		if req.Generation != auth.Generation || !isHexLen(req.OperationID, 32) {
			writeError(w, http.StatusConflict, "authority_conflict", "stale generation or invalid operation id")
			return true
		}
		if !scopeAuthorized(act, req.Authority) {
			writeError(w, http.StatusForbidden, "scope_forbidden", "pool authority not activated")
			return true
		}
		if act.Spec.GuardsDirPool(req.Authority.PoolID) {
			s.serveGuardedDirProviderCreate(w, r, peerFP, req)
			return true
		}
		if ns == nil || !ns.ActiveGuarded() {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "active native stock coordinator not attached")
			return true
		}
		// Use the exact normalized guarded command, not an abbreviated set
		// of bootstrap fields. This never persists renewable credentials.
		subject, err := gatewayCreateIdentity(req.Bootstrap, req.Authority)
		if err != nil || req.Bootstrap.OSType != common.Linux || !req.Bootstrap.JitConfigEnabled ||
			req.Bootstrap.UserDataOptions.EnableBootDebug || len(req.Bootstrap.UserDataOptions.ExtraPackages) != 0 ||
			len(req.Bootstrap.SSHKeys) != 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid guarded CREATE request")
			return true
		}
		if req.OperationID != admission.Tier1GatewayCreateOperationID(subject.Authority, subject.RunnerName) {
			mapAdmissionError(w, admission.ErrTier1OperationConflict)
			return true
		}
		attempt, err := s.store.BeginActiveTier1GatewayCreate(r.Context(), req.OperationID, req.Generation, peerFP, subject, s.readPlacementPressure(r.Context(), req.OperationID, req.Authority)...)
		if err != nil {
			switch {
			case errors.Is(err, admission.ErrTier1HistoricalGatewayCreate):
				writeError(w, http.StatusConflict, gatewayCreateRecoveryRequired, "original CREATE is recorded; use exact original recovery")
			case errors.Is(err, admission.ErrUncertain):
				writeError(w, http.StatusServiceUnavailable, gatewayCreateRecoveryRequired, "original CREATE outcome unresolved; use exact original recovery")
			default:
				mapAdmissionError(w, err)
			}
			return true
		}
		inst, err := ns.CreateStockProvider(r.Context(), req.Bootstrap, req.Authority)
		if err != nil {
			// A lower refusal is not proof dispatch never happened.
			// Preserve the pending operation across this response or restart.
			writeError(w, http.StatusServiceUnavailable, "create_unavailable", "guarded CREATE unavailable; charges retained")
			return true
		}
		seq, recErr := s.store.CompleteActiveTier1GatewayCreate(r.Context(), attempt, inst.ProviderID)
		if recErr != nil {
			mapAdmissionError(w, recErr)
			return true
		}
		writeJSON(w, http.StatusOK, GatewayCreateResponse{
			MutationReceipt: MutationReceipt{OperationID: req.OperationID, Generation: req.Generation, AuditSequence: seq},
			Instance:        inst,
		})
		return true

	case RouteGatewayRecover:
		var req GatewayRecoverRequest
		if _, err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return true
		}
		if auth.Status != "active" {
			writeError(w, http.StatusConflict, "fenced_or_inactive", "writer authority fenced or inactive")
			return true
		}
		if req.Generation != auth.Generation {
			writeError(w, http.StatusConflict, "authority_conflict", "stale writer generation")
			return true
		}
		if !scopeAuthorized(act, req.Authority) {
			writeError(w, http.StatusForbidden, "scope_forbidden", "pool authority not activated")
			return true
		}
		subject, err := gatewayCreateIdentity(req.Bootstrap, req.Authority)
		if err != nil || admission.Tier1GatewayCreateOperationID(subject.Authority, subject.RunnerName) == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid guarded recovery request")
			return true
		}
		if act.Spec.GuardsDirPool(req.Authority.PoolID) {
			s.serveGuardedDirProviderRecover(w, r, peerFP, req.Generation, subject)
			return true
		}
		if ns == nil || !ns.ActiveGuarded() {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "active native stock coordinator not attached")
			return true
		}
		rec, err := ns.RecoverStockProviderCreate(r.Context(), req.Bootstrap, req.Authority)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "recovery_unavailable", "guarded CREATE unresolved; charge retained")
			return true
		}
		original := rec.Handle.Handle.String()
		if original == "" || s.store.ReconcileActiveTier1GatewayCreate(r.Context(), req.Generation, peerFP, subject, original) != nil {
			writeError(w, http.StatusServiceUnavailable, "recovery_unavailable", "exact CREATE outcome unresolved; charge retained")
			return true
		}
		writeJSON(w, http.StatusOK, GatewayRecoverResponse{
			Generation: auth.Generation,
			Record:     rec,
			Handle:     original,
		})
		return true

	case RouteGatewayGet:
		var req GatewayGetRequest
		if _, err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return true
		}
		if !scopeAuthorized(act, req.Authority) {
			writeError(w, http.StatusForbidden, "scope_forbidden", "pool authority not activated")
			return true
		}
		if act.Spec.GuardsDirPool(req.Authority.PoolID) {
			s.serveGuardedDirProviderGet(w, r, req)
			return true
		}
		if ns == nil || !ns.ActiveGuarded() {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "active native stock coordinator not attached")
			return true
		}
		inst, err := ns.GetStockProvider(r.Context(), req.Handle, req.Authority)
		if err != nil {
			if errors.Is(err, gateway.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "instance already released")
				return true
			}
			writeError(w, http.StatusServiceUnavailable, "get_unavailable", "guarded Get unavailable")
			return true
		}
		writeJSON(w, http.StatusOK, inst)
		return true

	case RouteGatewayList:
		var req GatewayListRequest
		if _, err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return true
		}
		if !scopeAuthorized(act, req.Authority) {
			writeError(w, http.StatusForbidden, "scope_forbidden", "pool authority not activated")
			return true
		}
		if act.Spec.GuardsDirPool(req.Authority.PoolID) {
			s.serveGuardedDirProviderList(w, r, req)
			return true
		}
		if ns == nil || !ns.ActiveGuarded() {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "active native stock coordinator not attached")
			return true
		}
		list, err := ns.ListStockProvider(r.Context(), req.Authority)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "list_unavailable", "guarded List unavailable")
			return true
		}
		writeJSON(w, http.StatusOK, list)
		return true

	case RouteGatewayDelete:
		var req GatewayDeleteRequest
		if _, err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return true
		}
		if auth.Status != "active" {
			writeError(w, http.StatusConflict, "fenced_or_inactive", "writer authority fenced or inactive")
			return true
		}
		if req.Generation != auth.Generation || !isHexLen(req.OperationID, 32) {
			writeError(w, http.StatusConflict, "authority_conflict", "stale generation or invalid operation id")
			return true
		}
		if err := validateGatewayDeleteOperation(act, req); err != nil {
			switch {
			case errors.Is(err, ErrForbidden):
				writeError(w, http.StatusForbidden, "scope_forbidden", "pool authority not activated")
			case errors.Is(err, admission.ErrTier1OperationConflict):
				mapAdmissionError(w, err)
			default:
				writeError(w, http.StatusBadRequest, "bad_request", "canonical original DELETE handle required")
			}
			return true
		}
		if act.Spec.GuardsDirPool(req.Authority.PoolID) {
			s.serveGuardedDirProviderDelete(w, r, req)
			return true
		}
		if ns == nil || !ns.ActiveGuarded() {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "active native stock coordinator not attached")
			return true
		}
		receipt, blocked, err := ns.DeleteStockProviderWithReason(r.Context(), req.Handle, req.Authority)
		if err != nil {
			writeJSON(w, http.StatusConflict, GatewayDeleteResponse{
				MutationReceipt: MutationReceipt{OperationID: req.OperationID, Generation: req.Generation},
				BlockedReason:   blocked,
				OperatorAction:  blocked.OperatorAction(),
			})
			return true
		}
		writeJSON(w, http.StatusOK, GatewayDeleteResponse{
			MutationReceipt: MutationReceipt{OperationID: req.OperationID, Generation: req.Generation},
			Receipt:         receipt,
			BlockedReason:   blocked,
		})
		return true
	}
	return false
}

// Client lifecycle methods.
func (c *Client) CreateStockProvider(ctx context.Context, opID string, generation uint64, b common.BootstrapInstance, authority admission.StockProviderAuthority) (GatewayCreateResponse, error) {
	var out GatewayCreateResponse
	err := c.doJSON(ctx, http.MethodPost, RouteGatewayCreate, GatewayCreateRequest{
		MutationHeader: MutationHeader{OperationID: opID, Generation: generation},
		Bootstrap:      b,
		Authority:      authority,
	}, &out)
	return out, err
}

func (c *Client) RecoverStockProviderCreate(ctx context.Context, generation uint64, b common.BootstrapInstance, authority admission.StockProviderAuthority) (GatewayRecoverResponse, error) {
	var out GatewayRecoverResponse
	err := c.doJSON(ctx, http.MethodPost, RouteGatewayRecover, GatewayRecoverRequest{
		Generation: generation,
		Bootstrap:  b,
		Authority:  authority,
	}, &out)
	return out, err
}

func (c *Client) GetStockProvider(ctx context.Context, handle string, authority admission.StockProviderAuthority) (common.ProviderInstance, error) {
	var out common.ProviderInstance
	err := c.doJSON(ctx, http.MethodPost, RouteGatewayGet, GatewayGetRequest{
		Handle:    handle,
		Authority: authority,
	}, &out)
	return out, err
}

func (c *Client) ListStockProvider(ctx context.Context, authority admission.StockProviderAuthority) ([]common.ProviderInstance, error) {
	var out []common.ProviderInstance
	err := c.doJSON(ctx, http.MethodPost, RouteGatewayList, GatewayListRequest{
		Authority: authority,
	}, &out)
	return out, err
}

func (c *Client) DeleteStockProviderWithReason(ctx context.Context, opID string, generation uint64, handle string, authority admission.StockProviderAuthority) (GatewayDeleteResponse, error) {
	var out GatewayDeleteResponse
	if c == nil || c.http == nil || ctx == nil {
		return out, ErrUnavailable
	}
	if !c.matchesGeneration(generation) {
		return out, ErrConflict
	}
	rawIn, err := json.Marshal(GatewayDeleteRequest{
		MutationHeader: MutationHeader{OperationID: opID, Generation: generation},
		Handle:         handle,
		Authority:      authority,
	})
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+RouteGatewayDelete, bytes.NewReader(rawIn))
	if err != nil {
		return out, ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	c.addLineagePin(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return out, ErrUnavailable
	}
	defer resp.Body.Close()
	if leaf := verifiedPeerLeaf(resp.TLS); leaf == nil || !equalDigest(LeafFingerprint(leaf), c.serverFP) {
		return out, ErrUnauthorized
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return out, ErrUnavailable
	}
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusForbidden {
			return out, ErrForbidden
		}
		if resp.StatusCode == http.StatusUnauthorized {
			return out, ErrUnauthorized
		}
		return out, ErrConflict
	}
	return out, nil
}

// Unused sync import guard removed when server.mu is added in server_linux.go.
var _ sync.Locker
