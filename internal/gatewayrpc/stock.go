package gatewayrpc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
	common "github.com/cloudbase/garm-provider-common/params"
)

const (
	legacyStockCreatePath = "/v1/stock/create"
	// NativeStockCreatePath and its companion lifecycle routes are reserved for
	// the guarded native original-handle contract. A legacy client or server
	// cannot cross into these routes, and name-shaped IDs are refused.
	NativeStockCreatePath = "/v1/stock/native-original/create"
	NativeStockGetPath    = "/v1/stock/native-original/get"
	NativeStockListPath   = "/v1/stock/native-original/list"
	NativeStockDeletePath = "/v1/stock/native-original/delete"
)

type NativeStockIdentity struct {
	Handle string `json:"handle,omitempty"`
	PoolID string `json:"pool_id"`
}

type NativeStockDeletionRequest struct {
	Controller string `json:"controller"`
	Handle     string `json:"handle"`
	PoolID     string `json:"pool_id"`
}

func IsNativeStockPath(path string) bool {
	return path == NativeStockCreatePath || path == NativeStockGetPath || path == NativeStockListPath || path == NativeStockDeletePath
}

// StockScope is administrator-owned configuration, not request JSON. Stock
// leaves must be separate from ALL prepared/provider/source leaves on the service.
type StockScope struct {
	Controller        string `json:"controller"`
	PoolID            string `json:"pool_id"`
	ProviderName      string `json:"provider_name"`
	ClientFingerprint string `json:"client_fingerprint"`
}

// NativeStockService is implemented by *gateway.NativeStock and by the active
// Tier 1 writer RPC gateway bridge (which routes all guarded mutations over
// mTLS 1.3 to the separately operated writer service without opening the
// canonical active ledger in the gateway process).
type NativeStockService interface {
	AuthorizesStockAuthority(authority admission.StockProviderAuthority) bool
	CreateStockProvider(ctx context.Context, b common.BootstrapInstance, authority admission.StockProviderAuthority) (common.ProviderInstance, error)
	GetStockProvider(ctx context.Context, rawHandle string, authority admission.StockProviderAuthority) (common.ProviderInstance, error)
	ListStockProvider(ctx context.Context, authority admission.StockProviderAuthority) ([]common.ProviderInstance, error)
	DeleteStockProviderWithReason(ctx context.Context, rawHandle string, authority admission.StockProviderAuthority) (gateway.DeletionReceipt, gateway.NativeStockBlockedReason, error)
}

type nativeStockDeleteBlocked struct {
	Error          string                           `json:"error"`
	BlockedReason  gateway.NativeStockBlockedReason `json:"blocked_reason"`
	OperatorAction string                           `json:"operator_action"`
}

// NativeStockDeleteHold is an authenticated failure to release a guarded slot.
// Its text comes from the client's fixed reason list.
type NativeStockDeleteHold struct {
	Reason gateway.NativeStockBlockedReason
}

func (e *NativeStockDeleteHold) Error() string {
	return string(e.Reason) + ". " + e.Reason.OperatorAction()
}

func (e *NativeStockDeleteHold) Unwrap() error { return ErrUnavailable }

func readNativeStockDeleteHold(body io.Reader) error {
	const maxHold = 4096
	raw, err := io.ReadAll(io.LimitReader(body, maxHold+1))
	var blocked nativeStockDeleteBlocked
	if err != nil || len(raw) > maxHold || Decode(bytes.NewReader(raw), &blocked) != nil ||
		blocked.Error != "stock provider outcome unavailable" {
		return ErrUnavailable
	}
	action := blocked.BlockedReason.OperatorAction()
	if action == "" || blocked.OperatorAction != action {
		return ErrUnavailable
	}
	return &NativeStockDeleteHold{Reason: blocked.BlockedReason}
}

type StockHandler struct {
	facade   *gateway.Facade
	native   NativeStockService
	scopes   map[string]StockScope
	inFlight chan struct{}
}

// NewStockHandler intentionally does not alter NewHandler's prepared contract.
// The existing handler supplies its actual ordinary/source leaf allowlists, so
// the caller cannot accidentally omit a conflicting identity. No listener starts.
func NewStockHandler(base *Handler, scopes []StockScope) (*StockHandler, error) {
	if base == nil || base.facade == nil || len(scopes) == 0 {
		return nil, ErrConfiguration
	}
	f := base.facade
	// A startup flag cannot prove exclusive native ownership. Refuse runtime
	// activation until an independently verified host authority is implemented.
	if f.RuntimeOriginalPreparationRequired() {
		return nil, ErrConfiguration
	}
	occupied := map[string]bool{}
	for fp := range base.fingerprints {
		occupied[fp] = true
	}
	for fp := range base.sourceFingerprints {
		occupied[fp] = true
	}
	h := &StockHandler{facade: f, scopes: map[string]StockScope{}, inFlight: make(chan struct{}, 64)}
	for _, s := range scopes {
		raw, err := hex.DecodeString(s.ClientFingerprint)
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != s.ClientFingerprint || occupied[s.ClientFingerprint] || s.ProviderName == "" || !f.AuthorizesStockScope(s.Controller, s.PoolID) {
			return nil, ErrConfiguration
		}
		// One leaf has exactly one pool/provider/controller scope. No wildcard matching.
		if _, exists := h.scopes[s.ClientFingerprint]; exists {
			return nil, ErrConfiguration
		}
		h.scopes[s.ClientFingerprint] = s
	}
	return h, nil
}

// NewNativeStockHandler selects the concrete protected native coordinator. It
// retains the prepared handler's role separation and runtime refusal, and never
// falls back to the old direct-Incus create implementation after a failure.
func NewNativeStockHandler(base *Handler, native *gateway.NativeStock, scopes []StockScope) (*StockHandler, error) {
	if native == nil || native.RuntimeOriginalPreparationRequired() {
		return nil, ErrConfiguration
	}
	h, e := NewStockHandler(base, scopes)
	if e != nil {
		return nil, e
	}
	for _, scope := range scopes {
		if !native.AuthorizesStockAuthority(admission.StockProviderAuthority{Controller: scope.Controller, PoolID: scope.PoolID, ProviderName: scope.ProviderName, ClientFingerprint: scope.ClientFingerprint}) {
			return nil, ErrConfiguration
		}
	}
	h.native = native
	return h, nil
}

// NewGuardedNativeStockHandler requires a facade built via
// gateway.NewGuardedNativeStock so CREATE, Get, List and Delete execute on the
// guarded Tier 1 lifecycle with no fallback to an unguarded native facade.
func NewGuardedNativeStockHandler(base *Handler, native *gateway.NativeStock, scopes []StockScope) (*StockHandler, error) {
	if native == nil || !native.Guarded() {
		return nil, ErrConfiguration
	}
	return NewNativeStockHandler(base, native, scopes)
}

// NewActiveNativeStockHandler mounts an active Tier 1 writer RPC bridge behind
// the exact native-original routes (/v1/stock/native-original/{create,get,list,delete})
// while preserving strict mTLS leaf role separation from base provider/source
// credentials and never opening the canonical active ledger inside the gateway.
func NewActiveNativeStockHandler(base *Handler, active NativeStockService, scopes []StockScope) (*StockHandler, error) {
	if base == nil || base.facade == nil || active == nil || len(scopes) == 0 {
		return nil, ErrConfiguration
	}
	occupied := map[string]bool{}
	for fp := range base.fingerprints {
		occupied[fp] = true
	}
	for fp := range base.sourceFingerprints {
		occupied[fp] = true
	}
	h := &StockHandler{facade: base.facade, native: active, scopes: map[string]StockScope{}, inFlight: make(chan struct{}, 64)}
	for _, s := range scopes {
		raw, err := hex.DecodeString(s.ClientFingerprint)
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != s.ClientFingerprint || occupied[s.ClientFingerprint] || s.ProviderName == "" || !base.facade.AuthorizesStockScope(s.Controller, s.PoolID) {
			return nil, ErrConfiguration
		}
		if _, exists := h.scopes[s.ClientFingerprint]; exists {
			return nil, ErrConfiguration
		}
		auth := admission.StockProviderAuthority{
			Controller: s.Controller, PoolID: s.PoolID,
			ProviderName: s.ProviderName, ClientFingerprint: s.ClientFingerprint,
		}
		if !active.AuthorizesStockAuthority(auth) {
			return nil, ErrConfiguration
		}
		h.scopes[s.ClientFingerprint] = s
	}
	return h, nil
}

// NewStandaloneActiveNativeStockHandler mounts an active Tier 1 writer RPC
// bridge behind /v1/stock/native-original/{create,get,list,delete} without
// constructing or requiring an offline gateway.Facade or local SQLite ledger.
func NewStandaloneActiveNativeStockHandler(active NativeStockService, scopes []StockScope, reservedFingerprints []string) (*StockHandler, error) {
	if active == nil || len(scopes) == 0 {
		return nil, ErrConfiguration
	}
	occupied := map[string]bool{}
	for _, fp := range reservedFingerprints {
		if fp == "" {
			continue
		}
		raw, err := hex.DecodeString(fp)
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != fp {
			return nil, ErrConfiguration
		}
		occupied[fp] = true
	}
	h := &StockHandler{native: active, scopes: map[string]StockScope{}, inFlight: make(chan struct{}, 64)}
	for _, s := range scopes {
		raw, err := hex.DecodeString(s.ClientFingerprint)
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != s.ClientFingerprint || occupied[s.ClientFingerprint] || s.Controller == "" || s.PoolID == "" || s.ProviderName == "" {
			return nil, ErrConfiguration
		}
		if _, exists := h.scopes[s.ClientFingerprint]; exists {
			return nil, ErrConfiguration
		}
		auth := admission.StockProviderAuthority{
			Controller: s.Controller, PoolID: s.PoolID,
			ProviderName: s.ProviderName, ClientFingerprint: s.ClientFingerprint,
		}
		if !active.AuthorizesStockAuthority(auth) {
			return nil, ErrConfiguration
		}
		h.scopes[s.ClientFingerprint] = s
	}
	return h, nil
}

func (h *StockHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/json")
	fail := func(status int) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte("{\"error\":\"stock provider outcome unavailable\"}\n"))
	}
	if r.TLS == nil || r.TLS.Version < tls.VersionTLS13 || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		fail(http.StatusUnauthorized)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	verified := false
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) > 0 && chain[0].Equal(leaf) {
			verified = true
		}
	}
	if !verified {
		fail(http.StatusUnauthorized)
		return
	}
	sum := sha256.Sum256(leaf.Raw)
	scope, ok := h.scopes[hex.EncodeToString(sum[:])]
	if !ok {
		fail(http.StatusForbidden)
		return
	}
	if h.native == nil {
		if r.Method != http.MethodPost || r.URL.Path != legacyStockCreatePath || r.URL.RawQuery != "" {
			fail(http.StatusNotFound)
			return
		}
	} else {
		if r.Method != http.MethodPost || !IsNativeStockPath(r.URL.Path) || r.URL.RawQuery != "" || r.URL.EscapedPath() != r.URL.Path || r.URL.ForceQuery {
			fail(http.StatusNotFound)
			return
		}
	}
	if r.Header.Get("Content-Type") != "application/json" {
		fail(http.StatusUnsupportedMediaType)
		return
	}
	select {
	case h.inFlight <- struct{}{}:
		defer func() { <-h.inFlight }()
	default:
		fail(http.StatusServiceUnavailable)
		return
	}
	authority := admission.StockProviderAuthority{Controller: scope.Controller, PoolID: scope.PoolID, ProviderName: scope.ProviderName, ClientFingerprint: scope.ClientFingerprint}
	if h.native != nil && r.URL.Path != NativeStockCreatePath {
		switch r.URL.Path {
		case NativeStockGetPath:
			var req NativeStockIdentity
			if Decode(r.Body, &req) != nil {
				fail(http.StatusBadRequest)
				return
			}
			if req.PoolID != scope.PoolID {
				fail(http.StatusForbidden)
				return
			}
			if _, err := stockhandle.Parse(req.Handle); err != nil {
				fail(http.StatusBadRequest)
				return
			}
			got, err := h.native.GetStockProvider(r.Context(), req.Handle, authority)
			if err != nil {
				fail(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(got)
			return
		case NativeStockListPath:
			var req NativeStockIdentity
			if Decode(r.Body, &req) != nil || req.Handle != "" {
				fail(http.StatusBadRequest)
				return
			}
			if req.PoolID != scope.PoolID {
				fail(http.StatusForbidden)
				return
			}
			list, err := h.native.ListStockProvider(r.Context(), authority)
			if err != nil {
				fail(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(list)
			return
		case NativeStockDeletePath:
			var req NativeStockDeletionRequest
			if Decode(r.Body, &req) != nil {
				fail(http.StatusBadRequest)
				return
			}
			if req.Controller != scope.Controller || req.PoolID != scope.PoolID {
				fail(http.StatusForbidden)
				return
			}
			if _, err := stockhandle.Parse(req.Handle); err != nil {
				// Refuse fallback-to-name or malformed provider handles as authority.
				fail(http.StatusBadRequest)
				return
			}
			receipt, blocked, err := h.native.DeleteStockProviderWithReason(r.Context(), req.Handle, authority)
			if err != nil {
				action := blocked.OperatorAction()
				if action == "" {
					fail(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(nativeStockDeleteBlocked{
					Error: "stock provider outcome unavailable", BlockedReason: blocked, OperatorAction: action,
				})
				return
			}
			response := DeletionResponse{Name: req.Handle, PoolID: req.PoolID, Outcome: string(receipt.Outcome)}
			if receipt.Outcome == gateway.DeletionReleased {
				response.Resources = &ReleasedResources{CPU: receipt.Request.Resources.CPU, RAM: receipt.Request.Resources.RAM, Disk: receipt.Request.Resources.Disk, Runners: receipt.Request.Resources.Runners}
			}
			_ = json.NewEncoder(w).Encode(response)
			return
		default:
			fail(http.StatusNotFound)
			return
		}
	}
	var b common.BootstrapInstance
	if Decode(r.Body, &b) != nil {
		fail(http.StatusBadRequest)
		return
	}
	if b.PoolID != scope.PoolID {
		fail(http.StatusForbidden)
		return
	}
	var result common.ProviderInstance
	var err error
	if h.native != nil {
		result, err = h.native.CreateStockProvider(r.Context(), b, authority)
	} else {
		result, err = h.facade.CreateStockProvider(r.Context(), b, authority)
	}
	if err != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	// No request, token, bootstrap payload, or backend error is logged or reflected.
	_ = json.NewEncoder(w).Encode(result)
}

// CreateStockProvider retains the existing direct-Incus stock-provider-v1
// contract. A transport error is unknown, never permission to retry a CREATE.
func (c *Client) CreateStockProvider(ctx context.Context, b common.BootstrapInstance) (common.ProviderInstance, error) {
	result, err := c.stockCreate(ctx, legacyStockCreatePath, b)
	if err != nil {
		return common.ProviderInstance{}, err
	}
	if result.ProviderID != b.Name {
		return common.ProviderInstance{}, ErrUnavailable
	}
	return result, nil
}

// CreateNativeStockProvider is the distinct offline protected native contract.
// Only a committed opaque original handle can identify a successful response;
// neither a legacy name nor a retry on the legacy route is accepted.
func (c *Client) CreateNativeStockProvider(ctx context.Context, b common.BootstrapInstance) (common.ProviderInstance, error) {
	result, err := c.stockCreate(ctx, NativeStockCreatePath, b)
	if err != nil {
		return common.ProviderInstance{}, err
	}
	if result.ProviderID == b.Name {
		return common.ProviderInstance{}, ErrUnavailable
	}
	if _, err := stockhandle.Parse(result.ProviderID); err != nil {
		return common.ProviderInstance{}, ErrUnavailable
	}
	return result, nil
}

func (c *Client) stockCreate(ctx context.Context, path string, b common.BootstrapInstance) (common.ProviderInstance, error) {
	var result common.ProviderInstance
	if err := c.call(ctx, path, b, &result); err != nil {
		return common.ProviderInstance{}, err
	}
	if result.Name != b.Name || result.Status != common.InstanceRunning || result.OSType != b.OSType || result.OSArch != b.OSArch || len(result.ProviderFault) != 0 {
		return common.ProviderInstance{}, ErrUnavailable
	}
	return result, nil
}

func (c *Client) GetNativeStockProvider(ctx context.Context, req NativeStockIdentity) (common.ProviderInstance, error) {
	if req.PoolID == "" {
		return common.ProviderInstance{}, ErrConfiguration
	}
	handle, err := stockhandle.Parse(req.Handle)
	if err != nil {
		return common.ProviderInstance{}, ErrConfiguration
	}
	var result common.ProviderInstance
	if err := c.call(ctx, NativeStockGetPath, NativeStockIdentity{Handle: handle.String(), PoolID: req.PoolID}, &result); err != nil {
		return common.ProviderInstance{}, err
	}
	if result.ProviderID != handle.String() || result.Name == "" || result.ProviderID == result.Name || len(result.ProviderFault) != 0 {
		return common.ProviderInstance{}, ErrUnavailable
	}
	return result, nil
}

func (c *Client) ListNativeStockProvider(ctx context.Context, pool string) ([]common.ProviderInstance, error) {
	if pool == "" {
		return nil, ErrConfiguration
	}
	var result []common.ProviderInstance
	if err := c.call(ctx, NativeStockListPath, NativeStockIdentity{PoolID: pool}, &result); err != nil {
		return nil, err
	}
	if result == nil {
		return nil, ErrUnavailable
	}
	seenHandles := map[string]bool{}
	for _, instance := range result {
		if instance.Name == "" || instance.ProviderID == instance.Name || len(instance.ProviderFault) != 0 || seenHandles[instance.ProviderID] {
			return nil, ErrUnavailable
		}
		if _, err := stockhandle.Parse(instance.ProviderID); err != nil {
			return nil, ErrUnavailable
		}
		seenHandles[instance.ProviderID] = true
	}
	return result, nil
}

func (c *Client) DeleteNativeStockProvider(ctx context.Context, req NativeStockDeletionRequest) (DeletionResponse, error) {
	if req.Controller == "" || req.PoolID == "" {
		return DeletionResponse{}, ErrConfiguration
	}
	handle, err := stockhandle.Parse(req.Handle)
	if err != nil {
		return DeletionResponse{}, ErrConfiguration
	}
	var result DeletionResponse
	if err := c.call(ctx, NativeStockDeletePath, NativeStockDeletionRequest{Controller: req.Controller, Handle: handle.String(), PoolID: req.PoolID}, &result); err != nil {
		return DeletionResponse{}, err
	}
	if result.Name != handle.String() || result.PoolID != req.PoolID {
		return DeletionResponse{}, ErrUnavailable
	}
	switch result.Outcome {
	case OutcomeReleased:
		if result.Resources == nil || result.Resources.CPU <= 0 || result.Resources.RAM <= 0 || result.Resources.Runners != 1 {
			return DeletionResponse{}, ErrUnavailable
		}
	case OutcomeAlreadyReleased, OutcomeStillCharged:
		if result.Resources != nil {
			return DeletionResponse{}, ErrUnavailable
		}
	default:
		return DeletionResponse{}, ErrUnavailable
	}
	return result, nil
}
