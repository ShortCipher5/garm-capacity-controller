package gatewayrpc

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	common "github.com/cloudbase/garm-provider-common/params"
)

// StockScope is administrator-owned configuration, not request JSON. Stock
// leaves must be separate from ALL prepared/provider/source leaves on the service.
type StockScope struct {
	Controller        string `json:"controller"`
	PoolID            string `json:"pool_id"`
	ProviderName      string `json:"provider_name"`
	ClientFingerprint string `json:"client_fingerprint"`
}
type StockHandler struct {
	facade   *gateway.Facade
	native   *gateway.NativeStock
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
	if r.Method != http.MethodPost || (r.URL.Path != "/v1/stock/create" && r.URL.Path != "/v1/stock/retry-cleanup") || r.URL.RawQuery != "" {
		fail(http.StatusNotFound)
		return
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
	if r.URL.Path == "/v1/stock/retry-cleanup" {
		var v Identity
		if Decode(r.Body, &v) != nil || v.Name == "" {
			fail(http.StatusBadRequest)
			return
		}
		if v.PoolID != scope.PoolID {
			fail(http.StatusForbidden)
			return
		}
		if h.native == nil || h.native.AcknowledgeRetryCleanup(r.Context(), authority, v.Name) != nil {
			fail(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(stockCleanupConfirmation{Name: v.Name, PoolID: v.PoolID, Outcome: "confirmed_no_dispatch"})
		return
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
		var refusal admission.StockNoDispatch
		if h.native != nil && errors.As(err, &refusal) && stockidentity.ValidNoDispatchMarker(refusal.Marker) {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(stockNoDispatchReply{refusal.Marker})
			return
		}
		fail(http.StatusServiceUnavailable)
		return
	}
	// No request, token, bootstrap payload, or backend error is logged or reflected.
	_ = json.NewEncoder(w).Encode(result)
}

// CreateStockProvider is explicitly selected by the stock plugin. A transport
// error is unknown, never authorization to retry a physical create. The ledger
// handles repeated identical calls; the HTTP client performs no automatic retry.
func (c *Client) CreateStockProvider(ctx context.Context, b common.BootstrapInstance) (common.ProviderInstance, error) {
	var result common.ProviderInstance
	if err := c.callConflict(ctx, "/v1/stock/create", b, &result, func(r io.Reader) error {
		var v stockNoDispatchReply
		if Decode(r, &v) != nil || !stockidentity.ValidNoDispatchMarker(v.Marker) {
			return ErrUnavailable
		}
		return admission.StockNoDispatch{Marker: v.Marker}
	}); err != nil {
		return common.ProviderInstance{}, err
	}
	if result.Name != b.Name || result.ProviderID != b.Name || result.Status != common.InstanceRunning || result.OSType != b.OSType || result.OSArch != b.OSArch || len(result.ProviderFault) != 0 {
		return common.ProviderInstance{}, ErrUnavailable
	}
	return result, nil
}

type stockNoDispatchReply struct {
	Marker string `json:"no_dispatch_marker"`
}
type stockCleanupConfirmation struct {
	Name    string `json:"name"`
	PoolID  string `json:"pool_id"`
	Outcome string `json:"outcome"`
}

// ConfirmStockRetryCleanup returns nil only for a scoped positive receipt.
// A missing row, unknown outcome, or error is never NotFound.
func (c *Client) ConfirmStockRetryCleanup(ctx context.Context, v Identity) error {
	var out stockCleanupConfirmation
	if v.Name == "" || v.PoolID == "" || c.call(ctx, "/v1/stock/retry-cleanup", v, &out) != nil || out.Name != v.Name || out.PoolID != v.PoolID || out.Outcome != "confirmed_no_dispatch" {
		return ErrUnavailable
	}
	return nil
}
