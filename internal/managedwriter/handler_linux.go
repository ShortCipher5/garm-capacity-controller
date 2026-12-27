// Package managedwriter exposes only journaled stock pool pauses through a
// pinned mTLS role. It never treats topology as native capacity authority.
package managedwriter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
)

// Options is immutable for a handler/service lifetime. ReadOnly removes mutation
// routes; it never expands the existing authenticated read allowlist.
type Options struct {
	GatewayAllocatorLeaf  string
	GatewayAllocatorSPKI  string
	PlannerLeaves         []string
	GuardianStockReaders  []GuardianStockReader
	DormantStock022SHA256 string
	AdditionalScopesFile  string
	ReadOnly              bool
	SiteAssignments       bool
	SiteGuard             string
	SiteEpoch             uint64
	SiteCollectorLeaf     string
}

type Handler struct {
	gatewayAllocator      *gatewayAllocatorPin
	planners              map[[32]byte]bool
	guardians             map[[32]byte]GuardianStockReader
	dormantStock022SHA256 string
	additionalScopesFile  string
	readOnly              bool
	siteAssignments       bool
	siteGuard             string
	siteEpoch             uint64
	inspector             *[32]byte
	siteCollector         *[32]byte
	providers             map[string]bool
	repositories          map[string]bool
	pools                 map[string]bool
	session               *managedgarm.Session
	manager               *garmmanagement.Manager
	custodied             *garmmanagement.CustodiedSettingsView
	leaf                  [32]byte
}

func New(session *managedgarm.Session, journal *garmmanagement.Journal, clientLeaf string, providers, pools, repositories []string) (*Handler, error) {
	return NewWithOptions(session, journal, clientLeaf, providers, pools, repositories, Options{})
}

func NewWithOptions(session *managedgarm.Session, journal *garmmanagement.Journal, clientLeaf string, providers, pools, repositories []string, options Options) (*Handler, error) {
	return newHandler(context.Background(), session, journal, nil, clientLeaf, providers, pools, repositories, options)
}

func newHandler(ctx context.Context, session *managedgarm.Session, journal *garmmanagement.Journal, custody *garmmanagement.WriterCustody, clientLeaf string, providers, pools, repositories []string, options Options) (*Handler, error) {
	if custody != nil && !options.ReadOnly {
		return nil, garmmanagement.ErrWriterCustodyUnavailable
	}
	if options.DormantStock022SHA256 != "" {
		if options.DormantStock022SHA256 != managedgarm.StockGARM022AMD64SHA256 || !options.ReadOnly || options.SiteAssignments ||
			options.AdditionalScopesFile != "" || len(pools) != 2 || len(repositories) != 2 {
			return nil, managedgarm.ErrBoundary
		}
	}
	raw, e := hex.DecodeString(clientLeaf)
	if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != clientLeaf {
		return nil, managedgarm.ErrBoundary
	}
	remote, e := garmapi.NewManagedLocal(session, providers, pools, repositories)
	if e != nil {
		return nil, e
	}
	h := &Handler{dormantStock022SHA256: options.DormantStock022SHA256, additionalScopesFile: options.AdditionalScopesFile, readOnly: options.ReadOnly, siteAssignments: options.SiteAssignments, siteGuard: options.SiteGuard, siteEpoch: options.SiteEpoch, session: session, providers: map[string]bool{}, repositories: map[string]bool{}, pools: map[string]bool{}}
	if custody != nil {
		h.custodied, e = garmmanagement.NewCustodiedSettingsView(ctx, remote, custody, journal)
	} else {
		h.manager, e = garmmanagement.New(remote, journal)
	}
	if e != nil {
		remote.Close()
		return nil, e
	}
	for _, p := range providers {
		h.providers[p] = true
	}
	for _, id := range repositories {
		h.repositories[id] = true
	}
	for _, id := range pools {
		h.pools[id] = true
	}
	copy(h.leaf[:], raw)
	h.guardians, e = guardianPins(options, h.leaf, h.providers, h.pools, h.repositories)
	if e != nil {
		remote.Close()
		return nil, e
	}
	h.planners, e = plannerPins(options.PlannerLeaves, h.guardians, h.leaf)
	if e != nil {
		remote.Close()
		return nil, e
	}
	h.gatewayAllocator, e = gatewayAllocatorRole(options, h.guardians, h.planners, h.leaf)
	if e != nil {
		remote.Close()
		return nil, e
	}
	if options.SiteCollectorLeaf != "" {
		collector, err := hex.DecodeString(options.SiteCollectorLeaf)
		if !h.siteAssignments || err != nil || len(collector) != 32 || hex.EncodeToString(collector) != options.SiteCollectorLeaf ||
			subtle.ConstantTimeCompare(collector, h.leaf[:]) == 1 || [32]byte(collector) == ([32]byte{}) {
			remote.Close()
			return nil, managedgarm.ErrBoundary
		}
		pin := [32]byte(collector)
		h.siteCollector = &pin
	}
	return h, nil
}

type settingsView interface {
	Status(context.Context) (garmmanagement.Status, error)
	Snapshot(context.Context) (garmmanagement.Snapshot, error)
	RecentScopedIntents(context.Context, int, []string, []string) ([]garmmanagement.Intent, error)
}

func (h *Handler) settingsView() settingsView {
	if h.custodied != nil {
		return h.custodied
	}
	if h.manager != nil {
		return h.manager
	}
	return nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fail := func(code int) {
		w.WriteHeader(code)
		io.WriteString(w, `{"error":"managed operation unavailable; retain unresolved intent and reload status"}`)
	}
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.User != nil || r.URL.IsAbs() || r.Header.Get("Origin") != "" {
		fail(403)
		return
	}
	leaf := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	if h.gatewayAllocator != nil && h.gatewayAllocator.leaf == leaf {
		if sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != h.gatewayAllocator.spki {
			fail(403)
			return
		}
		h.servePlanner(w, r, fail)
		return
	}
	if h.planners[leaf] {
		h.servePlanner(w, r, fail)
		return
	}
	if pin, ok := h.guardians[leaf]; ok {
		h.serveGuardian(w, r, pin, fail)
		return
	}
	if r.URL.Path == "/v1/managed/source" {
		h.serveSource(w, r, leaf)
		return
	}
	if h.siteCollector != nil && subtle.ConstantTimeCompare(leaf[:], h.siteCollector[:]) == 1 {
		// The independently pinned site collector retains its complete
		// startup assignment scope through the separate cutover protocol.
		collector := *h
		collector.additionalScopesFile = ""
		collector.serveSiteCollector(w, r, fail)
		return
	}
	if subtle.ConstantTimeCompare(leaf[:], h.leaf[:]) != 1 {
		fail(403)
		return
	}
	// Advisory/review mode needs only GETs, never credential retrieval POSTs.
	// Deny before parsing bodies or touching the session/settings manager.
	if h.readOnly && r.Method != http.MethodGet {
		fail(http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/managed/metadata/") {
		h.serveMetadata(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == siteAssignmentsPath && h.siteAssignments {
		h.serveSiteAssignments(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == managedsource.DormantInventoryPath {
		h.serveDormantInventory(w, r, fail)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/api/v1/instances" {
		h.serveInventory(w, r)
		return
	}
	if r.Method == http.MethodGet && (r.URL.Path == "/api/v1/pools" || r.URL.Path == "/api/v1/jobs" || strings.HasPrefix(r.URL.Path, "/api/v1/pools/")) {
		h.serveDemand(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/managed/history" {
		h.serveHistory(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/managed/status" {
		view := h.settingsView()
		if view == nil {
			fail(503)
			return
		}
		v, e := view.Status(r.Context())
		if e != nil {
			fail(503)
			return
		}
		h.sourceHeaders(w)
		json.NewEncoder(w).Encode(v)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/managed/settings" {
		view := h.settingsView()
		if view == nil {
			fail(503)
			return
		}
		v, e := view.Snapshot(r.Context())
		if e != nil {
			fail(503)
			return
		}
		if h.readOnly {
			v.WritesEnabled = false
		}
		h.sourceHeaders(w)
		json.NewEncoder(w).Encode(v)
		return
	}
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/managed/pools/") && strings.HasSuffix(r.URL.Path, "/reduce-maximum") {
		h.serveMaximumReduction(w, r)
		return
	}
	const prefix = "/v1/managed/pools/"
	const suffix = "/pause"
	if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, prefix) || !strings.HasSuffix(r.URL.Path, suffix) {
		fail(404)
		return
	}
	pool := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, prefix), suffix)
	if !h.pools[pool] {
		fail(http.StatusNotFound)
		return
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" {
		fail(415)
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, 4097))
	if e != nil || len(raw) > 4096 || !singleObject(raw) {
		fail(400)
		return
	}
	var input struct {
		RequestID   string `json:"request_id"`
		Expected    string `json:"expected_fingerprint"`
		Disable     bool   `json:"disable"`
		ZeroMaximum bool   `json:"zero_maximum"`
		Reason      string `json:"reason"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF || (!input.Disable && !input.ZeroMaximum) {
		fail(400)
		return
	}
	if h.session.Verify(r.Context()) != nil {
		fail(503)
		return
	}
	var update garmapi.PoolUpdate
	if input.Disable {
		value := false
		update.Enabled = &value
	}
	if input.ZeroMaximum {
		value := uint64(0)
		update.MaxRunners = &value
	}
	v, e := h.manager.UpdatePool(r.Context(), input.RequestID, pool, input.Expected, update, input.Reason)
	if e != nil {
		fail(409)
		return
	}
	json.NewEncoder(w).Encode(v)
}
func singleObject(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	v, e := d.Token()
	if e != nil || v != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		k, e := d.Token()
		key, ok := k.(string)
		if e != nil || !ok || seen[key] || key != strings.ToLower(key) {
			return false
		}
		seen[key] = true
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return false
		}
	}
	v, e = d.Token()
	return e == nil && v == json.Delim('}') && d.Decode(new(any)) == io.EOF
}
