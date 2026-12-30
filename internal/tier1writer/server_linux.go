//go:build linux

package tier1writer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

const maxRequestBytes = 256 << 10

// ServerConfig configures the separately operated Tier 1 production writer
// service. It owns the sole writable canonical v33 active ledger handle.
type ServerConfig struct {
	GatewaySuccessorReviewPublicKey ed25519.PublicKey
	Database                        string
	IdentityFile                    string
	ServerTLS                       *tls.Config
	// DirLaneProvisioners pins the certificate leaf SHA-256 fingerprints of lane
	// provisioner identities allowed to use the runtime lane-attach
	// replenishment route. Nil or empty keeps the route refused (default
	// off until installed qualification authorizes it).
	DirLaneProvisioners []string
}

// Server serves typed, mTLS 1.3 role-separated RPC over the canonical active
// v33 Tier 1 ledger. Every mutation passes through one BEGIN IMMEDIATE
// transaction enforcing generation, role, scope, operation ID, digest, and CAS.
type Server struct {
	gatewayExclusionRPC             sync.RWMutex
	gatewaySuccessorReviewPublicKey ed25519.PublicKey
	laneApproval                    sync.RWMutex
	suspendedDirPools               map[string]bool
	mu                              sync.Mutex
	store                           *admission.SQLiteStore
	nativeStock                     *gateway.NativeStock
	siteAssignments                 *garmapi.DemandClient
	placementPressure               PlacementPressureReader
	guardedDir                      map[string]GuardedDirWriterEnrollment
	dirLaneTemplates                map[laneTemplateKey]GuardedDirWriterEnrollment
	dirLaneProvisioners             map[string]struct{}
	serverLeafFP                    string
	tlsConfig                       *tls.Config
	expectedLineageID               string
}

// LeafFingerprint returns the lowercase SHA-256 fingerprint of a leaf certificate.
func LeafFingerprint(cert *x509.Certificate) string {
	if cert == nil || len(cert.Raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func verifiedPeerLeaf(state *tls.ConnectionState) *x509.Certificate {
	if state == nil || !state.HandshakeComplete {
		return nil
	}
	return verifiedTLS13ChainLeaf(state)
}

// verifiedTLS13ChainLeaf checks the certificate evidence available both in
// VerifyConnection and after the handshake. HTTP callers must additionally
// require a completed session through verifiedPeerLeaf.
func verifiedTLS13ChainLeaf(state *tls.ConnectionState) *x509.Certificate {
	if state == nil || state.Version < tls.VersionTLS13 ||
		len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil ||
		len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return nil
	}
	leaf := state.PeerCertificates[0]
	for _, chain := range state.VerifiedChains {
		if len(chain) > 0 && chain[0] != nil && chain[0].Equal(leaf) {
			return leaf
		}
	}
	return nil
}

func equalDigest(a, b string) bool {
	return len(a) == 64 && len(b) == 64 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// NewServer opens the canonical active v33 ledger bound to the writer server's
// own TLS 1.3 leaf fingerprint and freezes the server mTLS configuration.
func NewServer(ctx context.Context, cfg ServerConfig) (*Server, error) {
	if ctx == nil || cfg.Database == "" || cfg.IdentityFile == "" || cfg.ServerTLS == nil ||
		cfg.ServerTLS.RootCAs == nil || len(cfg.ServerTLS.Certificates) != 1 || len(cfg.ServerTLS.Certificates[0].Certificate) == 0 {
		return nil, ErrUnavailable
	}
	leaf, err := x509.ParseCertificate(cfg.ServerTLS.Certificates[0].Certificate[0])
	if err != nil {
		return nil, ErrUnavailable
	}
	serverFP := LeafFingerprint(leaf)
	store, err := admission.OpenActiveTier1WriterSQLite(ctx, cfg.Database, cfg.IdentityFile, serverFP)
	if err != nil {
		return nil, err
	}
	act, _, err := store.LookupTier1Activation(ctx)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	tlsCfg := &tls.Config{
		Certificates:           []tls.Certificate{cfg.ServerTLS.Certificates[0]},
		ClientCAs:              cfg.ServerTLS.RootCAs.Clone(),
		ClientAuth:             tls.RequireAndVerifyClientCert,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
	provisioners := make(map[string]struct{}, len(cfg.DirLaneProvisioners))
	for _, fp := range cfg.DirLaneProvisioners {
		enrolled := false
		for _, b := range act.Spec.BirthScopes {
			if equalDigest(fp, b.BirthClientLeaf) {
				enrolled = true
				break
			}
		}
		for _, owner := range act.Spec.Owners {
			if !act.Spec.ConcurrentDirPools && owner.OwnerClientLeaf == fp {
				enrolled = true
				break
			}
		}
		if !validProvisionerPin(fp) || !enrolled {
			_ = store.Close()
			return nil, ErrUnavailable
		}
		provisioners[fp] = struct{}{}
	}
	if len(cfg.GatewaySuccessorReviewPublicKey) != 0 && len(cfg.GatewaySuccessorReviewPublicKey) != ed25519.PublicKeySize {
		_ = store.Close()
		return nil, ErrUnavailable
	}
	return &Server{
		gatewaySuccessorReviewPublicKey: append(ed25519.PublicKey(nil), cfg.GatewaySuccessorReviewPublicKey...),
		store:                           store,
		serverLeafFP:                    serverFP,
		tlsConfig:                       tlsCfg,
		expectedLineageID:               act.Spec.LineageID,
		dirLaneProvisioners:             provisioners,
	}, nil
}

// validProvisionerPin reports whether fp is a lowercase 64-char hex certificate
// SHA-256 fingerprint suitable for pinning a lane provisioner identity.
func validProvisionerPin(fp string) bool {
	if len(fp) != 64 {
		return false
	}
	for _, c := range fp {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Close closes the canonical active ledger connection owned by this writer.
func (s *Server) Close() error {
	if s == nil || s.store == nil {
		return nil
	}
	return s.store.Close()
}

// TLSConfig returns the frozen TLS 1.3 mTLS server configuration.
func (s *Server) TLSConfig() *tls.Config {
	if s == nil || s.tlsConfig == nil {
		return nil
	}
	return s.tlsConfig.Clone()
}

// AuthorityID returns the writer server leaf fingerprint pinned in the ledger.
func (s *Server) AuthorityID() string {
	if s == nil {
		return ""
	}
	return s.serverLeafFP
}

func (s *Server) isDirLaneProvisioner(peer string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.dirLaneProvisioners[peer]
	return ok
}

// RegisterDirLaneProvisioner authorizes an already enrolled birth or owner
// leaf for runtime lane reservation and attachment after an active scope
// expansion. Unknown or detached leaves are refused.
func (s *Server) RegisterDirLaneProvisioner(peer string) error {
	if s == nil || !validProvisionerPin(peer) {
		return ErrUnavailable
	}
	act, _, err := s.store.LookupTier1Activation(context.Background())
	if err != nil {
		return err
	}
	enrolled := false
	for _, b := range act.Spec.BirthScopes {
		if equalDigest(b.BirthClientLeaf, peer) && !act.Spec.IsPoolDetached(b.Scope.PoolID) {
			enrolled = true
			break
		}
	}
	if !enrolled && !act.Spec.ConcurrentDirPools {
		for _, sc := range act.Spec.Scopes {
			if act.Spec.IsPoolDetached(sc.PoolID) {
				continue
			}
			if owner, ok := act.Spec.OwnerForPool(sc.Host, sc.PoolID); ok && equalDigest(owner.OwnerClientLeaf, peer) {
				enrolled = true
				break
			}
		}
	}
	if !enrolled {
		return ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dirLaneProvisioners == nil {
		s.dirLaneProvisioners = make(map[string]struct{})
	}
	s.dirLaneProvisioners[peer] = struct{}{}
	return nil
}

// Store returns the writer's sole canonical active store for internal status
// inspection or in-process wiring tests. Callers outside the writer binary must
// use the authenticated RPC client instead.
func (s *Server) Store() *admission.SQLiteStore {
	if s == nil {
		return nil
	}
	return s.store
}

func (s *Server) authenticate(ctx context.Context, r *http.Request) (admission.Tier1WriterRole, string, admission.Tier1ActivationRecord, admission.Tier1WriterAuthorityState, int) {
	leaf := verifiedPeerLeaf(r.TLS)
	if leaf == nil {
		return "", "", admission.Tier1ActivationRecord{}, admission.Tier1WriterAuthorityState{}, http.StatusUnauthorized
	}
	peerFP := LeafFingerprint(leaf)
	act, auth, err := s.store.LookupTier1Activation(ctx)
	if err != nil {
		if errors.Is(err, admission.ErrTier1WriterAuthority) {
			return "", "", admission.Tier1ActivationRecord{}, admission.Tier1WriterAuthorityState{}, http.StatusConflict
		}
		return "", "", admission.Tier1ActivationRecord{}, admission.Tier1WriterAuthorityState{}, http.StatusServiceUnavailable
	}
	if !equalDigest(act.Spec.LineageID, s.expectedLineageID) || !equalDigest(auth.AuthorityID, s.serverLeafFP) {
		return "", "", admission.Tier1ActivationRecord{}, admission.Tier1WriterAuthorityState{}, http.StatusConflict
	}
	switch {
	case equalDigest(peerFP, act.Spec.GatewayClientLeaf):
		return admission.Tier1RoleGateway, peerFP, act, auth, http.StatusOK
	case equalDigest(peerFP, act.Spec.AllocatorClientLeaf):
		return admission.Tier1RoleAllocator, peerFP, act, auth, http.StatusOK
	case equalDigest(peerFP, act.Spec.OperatorClientLeaf):
		return admission.Tier1RoleOperator, peerFP, act, auth, http.StatusOK
	default:
		for _, b := range act.Spec.BirthScopes {
			if equalDigest(peerFP, b.BirthClientLeaf) && !act.Spec.IsPoolDetached(b.Scope.PoolID) {
				return admission.Tier1RoleBirth, peerFP, act, auth, http.StatusOK
			}
		}
		for _, owner := range act.Spec.Owners {
			if !equalDigest(peerFP, owner.OwnerClientLeaf) {
				continue
			}
			for _, scope := range act.Spec.Scopes {
				if scope.Host == owner.Host && (owner.PoolID == "" || owner.PoolID == scope.PoolID) && !act.Spec.IsPoolDetached(scope.PoolID) {
					return admission.Tier1RoleOwner, peerFP, act, auth, http.StatusOK
				}
			}
		}
		return "", "", admission.Tier1ActivationRecord{}, admission.Tier1WriterAuthorityState{}, http.StatusForbidden
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorEnvelope{Code: code, Error: msg})
}

func mapAdmissionError(w http.ResponseWriter, err error) {
	if errors.Is(err, admission.ErrGatewaySuccessorExclusion) {
		writeError(w, http.StatusConflict, "gateway_successor_exclusion", "gateway successor exclusive operation held")
		return
	}
	switch {
	case errors.Is(err, admission.ErrDirLaneUpgradeRequired):
		writeError(w, http.StatusConflict, "legacy_lane_reconciliation_required", "unbound legacy lane retained; reconcile its original host and ledger")
	case errors.Is(err, admission.ErrTier1OperationConflict):
		writeError(w, http.StatusConflict, "operation_conflict", "operation id reused with conflicting payload")
	case errors.Is(err, admission.ErrTier1WriterAuthority):
		writeError(w, http.StatusConflict, "authority_conflict", "stale generation or writer authority mismatch")
	case errors.Is(err, admission.ErrTier1PlacementPressureHeld):
		writeError(w, http.StatusConflict, "host_pressure_held", "new placements held for sustained host pressure")
	case errors.Is(err, admission.ErrTier1PlacementPressureUnavailable):
		writeError(w, http.StatusServiceUnavailable, "host_pressure_unavailable", "fresh host pressure clearance unavailable")
	case errors.Is(err, admission.ErrTier1GrantsPaused):
		writeError(w, http.StatusConflict, "grants_paused", "new grant issuance is paused by operator")
	case errors.Is(err, admission.ErrTier1UnresolvedHandover):
		writeError(w, http.StatusConflict, "unresolved_handover", "handover blocked by unresolved operations or charges")
	case errors.Is(err, admission.ErrTier1NotActivated), errors.Is(err, admission.ErrNativeOwnerFence):
		writeError(w, http.StatusConflict, "fenced_or_inactive", "writer authority or owner epoch fenced or not activated")
	case errors.Is(err, admission.ErrBrokerConflict), errors.Is(err, admission.ErrConflict):
		writeError(w, http.StatusConflict, "state_conflict", "expected state sequence or conflict check failed")
	case errors.Is(err, admission.ErrBrokerGrant), errors.Is(err, admission.ErrDenied), errors.Is(err, admission.ErrStockProviderOrigin):
		writeError(w, http.StatusUnprocessableEntity, "admission_denied", "admission or grant check denied")
	default:
		writeError(w, http.StatusServiceUnavailable, "unavailable", "writer operation unavailable")
	}
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) ([]byte, error) {
	if r.Header.Get("Content-Type") != "application/json" {
		return nil, ErrConflict
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil || len(raw) == 0 {
		return nil, ErrConflict
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return nil, ErrConflict
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, ErrConflict
	}
	return raw, nil
}

// ServeHTTP dispatches authenticated role-separated RPC calls to the canonical
// active v33 ledger.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.EscapedPath() != r.URL.Path {
		writeError(w, http.StatusNotFound, "not_found", "unknown route")
		return
	}

	// Lock acquisition/release are serialized against all in-flight RPCs,
	// including native side effects that precede a final SQL transaction.
	special := r.URL.Path == RouteGatewaySuccessorExclusionAcquire || r.URL.Path == RouteGatewaySuccessorExclusionRelease
	if special {
		s.gatewayExclusionRPC.Lock()
		defer s.gatewayExclusionRPC.Unlock()
	} else {
		s.gatewayExclusionRPC.RLock()
		defer s.gatewayExclusionRPC.RUnlock()
	}
	role, peerFP, act, auth, status := s.authenticate(r.Context(), r)
	if status != http.StatusOK {
		writeError(w, status, "auth_refused", "peer or writer authority rejected")
		return
	}
	if pins := r.Header.Values(expectedWriterLineageHeader); len(pins) != 0 &&
		(len(pins) != 1 || !equalDigest(act.Spec.LineageID, pins[0])) {
		writeError(w, http.StatusConflict, "authority_conflict", "writer lineage differs from the enrolled client pin")
		return
	}

	lock, release, err := s.store.ReadGatewaySuccessorExclusion(r.Context())
	if err != nil {
		mapAdmissionError(w, err)
		return
	}
	if lock != nil && release == nil && !special && r.URL.Path != RouteStatus {
		writeError(w, http.StatusConflict, "gateway_successor_exclusion", "gateway successor exclusive operation held")
		return
	}
	if role == admission.Tier1RoleBirth {
		switch r.URL.Path {
		case RouteReadPreparation, RouteReportPreparation, RoutePlanningState, RouteGuardedDirLaneAuthority, RouteGuardedDirLaneStatus, RouteGuardedDirLaneReserve, RouteGuardedDirLaneAttach, RouteGuardedDirLaneRelease, RouteGuardedDirLaneTerminal:
		default:
			writeError(w, http.StatusForbidden, "role_forbidden", "lane provisioner route required")
			return
		}
	}
	if s.serveGuardedDir(w, r, role, peerFP) {
		return
	}
	if s.serveOwnerClaim(w, r, role, auth) {
		return
	}
	if s.serveGatewayLifecycle(w, r, role, peerFP, act, auth) {
		return
	}

	switch r.URL.Path {
	case routePreparationEligibility:
		s.servePreparationEligibility(w, r, role, act, auth)
	case RouteReadPreparation, RouteReportPreparation, RoutePlanPreparation:
		s.servePreparation(w, r, role, peerFP, act)
	case RouteSiteAssignments:
		s.serveSiteAssignments(w, r, role, auth)
	case RouteGuardedDirLaneAuthority:
		if r.Method != http.MethodGet || r.ContentLength != 0 || !s.isDirLaneProvisioner(peerFP) ||
			!hasActiveLaneScope(act.Spec, role, peerFP) {
			writeError(w, http.StatusForbidden, "role_forbidden", "enrolled lane provisioner required")
			return
		}
		if auth.Status != "active" {
			writeError(w, http.StatusConflict, "dir_held", "lane authority unavailable")
			return
		}
		writeJSON(w, http.StatusOK, DirLaneAuthority{Generation: auth.Generation, ControllerID: act.Spec.ControllerID,
			LineageID: act.Spec.LineageID, Provisioning: !auth.GrantsPaused})

	case RouteStatus:
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
			return
		}
		report, err := s.store.InspectActiveTier1Status(r.Context())
		if err != nil {
			mapAdmissionError(w, err)
			return
		}
		out := StatusReport{Tier1ActiveStatusReport: report}
		if auth.Status == "active" && report.Generation == auth.Generation {
			out.LaneReplenishmentReady = s.laneReplenishmentReady(r.Context(), act, report)
			s.mu.Lock()
			stock := s.nativeStock
			hasDir := len(s.guardedDir) > 0
			s.mu.Unlock()
			custodyOK := false
			if stock != nil {
				custodyOK = stock.VerifyInstalledRetirementCustody(r.Context()) == nil
			} else if hasDir {
				custodyOK = s.verifyInstalledGuardedDirCustody(r.Context(), act)
			}
			if custodyOK {
				_, _, _, current, checked := s.authenticate(r.Context(), r)
				s.mu.Lock()
				sameStock := s.nativeStock == stock
				s.mu.Unlock()
				out.RetirementCustodyReady = checked == http.StatusOK && current.Status == "active" &&
					current.Generation == auth.Generation && sameStock && r.Context().Err() == nil
			}
		}
		writeJSON(w, http.StatusOK, out)

	case RoutePlanningState:
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
			return
		}
		pinnedLaneOwner := s.isDirLaneProvisioner(peerFP)
		if role != admission.Tier1RoleAllocator && !((role == admission.Tier1RoleOwner || role == admission.Tier1RoleBirth) && pinnedLaneOwner) {
			writeError(w, http.StatusForbidden, "role_forbidden", "allocator role required")
			return
		}
		var state admission.BrokerGrantState
		var charges []admission.BrokerPlanningCharge
		var work []admission.LanePlanningWork
		var err error
		suspended := s.SuspendedDirPools()
		var routes map[string]LanePlanningRoute
		var readyJobs map[string]int64
		if role == admission.Tier1RoleOwner || role == admission.Tier1RoleBirth {
			state, charges, work, err = s.store.ReadNewLanePlanningState(r.Context())
			routes = map[string]LanePlanningRoute{}
			s.mu.Lock()
			for k, t := range s.dirLaneTemplates {
				if act.Spec.IsPoolDetached(k.pool) || suspended[k.pool] {
					continue
				}
				_, pending := act.Spec.PendingBirthScope(k.pool)
				held := !pending && t.Rollout != nil && t.Rollout.AdmittedHosts[k.host].ProspectiveBirth
				routes[k.pool] = LanePlanningRoute{SuccessorHeld: held, Host: k.host, Group: t.Route.Allocation.GroupID, Workflows: append([]int64(nil), t.AllowedWorkflowIDs...)}
			}
			s.mu.Unlock()
		} else if act.Spec.ConcurrentDirPools || len(act.Spec.BirthScopes) != 0 {
			// A legacy one-lane birth can also compete with a queued job
			// that has no attached original. Use the same coherent transfer
			// view as concurrent pools without enabling concurrent operation.
			state, charges, readyJobs, err = s.store.ReadConcurrentDirGrantPlan(r.Context(), s.GuardedDirRoutes())
			if err == nil && !act.Spec.ConcurrentDirPools {
				for _, birth := range act.Spec.BirthScopes {
					// An explicit zero excludes this pool until attachment.
					if _, ready := readyJobs[birth.Scope.PoolID]; !ready {
						readyJobs[birth.Scope.PoolID] = 0
					}
				}
			}
		} else {
			state, charges, err = s.store.ReadBrokerPlanningState(r.Context())
		}
		if err != nil {
			mapAdmissionError(w, err)
			return
		}
		workflowBound := make(map[string]bool, len(act.Spec.Scopes))
		for _, scope := range act.Spec.Scopes {
			if !act.Spec.IsPoolDetached(scope.PoolID) {
				workflowBound[scope.PoolID] = act.Spec.GuardsDirPool(scope.PoolID)
			}
		}
		for _, b := range act.Spec.BirthScopes {
			if !act.Spec.IsPoolDetached(b.Scope.PoolID) {
				workflowBound[b.Scope.PoolID] = true
			}
		}
		prepPools := map[string]string{}
		for _, b := range act.Spec.BirthScopes {
			if act.Spec.CanPrepareDirPool(b.Scope.PoolID) {
				prepPools[b.Scope.PoolID] = b.Scope.Host
			}
		}
		writeJSON(w, http.StatusOK, PlanningStateResponse{SuspendedDirPools: suspended, PreparationPools: prepPools, ReadyDirJobs: readyJobs, ConcurrentDirPools: act.Spec.ConcurrentDirPools, Generation: auth.Generation, State: state, Charges: charges, LaneWork: work, LaneRoutes: routes, WorkflowBoundPools: workflowBound})

	case RouteGrantState:
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
			return
		}
		if role != admission.Tier1RoleGateway {
			writeError(w, http.StatusForbidden, "role_forbidden", "gateway role required")
			return
		}
		state, err := s.store.ReadBrokerGrantState(r.Context())
		if err != nil {
			mapAdmissionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, GrantStateResponse{Generation: auth.Generation, State: state})

	case RouteIssueGrants:
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		if role != admission.Tier1RoleAllocator {
			writeError(w, http.StatusForbidden, "role_forbidden", "allocator role required")
			return
		}
		var req IssueGrantsRequest
		if _, err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return
		}
		for _, spec := range req.Batch.Grants {
			if act.Spec.GuardsDirPool(spec.Authority.PoolID) {
				writeError(w, http.StatusConflict, "dir_held", "guarded dir pool requires commissioned custody")
				return
			}
		}
		digest, err := CanonicalRequestDigest("issue_grants", struct {
			Batch               admission.BrokerGrantBatch `json:"batch"`
			ExpectedOwnerEpochs map[string]string          `json:"expected_owner_epochs,omitempty"`
		}{req.Batch, req.ExpectedOwnerEpochs})
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "cannot hash payload")
			return
		}
		env := admission.Tier1WriterEnvelope{
			OperationID:       req.OperationID,
			Generation:        req.Generation,
			Role:              role,
			CallerFingerprint: peerFP,
			OpKind:            "issue_grants",
			RequestDigest:     digest,
			ExpectedSequence:  req.Batch.ExpectedSequence,
			RequireSequence:   true,
		}
		// Resolve fresh owner and stock provider evidence through the writer's
		// enrolled routes. Request fields cannot supply either observation.
		var evidence admission.ActiveBrokerGrantEvidence
		if auth.Status == "active" && !auth.GrantsPaused && auth.Generation == req.Generation {
			if ns := s.activeNativeStock(); ns != nil {
				evidence = ns.ObserveActiveGrantEvidence(r.Context(), req.Batch)
			}
		}
		grants, replayed, seq, err := s.store.ActiveIssueBrokerGrants(r.Context(), env, req.Batch, evidence, req.ExpectedOwnerEpochs)
		if err != nil {
			mapAdmissionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, IssueGrantsResponse{
			MutationReceipt: MutationReceipt{OperationID: req.OperationID, Generation: req.Generation, Replayed: replayed, AuditSequence: seq},
			Grants:          grants,
		})

	case RouteRetireGrant:
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		if role != admission.Tier1RoleAllocator {
			writeError(w, http.StatusForbidden, "role_forbidden", "allocator role required")
			return
		}
		var req RetireGrantRequest
		if _, err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return
		}
		digest, err := CanonicalRequestDigest("retire_grant", struct {
			GrantID           string `json:"grant_id"`
			Expire            bool   `json:"expire"`
			RequireSuperseded bool   `json:"require_superseded"`
		}{req.GrantID, req.Expire, req.RequireSuperseded})
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "cannot hash payload")
			return
		}
		env := admission.Tier1WriterEnvelope{
			OperationID:       req.OperationID,
			Generation:        req.Generation,
			Role:              role,
			CallerFingerprint: peerFP,
			OpKind:            "retire_grant",
			RequestDigest:     digest,
		}
		replayed, seq, err := s.store.ActiveRetireBrokerGrant(r.Context(), env, req.GrantID, req.Expire, req.RequireSuperseded)
		if err != nil {
			mapAdmissionError(w, err)
			return
		}
		state := "revoked"
		if req.Expire {
			state = "expired"
		}
		writeJSON(w, http.StatusOK, RetireGrantResponse{
			MutationReceipt: MutationReceipt{OperationID: req.OperationID, Generation: req.Generation, Replayed: replayed, AuditSequence: seq},
			GrantID:         req.GrantID,
			State:           state,
		})

	case RouteObserveCapDenial:
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		if role != admission.Tier1RoleAllocator {
			writeError(w, http.StatusForbidden, "role_forbidden", "allocator role required")
			return
		}
		var req ObserveCapDenialRequest
		if _, err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return
		}
		var obs admission.SharedGroupCapReadOnlyObservation
		var denied bool
		var err error
		if req.ExpectedLineageID != "" {
			obs, denied, err = s.store.ObserveSharedGroupCapDenialForLineage(
				r.Context(), req.CandidateSpec, req.ExpectedPolicyRevision, req.DecisionAuditSequence, req.ExpectedChargedRunner, req.ExpectedLineageID,
			)
		} else {
			obs, denied, err = s.store.ObserveSharedGroupCapDenialReadOnly(
				r.Context(), req.CandidateSpec, req.ExpectedPolicyRevision, req.DecisionAuditSequence, req.ExpectedChargedRunner,
			)
		}
		if err != nil {
			mapAdmissionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ObserveCapDenialResponse{Denied: denied, Observation: obs, LineageID: req.ExpectedLineageID})

	case RouteStockAdmit:
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		if role != admission.Tier1RoleGateway {
			writeError(w, http.StatusForbidden, "role_forbidden", "gateway role required")
			return
		}
		var req StockAdmitRequest
		if _, err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return
		}
		if act.Spec.GuardsDirPool(req.Authority.PoolID) {
			writeError(w, http.StatusConflict, "dir_held", "guarded dir pool requires its commissioned placement path")
			return
		}
		digest, err := CanonicalRequestDigest("admit_stock_placement", struct {
			Placement     admission.PlacementRequest       `json:"placement"`
			Authority     admission.StockProviderAuthority `json:"authority"`
			CommandDigest string                           `json:"command_digest"`
		}{req.Placement, req.Authority, req.CommandDigest})
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "cannot hash payload")
			return
		}
		env := admission.Tier1WriterEnvelope{
			OperationID:       req.OperationID,
			Generation:        req.Generation,
			Role:              role,
			CallerFingerprint: peerFP,
			OpKind:            "admit_stock_placement",
			RequestDigest:     digest,
		}
		plan, replayed, seq, err := s.store.ActiveAdmitStockProviderPlacement(r.Context(), env, req.Placement, req.Authority, req.CommandDigest, s.readPlacementPressure(r.Context(), req.OperationID, req.Authority)...)
		if err != nil {
			mapAdmissionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, StockAdmitResponse{
			MutationReceipt: MutationReceipt{OperationID: req.OperationID, Generation: req.Generation, Replayed: replayed, AuditSequence: seq},
			Plan:            plan,
		})

	case RouteGatewaySuccessorExclusionAcquire, RouteGatewaySuccessorExclusionRelease:
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		if role != admission.Tier1RoleOperator {
			writeError(w, http.StatusForbidden, "role_forbidden", "operator role required")
			return
		}
		if r.Header.Get("Content-Type") != "application/json" {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return
		}
		if r.URL.Path == RouteGatewaySuccessorExclusionAcquire {
			var req admission.GatewaySuccessorExclusionRequest
			if err := gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, maxRequestBytes), &req); err != nil {
				writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
				return
			}
			out, err := s.store.AcquireGatewaySuccessorExclusion(r.Context(), peerFP, s.gatewaySuccessorReviewPublicKey, req)
			if err != nil {
				mapAdmissionError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
			return
		}
		var req GatewaySuccessorExclusionReleaseRequest
		if err := gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, maxRequestBytes), &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return
		}
		out, err := s.store.ReleaseGatewaySuccessorExclusion(r.Context(), peerFP, req.Release, req.Signature)
		if err != nil {
			mapAdmissionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)

	case RouteOperatorPause, RouteOperatorResume:
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		if role != admission.Tier1RoleOperator {
			writeError(w, http.StatusForbidden, "role_forbidden", "operator role required")
			return
		}
		var req OperatorPauseRequest
		if _, err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return
		}
		paused := r.URL.Path == RouteOperatorPause
		digest, err := CanonicalRequestDigest("set_grants_paused", map[string]bool{"paused": paused})
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "cannot hash payload")
			return
		}
		env := admission.Tier1WriterEnvelope{
			OperationID:       req.OperationID,
			Generation:        req.Generation,
			Role:              role,
			CallerFingerprint: peerFP,
			OpKind:            "set_grants_paused",
			RequestDigest:     digest,
		}
		state, replayed, seq, err := s.store.SetActiveTier1GrantsPaused(r.Context(), env, paused)
		if err != nil {
			mapAdmissionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, OperatorAuthorityResponse{
			MutationReceipt: MutationReceipt{OperationID: req.OperationID, Generation: req.Generation, Replayed: replayed, AuditSequence: seq},
			Authority:       state,
		})

	case RouteOperatorFence:
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		if role != admission.Tier1RoleOperator {
			writeError(w, http.StatusForbidden, "role_forbidden", "operator role required")
			return
		}
		var req OperatorFenceRequest
		if _, err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return
		}
		digest, err := CanonicalRequestDigest("fence_authority", map[string]string{"reason": req.Reason})
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "cannot hash payload")
			return
		}
		env := admission.Tier1WriterEnvelope{
			OperationID:       req.OperationID,
			Generation:        req.Generation,
			Role:              role,
			CallerFingerprint: peerFP,
			OpKind:            "fence_authority",
			RequestDigest:     digest,
		}
		state, replayed, seq, err := s.store.FenceActiveTier1Authority(r.Context(), env, req.Reason)
		if err != nil {
			mapAdmissionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, OperatorAuthorityResponse{
			MutationReceipt: MutationReceipt{OperationID: req.OperationID, Generation: req.Generation, Replayed: replayed, AuditSequence: seq},
			Authority:       state,
		})

	case RouteHandoverPrepare:
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		if role != admission.Tier1RoleOperator {
			writeError(w, http.StatusForbidden, "role_forbidden", "operator role required")
			return
		}
		var req HandoverPrepareRequest
		if _, err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return
		}
		digest, err := CanonicalRequestDigest("prepare_handover", struct {
			RequestID     string `json:"request_id"`
			FromGen       uint64 `json:"from_generation"`
			ToAuthorityID string `json:"to_authority_id"`
		}{req.RequestID, req.Generation, req.ToAuthorityID})
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "cannot hash payload")
			return
		}
		env := admission.Tier1WriterEnvelope{
			OperationID:       req.OperationID,
			Generation:        req.Generation,
			Role:              role,
			CallerFingerprint: peerFP,
			OpKind:            "prepare_handover",
			RequestDigest:     digest,
		}
		handover, replayed, seq, err := s.store.PrepareActiveTier1Handover(r.Context(), env, req.RequestID, req.Generation, req.ToAuthorityID)
		if err != nil {
			mapAdmissionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, HandoverResponse{
			MutationReceipt: MutationReceipt{OperationID: req.OperationID, Generation: req.Generation, Replayed: replayed, AuditSequence: seq},
			Handover:        handover,
		})

	case RouteHandoverCommit:
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		if role != admission.Tier1RoleOperator {
			writeError(w, http.StatusForbidden, "role_forbidden", "operator role required")
			return
		}
		var req HandoverCommitRequest
		if _, err := decodeStrictJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
			return
		}
		digest, err := CanonicalRequestDigest("commit_handover", struct {
			RequestID     string `json:"request_id"`
			NextGen       uint64 `json:"next_generation"`
			ToAuthorityID string `json:"to_authority_id"`
		}{req.RequestID, req.NextGeneration, req.ToAuthorityID})
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "cannot hash payload")
			return
		}
		env := admission.Tier1WriterEnvelope{
			OperationID:       req.OperationID,
			Generation:        req.Generation,
			Role:              role,
			CallerFingerprint: peerFP,
			OpKind:            "commit_handover",
			RequestDigest:     digest,
		}
		handover, replayed, seq, err := s.store.CommitActiveTier1Handover(r.Context(), env, req.RequestID, req.NextGeneration, req.ToAuthorityID)
		if err != nil {
			mapAdmissionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, HandoverResponse{
			MutationReceipt: MutationReceipt{OperationID: req.OperationID, Generation: req.Generation, Replayed: replayed, AuditSequence: seq},
			Handover:        handover,
		})

	default:
		writeError(w, http.StatusNotFound, "not_found", "unknown route")
	}
}
