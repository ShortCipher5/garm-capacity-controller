//go:build linux

package tier1writer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

const (
	RouteGuardedDirGrant             = "/v1/tier1/dir/grant"
	RouteGuardedDirAdmit             = "/v1/tier1/dir/admit"
	RouteGuardedDirCreateClaim       = "/v1/tier1/dir/create-claim"
	RouteGuardedDirBootstrapClaim    = "/v1/tier1/dir/bootstrap-claim"
	RouteGuardedDirStartClaim        = "/v1/tier1/dir/start-claim"
	RouteGuardedDirBootstrapRecord   = "/v1/tier1/dir/bootstrap-record"
	RouteGuardedDirBootstrapRetained = "/v1/tier1/dir/retained-bootstrap"
	RouteGuardedDirPreStart          = "/v1/tier1/dir/pre-start"
	RouteGuardedDirRecord            = "/v1/tier1/dir/record"
	RouteGuardedDirRetained          = "/v1/tier1/dir/retained-delete"
	RouteGuardedDirRelease           = "/v1/tier1/dir/release"
)

type GuardedDirWriterEnrollment struct {
	ObserveInitialCommission   func(context.Context) (dircommission.Observation, error)
	QueuedWorkflowDefinitionID func(context.Context, string, int64, int64) (int64, error)
	GenerationContinuity       *dircapsule.GenerationContinuity
	GenerationIntake           *dirintake.AuthorityClient
	Provider                   *GuardedDirProviderEnrollment
	Rollout                    *GuardedDirRolloutPolicy
	RepositoryNumericID        int64
	AllowedWorkflowIDs         []int64
	RetainedOnly               bool
	OriginalOwner              GuardedDirProviderOwner
	Intake                     GuardedDirIntakeReader
	RequireContinuity          bool
	RequirePolicyPins          bool
	ContinuityPin              dirintake.ContinuityPin
	Continuity                 *dirintake.ContinuityClient
	Fence                      GuardedDirGenerationFence
	Route                      admission.GuardedDirRoute
	Lease                      *dircustody.Client
	Reader                     *dircustody.Client
	OwnerEndpoint              string
	OwnerTLS                   *tls.Config
	// LaneTLS is the writer-side mTLS identity used to reach a host's
	// custodian lease/reader APIs at runtime. Onboarding templates set it;
	// the lane-attach RPC pairs it with the provisioner's pinned endpoints.
	LaneTLS                                                         *tls.Config
	LaneLeaseEndpoint, LaneReaderEndpoint, LaneLeaseServerKeySHA256 string
	CreateSigner                                                    ed25519.PrivateKey
	ObservePool                                                     func(context.Context, admission.StockProviderAuthority) (stockidentity.Observation, error)
	owner                                                           nativeidentity.Configuration
	attestLanePolicy                                                bool
}

func (e GuardedDirWriterEnrollment) policyPinsReady() bool {
	if !e.RequirePolicyPins && e.Rollout == nil {
		return true
	}
	return e.Route.PolicyPinned()
}

func (s *Server) authorizeDirLaneRollout(ctx context.Context, e GuardedDirWriterEnrollment) error {
	if e.Rollout == nil {
		return nil
	}
	repoID := e.RepositoryNumericID
	workflowIDs := e.AllowedWorkflowIDs
	if e.Provider != nil {
		if repoID == 0 {
			repoID = e.Provider.RepositoryNumericID
		}
		if len(workflowIDs) == 0 {
			workflowIDs = e.Provider.AllowedWorkflowIDs
		}
	}
	host := e.Route.Allocation.Host
	if err := e.Rollout.AuthorizeAdmission(host, repoID, workflowIDs); err == nil {
		return nil
	} else if e.Rollout.AuthorizeProspectiveBirth(host, repoID, workflowIDs) != nil {
		return err
	}
	if e.RetainedOnly || e.Fence == nil || e.Lease == nil || e.Reader == nil || !e.policyPinsReady() {
		return ErrRolloutHostUnqualified
	}
	admitted := e.Rollout.AdmittedHosts[host]
	return s.store.VerifyPromotedDirBirthRoute(ctx, e.Route, admitted.OnboardingConfigSHA256, repoID)
}

type GuardedDirGrantRequest struct {
	MutationHeader
	Batch        admission.BrokerGrantBatch `json:"batch"`
	RequestKey   string                     `json:"request_key"`
	LeaseRequest dircustody.LeaseRequest    `json:"lease_request"`
}

type GuardedDirAdmitRequest struct {
	StockAdmitRequest
	LeaseRequest dircustody.LeaseRequest `json:"lease_request"`
}

type GuardedDirRecordRequest struct {
	MutationHeader
	RequestKey string                              `json:"request_key"`
	Report     admission.GuardedDirLifecycleReport `json:"report"`
}

type GuardedDirCreateClaimRequest struct {
	Generation   uint64                  `json:"generation"`
	RequestKey   string                  `json:"request_key"`
	LeaseRequest dircustody.LeaseRequest `json:"lease_request"`
}

type GuardedDirCreateClaimResponse struct {
	Claim   admission.GuardedDirPhaseClaim `json:"claim"`
	Storage dircustody.LeaseReply          `json:"storage"`
}

type GuardedDirPreStartRequest struct {
	Generation  uint64 `json:"generation"`
	RequestKey  string `json:"request_key"`
	ParentClaim string `json:"parent_claim"`
	CreateClaim string `json:"create_claim"`
}

type GuardedDirBootstrapRecordRequest struct {
	MutationHeader
	RequestKey string          `json:"request_key"`
	Receipt    json.RawMessage `json:"receipt"`
}

type GuardedDirBootstrapRetainedRequest struct {
	Generation     uint64 `json:"generation"`
	RequestKey     string `json:"request_key"`
	ParentClaim    string `json:"parent_claim"`
	BootstrapClaim string `json:"bootstrap_claim"`
}

func (r GuardedDirPreStartRequest) writerGeneration() uint64          { return r.Generation }
func (r GuardedDirCreateClaimRequest) writerGeneration() uint64       { return r.Generation }
func (r GuardedDirBootstrapRetainedRequest) writerGeneration() uint64 { return r.Generation }

type GuardedDirRetainedDeleteRequest struct {
	Generation uint64 `json:"generation"`
	RequestKey string `json:"request_key"`
}

type GuardedDirReleaseRequest struct {
	MutationHeader
	Original   dircustody.RetainedReceiptRequest `json:"original"`
	OwnerProof json.RawMessage                   `json:"owner_proof"`
}

type GuardedDirReleaseResponse struct {
	MutationReceipt
	Release admission.Release `json:"release"`
}

// AttachGuardedDirWriter is called only by explicit writer configuration. It
// preregisters exact allocations without opening a second writable ledger.
func (s *Server) AttachGuardedDirWriter(ctx context.Context, entries []GuardedDirWriterEnrollment) error {
	if s == nil || len(entries) == 0 || len(entries) > 512 {
		return ErrUnavailable
	}
	active, _, err := s.store.LookupTier1Activation(ctx)
	if err != nil {
		return err
	}
	scopes := make(map[string]GuardedDirWriterEnrollment, len(entries))
	for _, entry := range entries {
		if scopes[entry.Route.Allocation.RequestKey].Lease != nil {
			return ErrUnavailable
		}
		entry, _, err := s.validateDirWriterEntry(ctx, active, entry)
		if err != nil {
			return err
		}
		scopes[entry.Route.Allocation.RequestKey] = entry
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.guardedDir != nil {
		return ErrConflict
	}
	s.guardedDir = scopes
	return nil
}

// validateDirWriterEntry runs the shared per-entry guarded-dir writer
// enrollment checks used by BOTH the config-time batch attach and the runtime
// lane-attach replenishment RPC: activation owner binding, policy pins,
// custody continuity, provider authorization, live owner epoch observation,
// generation fence verification and durable generation enrollment. No
// validation differs between the two paths. It returns the entry with its
// resolved owner configuration.
func (s *Server) validateDirWriterEntry(ctx context.Context, active admission.Tier1ActivationRecord, entry GuardedDirWriterEnrollment, reserve ...laneEnrollmentAuthority) (GuardedDirWriterEnrollment, nativeidentity.OwnerEpochObservation, error) {
	var observed nativeidentity.OwnerEpochObservation
	a := entry.Route.Allocation
	owner, ok := entry.Route.ActivatedOwner(active)
	if !ok || entry.Lease == nil || entry.Reader == nil || entry.ObservePool == nil {
		return entry, observed, ErrUnavailable
	}
	if len(entry.CreateSigner) != 0 {
		if !a.Staged() || len(entry.CreateSigner) != ed25519.PrivateKeySize {
			return entry, observed, ErrUnavailable
		}
		key := hex.EncodeToString(entry.CreateSigner.Public().(ed25519.PublicKey))
		if key == entry.Route.OwnerKey || key == entry.Route.StorageKey {
			return entry, observed, ErrUnavailable
		}
	}
	if entry.RetainedOnly && (!a.Staged() || entry.Provider != nil) {
		return entry, observed, ErrUnavailable
	}
	if entry.Rollout != nil {
		if entry.Rollout.Validate() != nil {
			return entry, observed, ErrUnavailable
		}
	}
	if !entry.policyPinsReady() {
		return entry, observed, ErrUnavailable
	}
	if a.StorageLayout == nativeidentity.DirCapsuleLayout &&
		(!entry.RequireContinuity || !entry.ContinuityPin.Valid() || entry.Intake == nil ||
			!entry.RetainedOnly && (entry.Fence == nil || entry.Continuity == nil)) {
		return entry, observed, ErrUnavailable
	}
	if entry.Provider != nil {
		provider := entry.Provider
		if !a.Staged() || provider.Owner == nil || provider.Metadata == nil ||
			provider.Policy.Digest() != a.PolicyDigest || provider.Policy.DomainID() != a.DomainID ||
			!provider.Metadata.AuthorizesControllerPool(a.Controller, a.GARMPoolID) {
			return entry, observed, ErrUnavailable
		}
	}

	entry.owner = nativeidentity.Configuration{
		Endpoint: entry.OwnerEndpoint, TLS: entry.OwnerTLS, DomainID: a.DomainID, PolicyDigest: a.PolicyDigest,
		OwnerClientLeaf: owner.OwnerClientLeaf, OwnerServerLeaf: owner.OwnerServerLeaf, StorageBackend: nativeidentity.DirStorageBackend,
		ExpectedOwnerEpoch: a.OwnerIncarnation, ExpectedOwnerScope: a.OwnerScopeSHA256,
	}
	if entry.RetainedOnly {
		if err := s.store.VerifyRetainedGuardedDirGeneration(ctx, entry.Route); err != nil {
			return entry, observed, err
		}
		return entry, observed, nil
	}
	observed, err := nativeidentity.ObserveOwnerEpoch(ctx, entry.owner)
	if err != nil || !entry.Route.MatchesOwnerEpoch(observed) {
		return entry, observed, ErrUnavailable
	}
	if entry.Fence != nil {
		if err := entry.Fence.VerifyCurrent(ctx, a); err != nil {
			return entry, observed, ErrConflict
		}
	}
	if entry.Route.PreviousAllocationSHA == "" {
		if _, err := s.store.BindOrVerifyNativeOwnerEpoch(ctx, owner.DomainBindingSequence, observed); err != nil {
			return entry, observed, err
		}
	}
	if a.Staged() {
		if entry.Route.PreviousAllocationSHA == "" {
			// The first observation creates the base fence. Enrollment
			// needs a separate live challenge after that durable bind.
			observed, err = nativeidentity.ObserveOwnerEpoch(ctx, entry.owner)
			if err != nil {
				return entry, observed, ErrUnavailable
			}
		}
		if len(reserve) == 1 {
			err = s.store.EnrollReservedDirGeneration(ctx, entry.Route, observed, reserve[0].generation, reserve[0].peer)
		} else {
			err = s.store.EnrollGuardedDirGeneration(ctx, entry.Route, observed)
		}
		if err != nil {
			return entry, observed, err
		}
	}
	return entry, observed, nil
}

func (s *Server) dirEntry(key string) GuardedDirWriterEnrollment {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.guardedDir[key]
}

// verifyInstalledGuardedDirCustody checks that a pure guarded-dir activation
// has every activated dir scope backed by an attached active lane with a live
// owner epoch and a separately verified independent generation fence outside
// the writer restore domain. It never falls back to stock or ZFS custody.
func (s *Server) verifyInstalledGuardedDirCustody(ctx context.Context, act admission.Tier1ActivationRecord) bool {
	if len(act.Spec.Scopes) == 0 {
		return false
	}
	s.mu.Lock()
	lanes := make([]GuardedDirWriterEnrollment, 0, len(s.guardedDir))
	for _, lane := range s.guardedDir {
		if !lane.RetainedOnly {
			lanes = append(lanes, lane)
		}
	}
	s.mu.Unlock()
	if len(lanes) == 0 {
		return false
	}
	covered := make(map[string]bool, len(act.Spec.Scopes))
	for _, scope := range act.Spec.Scopes {
		if act.Spec.IsPoolDetached(scope.PoolID) {
			continue
		}
		if scope.StorageBackend != nativeidentity.DirStorageBackend {
			return false
		}
		covered[scope.PoolID] = false
	}
	if len(covered) == 0 {
		return false
	}
	for _, lane := range lanes {
		a := lane.Route.Allocation
		if _, ok := covered[a.GARMPoolID]; !ok {
			continue
		}
		if lane.Lease == nil || lane.Reader == nil || lane.Fence == nil || !lane.policyPinsReady() {
			return false
		}
		if lane.Fence.VerifyCurrent(ctx, a) != nil {
			return false
		}
		observed, err := nativeidentity.ObserveOwnerEpoch(ctx, lane.owner)
		if err != nil || !lane.Route.MatchesOwnerEpoch(observed) {
			return false
		}
		covered[a.GARMPoolID] = true
	}
	for _, ok := range covered {
		if !ok {
			return false
		}
	}
	return ctx.Err() == nil
}

func (s *Server) serveGuardedDir(w http.ResponseWriter, r *http.Request, role admission.Tier1WriterRole, peer string) bool {
	expected := admission.Tier1RoleOwner
	switch r.URL.Path {
	case RouteGuardedDirRecord, RouteGuardedDirRelease, RouteGuardedDirRetained, RouteGuardedDirCreateClaim, RouteGuardedDirBootstrapClaim, RouteGuardedDirPreStart:
	case RouteGuardedDirBootstrapRecord, RouteGuardedDirBootstrapRetained, RouteGuardedDirStartClaim, RouteGuardedDirDrainTarget, RouteGuardedDirRetirementClaim:
	case RouteGuardedDirLaneAttach, RouteGuardedDirLaneReserve, RouteGuardedDirLaneRelease, RouteGuardedDirLaneStatus, RouteGuardedDirLaneTerminal:
		if role == admission.Tier1RoleBirth {
			expected = role
		}
		// Runtime replenishment is an owner-domain lifecycle operation with
		// its own provisioner-pin check inside the handler.
	case RouteGuardedDirGrant:
		expected = admission.Tier1RoleAllocator
	case RouteGuardedDirAdmit:
		expected = admission.Tier1RoleGateway
	default:
		return false
	}
	if r.Method != http.MethodPost || role != expected {
		writeError(w, http.StatusForbidden, "role_forbidden", "guarded dir role required")
		return true
	}
	switch r.URL.Path {
	case RouteGuardedDirLaneTerminal:
		s.serveDirLaneTerminal(w, r, peer)
		return true
	case RouteGuardedDirLaneStatus:
		s.serveDirLaneStatus(w, r, peer)
		return true
	case RouteGuardedDirLaneAttach:
		s.serveDirLaneAttach(w, r, peer)
		return true
	case RouteGuardedDirLaneReserve:
		s.serveDirLaneReserve(w, r, peer, role)
		return true
	case RouteGuardedDirLaneRelease:
		s.serveDirLaneRelease(w, r, peer, role)
		return true
	}
	env := func(h MutationHeader, body any) admission.Tier1WriterEnvelope {
		digest, _ := CanonicalRequestDigest(r.URL.Path, body)
		return admission.Tier1WriterEnvelope{OperationID: h.OperationID, Generation: h.Generation, Role: role,
			CallerFingerprint: peer, RequestDigest: digest}
	}
	good := func(h MutationHeader, replay bool, seq int64) MutationReceipt {
		return MutationReceipt{OperationID: h.OperationID, Generation: h.Generation, Replayed: replay, AuditSequence: seq}
	}
	failed := func() {
		writeError(w, http.StatusConflict, "dir_held", "guarded dir authority or exact original unavailable; retain any existing charge")
	}
	ctx := r.Context()
	switch r.URL.Path {
	case RouteGuardedDirDrainTarget, RouteGuardedDirRetirementClaim:
		s.serveDirRetirementClaim(w, r, peer, failed)
	case RouteGuardedDirGrant:
		var in GuardedDirGrantRequest
		if _, err := decodeStrictJSON(w, r, &in); err != nil || in.LeaseRequest.PreStart != nil || len(in.Batch.Grants) != 1 {
			failed()
			return true
		}
		if in.RequestKey == "" {
			spec := in.Batch.Grants[0]
			key, err := s.store.DirLaneForGrant(ctx, in.Batch.ID, spec.Host, spec.Authority.PoolID)
			if err != nil {
				failed()
				return true
			}
			selected := s.dirEntry(key)
			if selected.Provider == nil || selected.Provider.Owner == nil {
				failed()
				return true
			}
			lease, err := selected.Provider.Owner.Prepare(ctx, selected.Route.Allocation)
			if err != nil || lease.PreStart != nil {
				failed()
				return true
			}
			in.RequestKey, in.LeaseRequest = selected.Route.Allocation.RequestKey, lease
		}
		lane := s.dirEntry(in.RequestKey)
		if lane.Lease == nil || !lane.policyPinsReady() || s.authorizeDirLaneRollout(ctx, lane) != nil || (lane.Fence != nil && lane.Fence.VerifyCurrent(ctx, lane.Route.Allocation) != nil) {
			failed()
			return true
		}
		ownership, err := lane.ObservePool(ctx, in.Batch.Grants[0].Authority)
		if err != nil {
			failed()
			return true
		}
		owner, err := nativeidentity.ObserveOwnerEpoch(ctx, lane.owner)
		if err != nil {
			failed()
			return true
		}
		lease, headroom, err := dirPlacementWitness(ctx, lane, in.LeaseRequest)
		if err != nil {
			failed()
			return true
		}
		operation := env(in.MutationHeader, []any{in.Batch, lane.Route.Allocation.Digest()})
		grant, replay, seq, err := s.store.ActiveIssueGuardedDirGrant(ctx, operation, in.Batch, lane.Route, owner, lease, headroom, ownership)
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, IssueGrantsResponse{MutationReceipt: good(in.MutationHeader, replay, seq), Grants: []admission.BrokerGrant{grant}})
	case RouteGuardedDirAdmit:
		var in GuardedDirAdmitRequest
		if _, err := decodeStrictJSON(w, r, &in); err != nil || in.LeaseRequest.PreStart != nil {
			failed()
			return true
		}
		lane := s.dirEntry(in.Placement.Key)
		if lane.Lease == nil || !lane.policyPinsReady() || s.authorizeDirLaneRollout(ctx, lane) != nil || (lane.Fence != nil && lane.Fence.VerifyCurrent(ctx, lane.Route.Allocation) != nil) {
			failed()
			return true
		}
		owner, err := nativeidentity.ObserveOwnerEpoch(ctx, lane.owner)
		if err != nil {
			failed()
			return true
		}
		pressure := s.readPlacementPressure(ctx, in.OperationID, in.Authority)
		lease, headroom, err := dirPlacementWitness(ctx, lane, in.LeaseRequest)
		if err != nil {
			failed()
			return true
		}
		// The challenge rotates on retry. The operation digest covers the
		// stock placement and exact immutable enrolled allocation.
		operation := env(in.MutationHeader, []any{in.StockAdmitRequest, lane.Route.Allocation.Digest()})
		plan, replay, seq, err := s.store.ActiveAdmitGuardedDirStockPlacement(ctx, operation, in.Placement, in.Authority, in.CommandDigest, lane.Route,
			owner, lease, headroom, pressure...)
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, StockAdmitResponse{MutationReceipt: good(in.MutationHeader, replay, seq), Plan: plan})
	case RouteGuardedDirCreateClaim, RouteGuardedDirBootstrapClaim, RouteGuardedDirStartClaim:
		var in GuardedDirCreateClaimRequest
		afterCreate := r.URL.Path != RouteGuardedDirCreateClaim
		if _, err := decodeStrictJSON(w, r, &in); err != nil || afterCreate != (in.LeaseRequest.PreStart != nil) {
			failed()
			return true
		}
		lane := s.dirEntry(in.RequestKey)
		if lane.Lease == nil || !lane.policyPinsReady() || len(lane.CreateSigner) == 0 || peer != lane.owner.OwnerClientLeaf ||
			(!afterCreate && s.authorizeDirLaneRollout(ctx, lane) != nil) ||
			(lane.Fence != nil && lane.Fence.VerifyCurrent(ctx, lane.Route.Allocation) != nil) {
			failed()
			return true
		}
		reply, lease, headroom, err := lane.custodyWitness(ctx, in.LeaseRequest)
		if err != nil {
			failed()
			return true
		}
		owner, err := nativeidentity.ObserveOwnerEpoch(ctx, lane.owner)
		if err != nil {
			failed()
			return true
		}
		var claim admission.GuardedDirPhaseClaim
		switch r.URL.Path {
		case RouteGuardedDirBootstrapClaim:
			claim, err = s.store.AuthorizeGuardedDirBootstrap(ctx, lane.Route, in.Generation, peer, in.LeaseRequest.Challenge,
				owner, lease, lane.CreateSigner, *in.LeaseRequest.PreStart)
		case RouteGuardedDirStartClaim:
			if lane.RequireContinuity {
				binding, opening, proofErr := s.guardedDirOpening(ctx, lane, in.Generation, in.LeaseRequest.PreStart.NativeName)
				if proofErr != nil || lane.Continuity == nil || lane.Continuity.VerifyStart(ctx, binding, opening) != nil {
					failed()
					return true
				}
			}
			claim, err = s.store.AuthorizeGuardedDirStart(ctx, lane.Route, in.Generation, peer, in.LeaseRequest.Challenge,
				owner, lease, headroom, lane.CreateSigner, *in.LeaseRequest.PreStart)
		default:
			claim, err = s.store.AuthorizeGuardedDirCreate(ctx, lane.Route, in.Generation, peer, in.LeaseRequest.Challenge,
				owner, lease, headroom, lane.CreateSigner)
		}
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, GuardedDirCreateClaimResponse{Claim: claim, Storage: reply})
	case RouteGuardedDirPreStart:
		var in GuardedDirPreStartRequest
		if _, err := decodeStrictJSON(w, r, &in); err != nil {
			failed()
			return true
		}
		lane := s.dirEntry(in.RequestKey)
		if lane.Lease == nil || peer != lane.owner.OwnerClientLeaf {
			failed()
			return true
		}
		result, err := s.store.ReadActiveGuardedDirPreStart(ctx, lane.Route, in.Generation, peer, in.ParentClaim, in.CreateClaim)
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, result)
	case RouteGuardedDirBootstrapRecord:
		var in GuardedDirBootstrapRecordRequest
		if _, err := decodeStrictJSON(w, r, &in); err != nil || in.OperationID != dirBootstrapRecordOperation(in.Receipt) {
			failed()
			return true
		}
		lane := s.dirEntry(in.RequestKey)
		if lane.Lease == nil || !lane.Route.Allocation.Staged() || peer != lane.owner.OwnerClientLeaf {
			failed()
			return true
		}
		owner, err := nativeidentity.ObserveOwnerEpoch(ctx, lane.owner)
		if err != nil {
			failed()
			return true
		}
		replay, seq, err := s.store.ActiveRecordGuardedDirBootstrap(ctx, env(in.MutationHeader, in), lane.Route, owner, in.Receipt)
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, good(in.MutationHeader, replay, seq))
	case RouteGuardedDirBootstrapRetained:
		var in GuardedDirBootstrapRetainedRequest
		if _, err := decodeStrictJSON(w, r, &in); err != nil {
			failed()
			return true
		}
		lane := s.dirEntry(in.RequestKey)
		if lane.Lease == nil || peer != lane.owner.OwnerClientLeaf {
			failed()
			return true
		}
		result, err := s.store.ReadActiveGuardedDirBootstrap(ctx, lane.Route, in.Generation, peer, in.ParentClaim, in.BootstrapClaim)
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, result)
	case RouteGuardedDirRecord:
		var in GuardedDirRecordRequest
		if _, err := decodeStrictJSON(w, r, &in); err != nil {
			failed()
			return true
		}
		lane := s.dirEntry(in.RequestKey)
		if lane.Lease == nil {
			failed()
			return true
		}
		var owner []nativeidentity.OwnerEpochObservation
		if lane.Route.Allocation.Staged() {
			var want string
			if in.Report.PreStart != nil && in.Report.PreStart.Valid() {
				want = dirPreStartOperation(*in.Report.PreStart)
			} else if in.Report.Started != nil && in.Report.Started.Valid() {
				want = dirStartedOperation(*in.Report.Started)
			} else if in.Report.Delete != nil {
				want = DeterministicOperationID("dir-owner-terminal", in.RequestKey+"\x00"+in.Report.Challenge)
			}
			if want == "" || in.OperationID != want || peer != lane.owner.OwnerClientLeaf {
				failed()
				return true
			}
			observed, err := nativeidentity.ObserveOwnerEpoch(ctx, lane.owner)
			if err != nil {
				failed()
				return true
			}
			owner = append(owner, observed)
		}
		replay, seq, err := s.store.ActiveRecordGuardedDirLifecycle(ctx, env(in.MutationHeader, in), lane.Route, in.Report, owner...)
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, good(in.MutationHeader, replay, seq))
	case RouteGuardedDirRetained:
		var in GuardedDirRetainedDeleteRequest
		if _, err := decodeStrictJSON(w, r, &in); err != nil {
			failed()
			return true
		}
		lane := s.dirEntry(in.RequestKey)
		if lane.Reader == nil {
			failed()
			return true
		}
		result, err := s.store.ReadActiveGuardedDirDelete(ctx, lane.Route, in.Generation, peer)
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, result.DirDeleteRecord)
	case RouteGuardedDirRelease:
		var in GuardedDirReleaseRequest
		if _, err := decodeStrictJSON(w, r, &in); err != nil {
			failed()
			return true
		}
		lane := s.dirEntry(in.Original.Original.PreStart.Allocation.RequestKey)
		if lane.Lease == nil || !lane.policyPinsReady() || in.Original.Original.PreStart.Allocation != lane.Route.Allocation {
			failed()
			return true
		}
		retained, err := s.store.ReadActiveGuardedDirDelete(ctx, lane.Route, in.Generation, peer)
		if err != nil || retained.Original != in.Original.Original ||
			retained.Claim != in.Original.DeleteClaim || retained.Operation != in.Original.DeleteID {
			failed()
			return true
		}
		if lane.RequireContinuity {
			target, err := s.store.ReadActiveGuardedDirDrainTarget(ctx, lane.Route, in.Generation, peer)
			if err != nil || target.Original != retained.Original {
				failed()
				return true
			}
			if _, err := s.verifyGuardedDirIntake(ctx, lane, in.Generation, target); err != nil {
				failed()
				return true
			}
		}
		key, err := hex.DecodeString(lane.Route.OwnerKey)
		if err != nil {
			failed()
			return true
		}
		process, err := nativeidentity.VerifyDirProcessRetirement(in.OwnerProof, retained.Original, nativeidentity.DirRetirementTrust{
			OwnerKey: key, Challenge: in.Original.Challenge, DeleteClaim: retained.Claim, DeleteID: retained.Operation,
		}, time.Now())
		if err != nil || process.TerminalRecord != retained.ProcessRecord {
			failed()
			return true
		}
		head, err := guardedDirStorageCheckpoint(ctx, lane.Reader, in.Original)
		if err != nil {
			failed()
			return true
		}
		storage, err := lane.Reader.Receipt(ctx, in.Original)
		if err != nil {
			failed()
			return true
		}
		current, err := lane.Reader.Checkpoint(ctx, in.Original)
		raw, encodeErr := json.Marshal(storage)
		if err != nil || encodeErr != nil || head != current {
			failed()
			return true
		}
		release, replay, seq, err := s.store.ActiveReleaseGuardedDir(ctx, env(in.MutationHeader, in), lane.Route,
			admission.GuardedDirReleaseEvidence{Challenge: in.Original.Challenge, Owner: in.OwnerProof, Storage: raw, Current: current})
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, GuardedDirReleaseResponse{MutationReceipt: good(in.MutationHeader, replay, seq), Release: release})
	}
	return true
}

// A terminal record or positive withdrawal marker can survive a failed
// acknowledgement. Recovery publishes that retained result without physical
// teardown.
func guardedDirStorageCheckpoint(ctx context.Context, reader *dircustody.Client, original dircustody.RetainedReceiptRequest) (writeranchor.Head, error) {
	head, err := reader.Checkpoint(ctx, original)
	if err == nil {
		return head, nil
	}
	if err := reader.Recover(ctx, original); err != nil {
		return writeranchor.Head{}, err
	}
	return reader.Checkpoint(ctx, original)
}

func (c *Client) AdmitGuardedDir(ctx context.Context, request GuardedDirAdmitRequest) (StockAdmitResponse, error) {
	var out StockAdmitResponse
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirAdmit, request, &out)
	return out, err
}

func (c *Client) RecordGuardedDir(ctx context.Context, request GuardedDirRecordRequest) (MutationReceipt, error) {
	var out MutationReceipt
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirRecord, request, &out)
	return out, err
}

func dirPreStartOperation(pre nativeidentity.DirPreStart) string {
	return DeterministicOperationID("dir-owner-pre-start", pre.Digest())
}

func (c *Client) RecordGuardedDirPreStart(ctx context.Context, generation uint64, pre nativeidentity.DirPreStart) (MutationReceipt, error) {
	if !pre.Valid() || !pre.Allocation.Staged() {
		return MutationReceipt{}, ErrConflict
	}
	return c.RecordGuardedDir(ctx, GuardedDirRecordRequest{
		MutationHeader: MutationHeader{OperationID: dirPreStartOperation(pre), Generation: generation},
		RequestKey:     pre.Allocation.RequestKey, Report: admission.GuardedDirLifecycleReport{PreStart: &pre},
	})
}

func dirStartedOperation(started nativeidentity.DirIncarnation) string {
	return DeterministicOperationID("dir-owner-started", started.Digest())
}

func (c *Client) RecordGuardedDirStarted(ctx context.Context, generation uint64, started nativeidentity.DirIncarnation) (MutationReceipt, error) {
	if !started.Valid() || !started.PreStart.Allocation.Staged() {
		return MutationReceipt{}, ErrConflict
	}
	return c.RecordGuardedDir(ctx, GuardedDirRecordRequest{
		MutationHeader: MutationHeader{OperationID: dirStartedOperation(started), Generation: generation},
		RequestKey:     started.PreStart.Allocation.RequestKey, Report: admission.GuardedDirLifecycleReport{Started: &started},
	})
}

func (c *Client) ClaimGuardedDirCreate(ctx context.Context, request GuardedDirCreateClaimRequest) (GuardedDirCreateClaimResponse, error) {
	var out GuardedDirCreateClaimResponse
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirCreateClaim, request, &out)
	return out, err
}

func (c *Client) ClaimGuardedDirBootstrap(ctx context.Context, request GuardedDirCreateClaimRequest) (GuardedDirCreateClaimResponse, error) {
	var out GuardedDirCreateClaimResponse
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirBootstrapClaim, request, &out)
	return out, err
}

func (c *Client) ClaimGuardedDirStart(ctx context.Context, request GuardedDirCreateClaimRequest) (GuardedDirCreateClaimResponse, error) {
	var out GuardedDirCreateClaimResponse
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirStartClaim, request, &out)
	return out, err
}

func (c *Client) ReadGuardedDirPreStart(ctx context.Context, request GuardedDirPreStartRequest) (nativeidentity.DirPreStart, error) {
	var out nativeidentity.DirPreStart
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirPreStart, request, &out)
	return out, err
}

func dirBootstrapRecordOperation(receipt []byte) string {
	return DeterministicOperationID("dir-owner-bootstrap", nativeidentity.Fingerprint(receipt))
}

func (c *Client) RecordGuardedDirBootstrap(ctx context.Context, generation uint64, key string, receipt nativeidentity.DirBootstrapReceiptEnvelope) (MutationReceipt, error) {
	var out MutationReceipt
	raw, err := json.Marshal(receipt)
	if err != nil {
		return out, ErrConflict
	}
	request := GuardedDirBootstrapRecordRequest{
		MutationHeader: MutationHeader{OperationID: dirBootstrapRecordOperation(raw), Generation: generation},
		RequestKey:     key, Receipt: raw,
	}
	err = c.doJSON(ctx, http.MethodPost, RouteGuardedDirBootstrapRecord, request, &out)
	return out, err
}

func (c *Client) ReadGuardedDirBootstrap(ctx context.Context, request GuardedDirBootstrapRetainedRequest) (nativeidentity.DirBootstrapReceiptEnvelope, error) {
	var out nativeidentity.DirBootstrapReceiptEnvelope
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirBootstrapRetained, request, &out)
	return out, err
}

func (c *Client) ReleaseGuardedDir(ctx context.Context, request GuardedDirReleaseRequest) (GuardedDirReleaseResponse, error) {
	var out GuardedDirReleaseResponse
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirRelease, request, &out)
	return out, err
}

func dirPlacementWitness(ctx context.Context, lane GuardedDirWriterEnrollment, in dircustody.LeaseRequest) (nativeidentity.DirCustodyLease, nativeidentity.DirHeadroomEvidence, error) {
	_, lease, sample, err := lane.custodyWitness(ctx, in)
	return lease, sample, err
}

func (lane GuardedDirWriterEnrollment) custodyWitness(ctx context.Context, in dircustody.LeaseRequest) (dircustody.LeaseReply, nativeidentity.DirCustodyLease, nativeidentity.DirHeadroomEvidence, error) {
	in.AttestExclusionPolicy = lane.attestLanePolicy
	reply, err := lane.Lease.Lease(ctx, in)
	if err != nil {
		return reply, nativeidentity.DirCustodyLease{}, nativeidentity.DirHeadroomEvidence{}, err
	}
	lease, headroom, err := verifyDirPlacementWitness(lane.Route, reply, in.Challenge)
	if err == nil && lane.attestLanePolicy && !lease.AttestsExclusionPolicy(lane.Route.PolicyGeneration, lane.Route.ExclusionPolicySHA256) {
		err = ErrConflict
	}
	return reply, lease, headroom, err
}

func verifyDirPlacementWitness(pin admission.GuardedDirRoute, reply dircustody.LeaseReply, challenge string) (nativeidentity.DirCustodyLease, nativeidentity.DirHeadroomEvidence, error) {
	key, _ := hex.DecodeString(pin.StorageKey)
	now := time.Now()
	leaseRaw, _ := json.Marshal(reply.Lease)
	headroomRaw, _ := json.Marshal(reply.Headroom)
	lease, le := nativeidentity.VerifyDirCustodyLease(leaseRaw, key, challenge, now)
	headroom, he := nativeidentity.VerifyDirHeadroom(headroomRaw, key, challenge, now)
	if le != nil || he != nil {
		return nativeidentity.DirCustodyLease{}, nativeidentity.DirHeadroomEvidence{}, ErrConflict
	}
	return lease, headroom, nil
}

func (c *Client) IssueGuardedDirGrant(ctx context.Context, request GuardedDirGrantRequest) (IssueGrantsResponse, error) {
	var out IssueGrantsResponse
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirGrant, request, &out)
	return out, err
}

// AttachGuardedDirLane is the lane provisioner's runtime replenishment call
// (#916): it hands the writer the next exact staged allocation delta for an
// enrolled host. The writer validates and enrolls it exactly like a config
// attach and refuses anything but a pinned provisioner caller.
func (c *Client) AttachGuardedDirLane(ctx context.Context, request GuardedDirLaneAttachRequest) (MutationReceipt, error) {
	var out MutationReceipt
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirLaneAttach, request, &out)
	return out, err
}

func (c *Client) ReadGuardedDirRetainedDelete(ctx context.Context, request GuardedDirRetainedDeleteRequest) (admission.DirDeleteRecord, error) {
	var out admission.DirDeleteRecord
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirRetained, request, &out)
	return out, err
}

// CompleteGuardedDirRetirement bridges an observed terminal owner result to
// the independent storage custodian and exact canonical release. An
// ambiguous storage response is resolved only through the writer's retained
// checkpoint and proof path. The native owner must never retry DELETE here.
func (c *Client) CompleteGuardedDirRetirement(ctx context.Context, custody *dircustody.Client, generation uint64,
	original nativeidentity.DirIncarnation, terminal nativeapi.DirProcessTerminal, challenge string,
	signer ed25519.PrivateKey, exclusion json.RawMessage) (GuardedDirReleaseResponse, error) {
	out, _, err := c.completeGuardedDirRetirement(ctx, custody, generation, original, terminal, challenge, signer, exclusion)
	return out, err
}

func (c *Client) completeGuardedDirRetirement(ctx context.Context, custody *dircustody.Client, generation uint64,
	original nativeidentity.DirIncarnation, terminal nativeapi.DirProcessTerminal, challenge string,
	signer ed25519.PrivateKey, exclusion json.RawMessage) (GuardedDirReleaseResponse, bool, error) {
	proof, err := c.retainGuardedDirTerminal(ctx, generation, original, terminal, challenge, signer)
	if err != nil {
		return GuardedDirReleaseResponse{}, false, err
	}
	return c.releaseGuardedDirTerminal(ctx, custody, generation, original, proof, exclusion)
}

func (c *Client) retainGuardedDirTerminal(ctx context.Context, generation uint64,
	original nativeidentity.DirIncarnation, terminal nativeapi.DirProcessTerminal, challenge string,
	signer ed25519.PrivateKey) (nativeidentity.DirProcessRetirementEnvelope, error) {
	var none nativeidentity.DirProcessRetirementEnvelope
	if !original.Valid() {
		return none, ErrConflict
	}
	retained, err := terminal.Retain(signer)
	if err != nil {
		return none, err
	}
	proof, err := terminal.Attest(challenge, signer)
	if err != nil || retained.Statement.OriginalSHA256 != original.Digest() {
		return none, ErrConflict
	}
	ownerRaw, err := json.Marshal(proof)
	retainedRaw, retainedErr := json.Marshal(retained)
	if err != nil || retainedErr != nil {
		return none, ErrConflict
	}
	s := proof.Statement
	requestKey := original.PreStart.Allocation.RequestKey
	recorded := GuardedDirRecordRequest{MutationHeader: MutationHeader{
		OperationID: DeterministicOperationID("dir-owner-terminal", requestKey+"\x00"+challenge), Generation: generation},
		RequestKey: requestKey, Report: admission.GuardedDirLifecycleReport{Challenge: challenge, OwnerProof: ownerRaw,
			Delete: &admission.DirDeleteRecord{Claim: s.DeleteClaim, Operation: s.DeleteOperation, ProcessRecord: s.TerminalRecord, RetainedProcess: retainedRaw}}}
	read := func() bool {
		actual, err := c.ReadGuardedDirRetainedDelete(ctx, GuardedDirRetainedDeleteRequest{Generation: generation, RequestKey: requestKey})
		return err == nil && actual.Claim == s.DeleteClaim && actual.Operation == s.DeleteOperation &&
			actual.ProcessRecord == s.TerminalRecord && bytes.Equal(actual.RetainedProcess, retainedRaw)
	}
	if !read() {
		if _, err := c.RecordGuardedDir(ctx, recorded); err != nil && !read() {
			return none, err
		}
	}
	return proof, nil
}

func (c *Client) releaseGuardedDirTerminal(ctx context.Context, custody *dircustody.Client, generation uint64,
	original nativeidentity.DirIncarnation, proof nativeidentity.DirProcessRetirementEnvelope, exclusion json.RawMessage) (GuardedDirReleaseResponse, bool, error) {
	var none GuardedDirReleaseResponse
	if custody == nil || !original.Valid() {
		return none, false, ErrConflict
	}
	ownerRaw, err := json.Marshal(proof)
	if err != nil {
		return none, false, ErrConflict
	}
	s := proof.Statement
	challenge, requestKey := s.Challenge, original.PreStart.Allocation.RequestKey

	if len(exclusion) > 0 {
		// A missing acknowledgement is not an invitation to retry physical
		// retirement. The next call is the independent release lookup.
		_ = custody.Retire(ctx, dircustody.RetireRequest{Original: original, Challenge: challenge,
			DeleteClaim: s.DeleteClaim, DeleteID: s.DeleteOperation, Process: ownerRaw, Exclusion: exclusion})
	}
	out, err := c.ReleaseGuardedDir(ctx, GuardedDirReleaseRequest{MutationHeader: MutationHeader{
		OperationID: DeterministicOperationID("dir-owner-release", requestKey+"\x00"+challenge), Generation: generation},
		Original:   dircustody.RetainedReceiptRequest{Original: original, Challenge: challenge, DeleteClaim: s.DeleteClaim, DeleteID: s.DeleteOperation},
		OwnerProof: ownerRaw})
	return out, len(exclusion) > 0, err
}
