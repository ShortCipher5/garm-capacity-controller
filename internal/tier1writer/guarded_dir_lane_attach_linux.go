//go:build linux

package tier1writer

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// RouteGuardedDirLaneAttach is the runtime replenishment interface (#916): a
// config-pinned lane provisioner attaches the next exact staged allocation
// for an enrolled host without operator per-allocation action. The writer
// still performs every enrollment check itself; the provisioner supplies only
// wire-safe identity deltas and never sees signing material.
const RouteGuardedDirLaneAttach = "/v1/tier1/dir/lane-attach"

// GuardedDirLaneAttachRequest is the wire-safe delta between the writer's
// per-host onboarding template (which holds the non-serializable enrollment
// parts: client identities, pool observer, commissioning policy) and the
// next exact allocation. Allocation-scoped pins ride in Route; endpoints are
// loopback custodian owner/reader addresses with pinned server keys.
type GuardedDirLaneAttachRequest struct {
	MutationHeader
	RequestKey string `json:"request_key"`
	// Route carries the exact staged allocation identity, both public pins
	// and the deployed writer-side policy pins. It must be ValidDeployed.
	Route admission.GuardedDirRoute `json:"route"`
	// LeaseEndpoint and LeaseServerKeySHA256 identify the host custodian
	// lease API the writer already trusts by pinned SPKI.
	LeaseEndpoint        string `json:"lease_endpoint"`
	LeaseServerKeySHA256 string `json:"lease_server_key_sha256"`
	// ReaderEndpoint overrides the template reader endpoint when the host
	// serves reads on a separate loopback address.
	ReaderEndpoint string `json:"reader_endpoint,omitempty"`
	// OwnerEndpoint is the native owner epoch service for this allocation.
	OwnerEndpoint string `json:"owner_endpoint"`
	// SupersedesAllocationSHA256 names the exact original allocation this
	// lane replaces; it must equal the digest of the currently attached lane
	// for the request key (or be empty only when no lane is attached).
	SupersedesAllocationSHA256 string `json:"supersedes_allocation_sha256"`
}

func (r GuardedDirLaneAttachRequest) writerGeneration() uint64 { return r.Generation }

// RegisterDirLaneTemplate registers the writer-side onboarding template for
// one host. The template supplies every non-serializable enrollment part
// (owner/lease mTLS identities, pool observer, commissioning policy, intake
// and continuity clients), so the runtime lane-attach RPC can stay a small
// wire-safe identity delta. Host onboarding remains an operator action; this
// method only records what onboarding already authorized.
func (s *Server) RegisterDirLaneTemplate(host string, tpl GuardedDirWriterEnrollment) error {
	if s == nil || host == "" || tpl.ObservePool == nil || tpl.OwnerTLS == nil || tpl.RetainedOnly ||
		tpl.Lease == nil || tpl.Reader == nil || tpl.Provider == nil || tpl.Provider.Policy.Host() != host ||
		tpl.OwnerEndpoint == "" || tpl.LaneLeaseEndpoint == "" || !validHexDigest(tpl.LaneLeaseServerKeySHA256) || !tpl.Route.PolicyPinned() ||
		tpl.Rollout == nil || tpl.Rollout.Validate() != nil || tpl.RepositoryNumericID <= 0 || !validSortedPositiveInt64(tpl.AllowedWorkflowIDs, 64) {
		return ErrUnavailable
	}
	if tpl.LaneReaderEndpoint == "" {
		tpl.LaneReaderEndpoint = tpl.LaneLeaseEndpoint
	}
	ctx := context.Background()
	routes, err := s.store.LiveDirLaneRoutes(ctx, host)
	if err != nil {
		return err
	}
	act, auth, err := s.store.LookupTier1Activation(ctx)
	if err != nil {
		return err
	}
	live := make(map[string]GuardedDirWriterEnrollment, len(routes))
	for _, route := range routes {
		owner, ok := route.ActivatedOwner(act)
		if !ok {
			return ErrUnavailable
		}
		entry, err := s.enrollLane(ctx, act, tpl, route, laneEnrollmentAuthority{generation: auth.Generation, peer: owner.OwnerClientLeaf, restored: true})
		if err != nil {
			return err
		}
		live[route.Allocation.RequestKey] = entry
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dirLaneTemplates == nil {
		s.dirLaneTemplates = make(map[string]GuardedDirWriterEnrollment)
	}
	if _, ok := s.dirLaneTemplates[host]; ok {
		return ErrConflict
	}
	if s.guardedDir == nil {
		s.guardedDir = make(map[string]GuardedDirWriterEnrollment)
	}
	for key, entry := range live {
		s.guardedDir[key] = entry
	}
	s.dirLaneTemplates[host] = tpl
	return nil
}

type laneEnrollmentAuthority struct {
	generation uint64
	peer       string
	restored   bool
}

func (s *Server) enrollLane(ctx context.Context, act admission.Tier1ActivationRecord, tpl GuardedDirWriterEnrollment, route admission.GuardedDirRoute, authority laneEnrollmentAuthority) (GuardedDirWriterEnrollment, error) {
	if tpl.Route.OwnerKey != route.OwnerKey || tpl.Route.StorageKey != route.StorageKey || tpl.Route.FreeFloor != route.FreeFloor ||
		tpl.Route.PolicyGeneration != route.PolicyGeneration || !route.PolicyPinned() {
		return tpl, ErrConflict
	}
	res, err := s.store.LookupDirLaneReservation(ctx, route.Allocation.RequestKey)
	if err != nil || res.RepositoryNumericID != tpl.RepositoryNumericID || !slices.Contains(tpl.AllowedWorkflowIDs, res.WorkflowDefinitionID) {
		return tpl, ErrConflict
	}
	tpl.attestLanePolicy = true
	// Restored routes came from the immutable writer enrollment. Requiring
	// a new CREATE lease during retirement would prevent recovery of that
	// original. A newly proposed route must attest its measured policy.
	if !authority.restored {
		if err := verifyNewDirLanePolicy(ctx, tpl, route); err != nil {
			return tpl, err
		}
	}
	tpl.Route = route
	provider := *tpl.Provider
	policy, err := provider.Policy.GuardedDirGeneration(route.Allocation.DomainID)
	if err != nil {
		return tpl, err
	}
	provider.Policy = policy
	tpl.Provider = &provider
	entry, _, err := s.validateDirWriterEntry(ctx, act, tpl, authority)
	return entry, err
}

func verifyNewDirLanePolicy(ctx context.Context, tpl GuardedDirWriterEnrollment, route admission.GuardedDirRoute) error {
	a := route.Allocation
	if tpl.Reader == nil || tpl.Lease == nil || tpl.Provider == nil || tpl.Provider.Owner == nil || tpl.Fence == nil || tpl.Fence.VerifyCurrent(ctx, a) != nil {
		return ErrUnavailable
	}
	status, err := tpl.Reader.Status(ctx)
	if err != nil || status.State != "active" || status.HoldReason != "" || status.Host != a.Host || status.BootID != a.BootID ||
		status.OwnerIncarnation != a.OwnerIncarnation || status.AllocationSHA256 != a.Digest() || status.LoopIndex != a.LoopIndex ||
		status.DiskSequence != a.DiskSequence || status.DMName != a.DeviceMapper.Name || status.DMUUID != a.DeviceMapper.UUID ||
		status.DMDiskSequence != a.DeviceMapper.DiskSequence || status.PolicyGeneration != route.PolicyGeneration || status.PolicySHA256 != route.ExclusionPolicySHA256 {
		return ErrConflict
	}
	request, err := tpl.Provider.Owner.Prepare(ctx, a)
	if err != nil || request.PreStart != nil {
		return ErrConflict
	}
	tpl.Route = route
	lease, sample, err := dirPlacementWitness(ctx, tpl, request)
	now := time.Now()
	if _, _, current := sample.Current(a, now); err != nil || !current || !sample.SameCustodyChallenge(lease) || !lease.PermitsCreate(a, now) {
		return ErrConflict
	}
	return nil
}

func (s *Server) GuardedDirRoutes() []admission.GuardedDirRoute {
	s.mu.Lock()
	defer s.mu.Unlock()
	routes := make([]admission.GuardedDirRoute, 0, len(s.guardedDir))
	for _, lane := range s.guardedDir {
		if !lane.RetainedOnly {
			routes = append(routes, lane.Route)
		}
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Allocation.RequestKey < routes[j].Allocation.RequestKey })
	return routes
}

func (s *Server) serveDirLaneAttach(w http.ResponseWriter, r *http.Request, peer string) {
	failed := func() {
		writeError(w, http.StatusConflict, "dir_held", "lane attach refused; retain any existing charge")
	}
	if _, ok := s.dirLaneProvisioners[peer]; !ok {
		failed()
		return
	}
	var in GuardedDirLaneAttachRequest
	if _, err := decodeStrictJSON(w, r, &in); err != nil || !validHexDigest(in.OperationID) || in.Generation == 0 || in.RequestKey != in.Route.Allocation.RequestKey ||
		!in.Route.ValidDeployed() || !in.Route.Allocation.Staged() || in.SupersedesAllocationSHA256 != in.Route.PreviousAllocationSHA {
		failed()
		return
	}
	s.mu.Lock()
	tpl, ok := s.dirLaneTemplates[in.Route.Allocation.Host]
	s.mu.Unlock()
	reader := in.ReaderEndpoint
	if reader == "" {
		reader = in.LeaseEndpoint
	}
	if !ok || in.OwnerEndpoint != tpl.OwnerEndpoint || in.LeaseEndpoint != tpl.LaneLeaseEndpoint || reader != tpl.LaneReaderEndpoint ||
		in.LeaseServerKeySHA256 != tpl.LaneLeaseServerKeySHA256 {
		failed()
		return
	}
	act, auth, err := s.store.LookupTier1Activation(r.Context())
	owner, ok := in.Route.ActivatedOwner(act)
	if err != nil || !ok || owner.OwnerClientLeaf != peer || auth.Generation != in.Generation {
		failed()
		return
	}
	entry, err := s.enrollLane(r.Context(), act, tpl, in.Route, laneEnrollmentAuthority{generation: in.Generation, peer: peer})
	if err != nil {
		failed()
		return
	}
	s.mu.Lock()
	existing := s.guardedDir[in.RequestKey]
	if existing.Lease != nil && existing.Route != entry.Route {
		s.mu.Unlock()
		failed()
		return
	}
	s.guardedDir[in.RequestKey] = entry
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, MutationReceipt{OperationID: in.OperationID, Generation: in.Generation, Replayed: existing.Lease != nil})
}

// A template-only site may start before there is a job. Once a placement
// exists, every held runner must have an exact lane with live owner and fence.
func (s *Server) laneReplenishmentReady(ctx context.Context, act admission.Tier1ActivationRecord, status admission.Tier1ActiveStatusReport) bool {
	s.mu.Lock()
	templates := make(map[string]GuardedDirWriterEnrollment, len(s.dirLaneTemplates))
	for h, tpl := range s.dirLaneTemplates {
		templates[h] = tpl
	}
	s.mu.Unlock()
	if len(templates) == 0 {
		return false
	}
	groups := map[string]bool{}
	for _, scope := range act.Spec.Scopes {
		tpl, ok := templates[scope.Host]
		if !ok || scope.StorageBackend != nativeidentity.DirStorageBackend || tpl.Provider.Stock.Pool != scope.PoolID || tpl.Fence == nil {
			return false
		}
		groups[scope.GroupID] = true
	}
	for group := range groups {
		rows, err := s.store.ReadDirLaneReservations(ctx, group)
		if err != nil {
			return false
		}
		var held int64
		for _, r := range rows {
			if r.State == "released" {
				continue
			}
			held++
			lane := s.dirEntry(r.RequestKey)
			if r.State == "reserved" && lane.Lease == nil {
				continue
			}
			if lane.Lease == nil || lane.Fence == nil || lane.Fence.VerifyCurrent(ctx, lane.Route.Allocation) != nil {
				return false
			}
			owner, err := nativeidentity.ObserveOwnerEpoch(ctx, lane.owner)
			if err != nil || !lane.Route.MatchesOwnerEpoch(owner) {
				return false
			}
		}
		if status.GroupCharged[group] != held {
			return false
		}
	}
	return ctx.Err() == nil
}
