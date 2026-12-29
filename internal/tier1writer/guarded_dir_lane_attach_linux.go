//go:build linux

package tier1writer

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"net/http"
	"slices"
	"sort"
	"strconv"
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
// commissioned custodian and owner addresses with pinned server keys.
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
	// serves reads on a separate address already pinned by the template.
	ReaderEndpoint string `json:"reader_endpoint,omitempty"`
	// OwnerEndpoint is the native owner epoch service for this allocation.
	OwnerEndpoint string `json:"owner_endpoint"`
	// SupersedesAllocationSHA256 names the exact original allocation this
	// lane replaces; it must equal the digest of the currently attached lane
	// for the request key (or be empty only when no lane is attached).
	SupersedesAllocationSHA256 string `json:"supersedes_allocation_sha256"`
}

func (r GuardedDirLaneAttachRequest) writerGeneration() uint64 { return r.Generation }

// A pool UUID occurs in exactly one immutable activation scope. Pair it with
// the host to preclude borrowing a commissioned owner or custody endpoint.
type laneTemplateKey struct{ host, pool string }

// RegisterDirLaneTemplate registers the writer-side onboarding template for
// one activated host and pool. The template supplies every non-serializable enrollment part
// (owner/lease mTLS identities, pool observer, commissioning policy, intake
// and continuity clients), so the runtime lane-attach RPC can stay a small
// wire-safe identity delta. Host onboarding remains an operator action; this
// method only records what onboarding already authorized.
func (s *Server) RegisterDirLaneTemplate(host string, tpl GuardedDirWriterEnrollment) error {
	if s == nil || host == "" || tpl.ObservePool == nil || tpl.OwnerTLS == nil || tpl.RetainedOnly ||
		tpl.Lease == nil || tpl.Reader == nil || tpl.Provider == nil || tpl.Provider.Policy.Host() != host ||
		tpl.OwnerEndpoint == "" || tpl.LaneLeaseEndpoint == "" || !validHexDigest(tpl.LaneLeaseServerKeySHA256) || !tpl.dirLaneTemplatePolicyReady() ||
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
	a := tpl.Route.Allocation
	key := laneTemplateKey{host, tpl.Provider.Stock.Pool}
	if a.Host != host || a.GARMPoolID != key.pool || a.Controller != act.Spec.ControllerID || tpl.Provider.Policy.Controller() != a.Controller ||
		tpl.Provider.RepositoryNumericID != tpl.RepositoryNumericID || !slices.Equal(tpl.Provider.AllowedWorkflowIDs, tpl.AllowedWorkflowIDs) {
		return ErrUnavailable
	}
	if b, pending := act.Spec.PendingBirthScope(key.pool); pending {
		if !tpl.matchesBirthTemplate(b) || tpl.ObserveInitialCommission == nil || tpl.QueuedWorkflowDefinitionID == nil || slices.ContainsFunc(routes, func(r admission.GuardedDirRoute) bool { return r.Allocation.GARMPoolID == key.pool }) {
			return ErrUnavailable
		}
	} else {
		owner, exists := act.Spec.OwnerForPool(host, key.pool)
		if !slices.ContainsFunc(act.Spec.Scopes, func(scope admission.Tier1ScopePin) bool {
			return scope.Host == host && scope.PoolID == key.pool && scope.RepositoryID == a.RepositoryID && scope.GroupID == a.GroupID &&
				scope.StorageBackend == nativeidentity.DirStorageBackend && scope.Authority.ProviderName == tpl.Provider.Stock.Provider
		}) || !exists || owner.DomainID != tpl.Provider.Policy.DomainID() || owner.PolicyDigest != tpl.Provider.Policy.Digest() {
			return ErrUnavailable
		}
	}
	if _, ok := tpl.Provider.Policy.ProtectedImage(key.pool); !ok {
		return ErrUnavailable
	}
	live := make(map[string]GuardedDirWriterEnrollment, len(routes))
	for _, route := range routes {
		if route.Allocation.GARMPoolID != key.pool {
			continue
		}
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
		s.dirLaneTemplates = make(map[laneTemplateKey]GuardedDirWriterEnrollment)
	}
	if _, ok := s.dirLaneTemplates[key]; ok {
		return ErrConflict
	}
	if s.guardedDir == nil {
		s.guardedDir = make(map[string]GuardedDirWriterEnrollment)
	}
	for key, entry := range live {
		s.guardedDir[key] = entry
	}
	s.dirLaneTemplates[key] = tpl
	return nil
}

// dirLaneTemplatePolicyReady is used solely for template registration. Actual
// route attachment checks the measured hash, current fence and custody proof.
func (tpl GuardedDirWriterEnrollment) dirLaneTemplatePolicyReady() bool {
	if tpl.Route.PolicyPinned() {
		return true
	}
	return !tpl.RetainedOnly && tpl.GenerationContinuity != nil && tpl.Continuity != nil &&
		tpl.ContinuityPin.LeaseID == "" && tpl.ContinuityPin.EnforcementSHA256 == "" &&
		tpl.Route.Allocation.ID == "" && tpl.Route.Allocation.RequestKey == "" &&
		tpl.Route.PolicyGeneration > 0 && tpl.Route.ExclusionPolicySHA256 == ""
}

// RemoveDirLaneTemplate withdraws a detached pool's onboarding template from
// runtime planning. Already attached running lanes remain untouched so their
// original retirement and release can finish safely.
func (s *Server) RemoveDirLaneTemplate(host, pool string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.dirLaneTemplates, laneTemplateKey{host, pool})
}

func (tpl GuardedDirWriterEnrollment) matchesBirthTemplate(b admission.Tier1BirthScope) bool {
	a, scope := tpl.Route.Allocation, b.Scope
	return scope.Controller == a.Controller && scope.Host == a.Host && scope.GroupID == a.GroupID && scope.PoolID == a.GARMPoolID && scope.RepositoryID == a.RepositoryID &&
		scope.RepositoryNumericID == tpl.RepositoryNumericID && tpl.Provider.Policy.DomainID() == scope.DomainID && tpl.Provider.Policy.Digest() == scope.PolicyDigest &&
		tpl.Provider.Stock.Pool == scope.PoolID && tpl.Provider.Stock.Provider == b.Authority.ProviderName && tpl.Fence != nil &&
		tpl.Rollout.AdmittedHosts[scope.Host].OnboardingConfigSHA256 == scope.OnboardingSHA256
}

func (tpl GuardedDirWriterEnrollment) observeBirth(ctx context.Context, b admission.Tier1BirthScope) (dircommission.Observation, error) {
	if tpl.ObserveInitialCommission == nil || !tpl.matchesBirthTemplate(b) {
		return dircommission.Observation{}, ErrUnavailable
	}
	o, err := tpl.ObserveInitialCommission(ctx)
	now := time.Now()
	if err != nil || !o.Valid() || o.Scope() != b.Scope || o.ServerSPKI() != b.CommissionerSPKI || o.BootID() != b.BootID || o.ObservedAt().After(now) || now.Sub(o.ObservedAt()) > 30*time.Second {
		return dircommission.Observation{}, ErrUnavailable
	}
	return o, nil
}

type laneEnrollmentAuthority struct {
	generation uint64
	peer       string
	restored   bool
}

func (s *Server) enrollLane(ctx context.Context, act admission.Tier1ActivationRecord, tpl GuardedDirWriterEnrollment, route admission.GuardedDirRoute, authority laneEnrollmentAuthority) (GuardedDirWriterEnrollment, error) {
	a, base := route.Allocation, tpl.Route.Allocation
	if a.Controller != base.Controller || a.Host != base.Host || a.GroupID != base.GroupID || a.GARMPoolID != base.GARMPoolID || a.RepositoryID != base.RepositoryID ||
		tpl.Route.OwnerKey != route.OwnerKey || tpl.Route.StorageKey != route.StorageKey || tpl.Route.FreeFloor != route.FreeFloor ||
		tpl.Route.PolicyGeneration != route.PolicyGeneration || !route.PolicyPinned() {
		return tpl, ErrConflict
	}
	res, err := s.store.LookupDirLaneReservation(ctx, route.Allocation.RequestKey)
	if err != nil || res.Host != a.Host || res.GroupID != a.GroupID || res.Pool != a.GARMPoolID || res.Controller != a.Controller || res.RepositoryNumericID != tpl.RepositoryNumericID || !slices.Contains(tpl.AllowedWorkflowIDs, res.WorkflowDefinitionID) {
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
	provider := *tpl.Provider
	if tpl.GenerationContinuity != nil {
		pin := tpl.ContinuityPin
		if authority.restored {
			if route.ContinuityLeaseID == "" || route.ContinuityEnforcementSHA256 == "" {
				return tpl, ErrConflict
			}
			pin.LeaseID = route.ContinuityLeaseID
			pin.EnforcementSHA256 = route.ContinuityEnforcementSHA256
		} else {
			if route.ContinuityLeaseID != "" || route.ContinuityEnforcementSHA256 != "" {
				return tpl, ErrConflict
			}
			status, err := tpl.Reader.Status(ctx)
			if err != nil || status.GenerationEvidence == nil || status.GenerationEvidence.Result.Allocation != a || status.GenerationEvidence.Result.ExclusionPolicySHA256 != route.ExclusionPolicySHA256 {
				return tpl, ErrConflict
			}
			pin, err = tpl.GenerationContinuity.ForGeneration(*status.GenerationEvidence)
			if err != nil || pin.PublicKeyHex != tpl.ContinuityPin.PublicKeyHex {
				return tpl, ErrConflict
			}
			route.ContinuityLeaseID = pin.LeaseID
			route.ContinuityEnforcementSHA256 = pin.EnforcementSHA256
		}
		continuity, err := tpl.Continuity.ForPin(pin)
		if err != nil {
			return tpl, err
		}
		client, err := tpl.GenerationIntake.ForContinuity(pin)
		if err != nil {
			return tpl, err
		}
		initial, ok := provider.BrokerCommission.(*dirintake.AuthorityClient)
		if !ok {
			return tpl, ErrUnavailable
		}
		commission, err := initial.ForContinuity(pin)
		if err != nil {
			return tpl, err
		}
		tpl.ContinuityPin = pin
		tpl.Continuity = continuity
		tpl.Intake = dirintake.NewCoordinator(dirintake.CoordinatorConfig{Authority: client})
		provider.BrokerCommission = commission
	} else if route.ContinuityLeaseID != "" || route.ContinuityEnforcementSHA256 != "" {
		return tpl, ErrConflict
	}
	tpl.Route = route
	policy, err := provider.Policy.GuardedDirGeneration(route.Allocation.DomainID)
	if err != nil {
		return tpl, err
	}
	provider.Policy = policy
	tpl.Provider = &provider
	if b, pending := act.Spec.PendingBirthScope(a.GARMPoolID); pending {
		scope := b.Scope
		if authority.restored || authority.peer != b.BirthClientLeaf || route.PreviousAllocationSHA != "" || a.RequestKey != scope.RequestKey || a.DomainID != scope.DomainID || a.PolicyDigest != scope.PolicyDigest ||
			a.OwnerIncarnation != scope.OwnerIncarnation || a.OwnerScopeSHA256 != scope.OwnerScopeSHA256 || a.NativeServerKey != scope.NativeServerKey || a.BootID != b.BootID ||
			provider.Owner == nil || provider.Metadata == nil || !provider.Metadata.AuthorizesControllerPool(a.Controller, a.GARMPoolID) || res.Epoch != 1 || res.State != "reserved" || res.Generation != authority.generation || !tpl.policyPinsReady() ||
			(a.StorageLayout == nativeidentity.DirCapsuleLayout && (!tpl.RequireContinuity || !tpl.ContinuityPin.Valid() || tpl.Continuity == nil || tpl.Intake == nil)) {
			return tpl, ErrConflict
		}
		if _, err := tpl.observeBirth(ctx, b); err != nil {
			return tpl, err
		}
		ownerCfg := nativeidentity.Configuration{Endpoint: tpl.OwnerEndpoint, TLS: tpl.OwnerTLS, DomainID: scope.DomainID, PolicyDigest: scope.PolicyDigest,
			OwnerClientLeaf: scope.OwnerClientLeaf, OwnerServerLeaf: scope.OwnerServerLeaf, StorageBackend: nativeidentity.DirStorageBackend,
			ExpectedOwnerEpoch: scope.OwnerIncarnation, ExpectedOwnerScope: scope.OwnerScopeSHA256}
		descriptor, err := nativeidentity.ObserveEnrollment(ctx, ownerCfg, scope.NativeServerKey)
		if err != nil {
			return tpl, err
		}
		epoch, err := nativeidentity.ObserveOwnerEpoch(ctx, ownerCfg)
		if err != nil || !route.MatchesOwnerEpoch(epoch) {
			return tpl, ErrConflict
		}
		stock, err := tpl.ObservePool(ctx, b.Authority)
		if err != nil {
			return tpl, err
		}
		if err = tpl.Fence.WithCurrent(ctx, a, func(gateCtx context.Context) error {
			return s.store.PromoteDirBirthScope(gateCtx, authority.generation, authority.peer, route, descriptor, epoch, stock, provider.Policy)
		}); err != nil {
			return tpl, err
		}
		var current admission.Tier1WriterAuthorityState
		act, current, err = s.store.LookupTier1Activation(ctx)
		if err != nil || current.Generation != authority.generation {
			return tpl, ErrConflict
		}
	}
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
	if !s.isDirLaneProvisioner(peer) {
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
	tpl, ok := s.dirLaneTemplates[laneTemplateKey{in.Route.Allocation.Host, in.Route.Allocation.GARMPoolID}]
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
	a := in.Route.Allocation
	if err != nil || !act.Spec.AuthorizesLanePeer(a.Host, a.GARMPoolID, peer) || auth.Generation != in.Generation {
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
	templates := make(map[laneTemplateKey]GuardedDirWriterEnrollment, len(s.dirLaneTemplates))
	for h, tpl := range s.dirLaneTemplates {
		templates[h] = tpl
	}
	s.mu.Unlock()
	if len(templates) == 0 {
		return false
	}
	suspended := s.SuspendedDirPools()
	eligible := false
	groups := map[string]bool{}
	for _, b := range act.Spec.BirthScopes {
		if _, pending := act.Spec.PendingBirthScope(b.Scope.PoolID); pending {
			tpl, ok := templates[laneTemplateKey{b.Scope.Host, b.Scope.PoolID}]
			if !ok || !tpl.matchesBirthTemplate(b) || tpl.ObserveInitialCommission == nil {
				return false
			}
			groups[b.Scope.GroupID] = true
			eligible = eligible || !suspended[b.Scope.PoolID]
		}
	}
	for _, scope := range act.Spec.Scopes {
		if act.Spec.IsPoolDetached(scope.PoolID) {
			continue
		}
		tpl, ok := templates[laneTemplateKey{scope.Host, scope.PoolID}]
		if !ok || scope.StorageBackend != nativeidentity.DirStorageBackend || tpl.Route.Allocation.RepositoryID != scope.RepositoryID || tpl.Route.Allocation.GroupID != scope.GroupID || tpl.Fence == nil {
			return false
		}
		groups[scope.GroupID] = true
		eligible = eligible || !suspended[scope.PoolID]
	}
	if !eligible {
		return false
	}
	for group := range groups {
		rows, err := s.store.ReadDirLaneReservations(ctx, group)
		if err != nil {
			return false
		}
		held := status.PreparationCounts[group]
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

// ForecastRoute checks only already enrolled public scope. It never contacts
// the stock observer, reads custody keys or changes a lease.
func (s *Server) ForecastRoute(host, pool string, repo, workflow int64) bool {
	if s.SuspendedDirPools()[pool] {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.dirLaneTemplates[laneTemplateKey{host, pool}]
	return ok && !t.RetainedOnly && t.RepositoryNumericID == repo && slices.Contains(t.AllowedWorkflowIDs, workflow) &&
		t.Rollout != nil && t.Rollout.AuthorizeAdmission(host, repo, t.AllowedWorkflowIDs) == nil
}

// TeamRoutes exposes only currently approved workflow identifiers. No
// registration or activation material is copied into the delegated view.
func (s *Server) TeamRoutes() admission.TeamRoutes {
	suspended := s.SuspendedDirPools()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := admission.TeamRoutes{}
	for k, t := range s.dirLaneTemplates {
		if suspended[k.pool] || t.RetainedOnly || t.Rollout == nil || t.Rollout.AuthorizeAdmission(k.host, t.RepositoryNumericID, t.AllowedWorkflowIDs) != nil {
			continue
		}
		for _, id := range t.AllowedWorkflowIDs {
			out[k.pool] = append(out[k.pool], strconv.FormatInt(id, 10))
		}
	}
	return out
}
