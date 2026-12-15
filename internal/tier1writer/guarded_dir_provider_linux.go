//go:build linux

package tier1writer

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	common "github.com/cloudbase/garm-provider-common/params"
)

// GuardedDirProviderOwner is the configuration-owned native dispatch path.
// Prepare must obtain a fresh permit from the independent exclusion enforcer
// for this exact allocation. Provider JSON cannot supply that permit.
type GuardedDirProviderOwner interface {
	Prepare(context.Context, nativeidentity.DirAllocation) (dircustody.LeaseRequest, error)
	Create(context.Context, uint64, nativeidentity.DirAllocation, admission.ExecutionPlan, string) (nativeidentity.DirIncarnation, error)
}

type GuardedDirProviderEnrollment struct {
	Policy                  nativeapi.Policy
	Metadata                *stockjit.Client
	Stock                   stockidentity.Configuration
	Owner                   GuardedDirProviderOwner
	BrokerCommission        dirintake.BrokerCommissioner
	BrokerPublicKey         ed25519.PublicKey
	RequireBrokerCommission bool
	RunnerArch              string
	RepositoryNumericID     int64
	AllowedWorkflowIDs      []int64
}

func runnerArchForMediation(explicit, execArch string) string {
	if explicit != "" {
		return explicit
	}
	switch execArch {
	case "amd64", "x64", "linux-x64":
		return "x64"
	case "arm64", "linux-arm64":
		return "arm64"
	default:
		return ""
	}
}

func (s *Server) serveGuardedDirProviderCreate(w http.ResponseWriter, r *http.Request, peer string, req GatewayCreateRequest) {
	hold := func() {
		writeError(w, http.StatusConflict, "dir_held", "guarded dir CREATE requires the commissioned owner and lifecycle dispatch")
	}
	subject, err := gatewayCreateIdentity(req.Bootstrap, req.Authority)
	if err != nil || req.OperationID != admission.Tier1GatewayCreateOperationID(subject.Authority, subject.RunnerName) {
		hold()
		return
	}
	ctx := r.Context()
	state, err := s.store.ReadGuardedDirProviderCreate(ctx, req.Generation, peer, subject)
	if err != nil {
		hold()
		return
	}
	if state != admission.GuardedDirProviderCreateAbsent {
		writeError(w, http.StatusConflict, gatewayCreateRecoveryRequired, "original dir CREATE is recorded; use exact original recovery")
		return
	}
	b := req.Bootstrap
	if b.OSType != common.Linux || !b.JitConfigEnabled || b.UserDataOptions.EnableBootDebug ||
		len(b.UserDataOptions.ExtraPackages) != 0 || len(b.SSHKeys) != 0 {
		hold()
		return
	}
	inst, seq, err := s.createGuardedDirProvider(ctx, peer, req, subject)
	switch {
	case errors.Is(err, errGuardedDirPreAdmissionRetry):
		writeError(w, http.StatusConflict, guardedDirPreAdmissionRetry, "original dir registration pending; retry the same CREATE")
		return
	case errors.Is(err, errGatewayCreateRecoveryRequired):
		writeError(w, http.StatusConflict, gatewayCreateRecoveryRequired, "original dir CREATE is recorded; use exact original recovery")
		return
	case err != nil:
		hold()
		return
	}
	writeJSON(w, http.StatusOK, GatewayCreateResponse{
		MutationReceipt: MutationReceipt{OperationID: req.OperationID, Generation: req.Generation, AuditSequence: seq},
		Instance:        inst,
	})
}

func (s *Server) createGuardedDirProvider(ctx context.Context, peer string, req GatewayCreateRequest,
	subject admission.Tier1GatewayCreateIdentity) (_ common.ProviderInstance, _ int64, failure error) {
	var none common.ProviderInstance
	var registrationPending bool
	defer func() {
		if registrationPending && failure != nil {
			failure = errGuardedDirPreAdmissionRetry
		}
	}()
	state, err := s.store.ReadBrokerGrantState(ctx)
	if err != nil || !state.Ready {
		return none, 0, ErrUnavailable
	}
	b, authority := req.Bootstrap, subject.Authority
	profile, ok := state.PoolProfiles[authority.PoolID]
	if !ok || profile.Authority != authority || profile.Execution.Flavor != b.Flavor ||
		profile.Execution.Image != b.Image || profile.Execution.Arch != string(b.OSArch) {
		return none, 0, ErrUnavailable
	}
	requestKey := nativeidentity.Fingerprint([]byte(authority.Controller + "\x00" + authority.PoolID + "\x00" + b.Name))
	original := slices.IndexFunc(state.Grants, func(g admission.BrokerGrant) bool { return g.PendingDirRequestKey == requestKey })
	for _, grant := range state.Grants {
		needsRevalidation := !grant.RedeemableAt(time.Now()) && (!grant.PendingDirCreate || grant.Superseded())
		if (original >= 0 && state.Grants[original].ID != grant.ID) || (grant.PendingDirCreate && grant.PendingDirRequestKey != requestKey) ||
			grant.Spec.Authority != authority || !grant.EvidenceBound || grant.State != "unused" ||
			(needsRevalidation && (!grant.StagedDirStorage || grant.RequestKey != "")) {
			continue
		}
		key, allocationSHA, err := s.store.ReadGuardedDirGrantLink(ctx, grant.ID)
		if err != nil {
			continue
		}
		lane := s.dirEntry(key)
		a, runtime := lane.Route.Allocation, lane.Provider
		if runtime == nil || runtime.Owner == nil || runtime.Metadata == nil || !a.Staged() || a.Digest() != allocationSHA ||
			!lane.policyPinsReady() ||
			a.Host != grant.Spec.Host || a.RepositoryID != profile.Repository || a.GARMPoolID != authority.PoolID ||
			runtime.Metadata.ConfiguredSourceIdentity() != profile.SourceIdentity ||
			s.authorizeDirLaneRollout(ctx, lane) != nil ||
			s.store.CheckGuardedDirCurrentGeneration(ctx, lane.Route) != nil ||
			(lane.Fence != nil && lane.Fence.VerifyCurrent(ctx, a) != nil) {
			continue
		}
		image, ok := runtime.Policy.ProtectedImage(authority.PoolID)
		if !ok {
			return none, 0, ErrUnavailable
		}
		source, err := runtime.Metadata.FetchProtected(ctx, authority.Controller, b, image, runtime.Stock)
		if err != nil {
			return none, 0, err
		}
		owner, err := nativeidentity.ObserveOwnerEpoch(ctx, lane.owner)
		if err != nil {
			return none, 0, err
		}

		execution := profile.Execution
		execution.Name = b.Name
		placement := admission.PlacementRequest{Key: requestKey,
			Pool: authority.PoolID, Resources: profile.Resources, Execution: execution, Hosts: []string{a.Host}, Strategy: "first_fit"}
		digest, err := CanonicalRequestDigest(RouteGatewayCreate, subject)
		if err != nil {
			return none, 0, err
		}
		env := admission.Tier1WriterEnvelope{OperationID: req.OperationID, Generation: req.Generation, Role: admission.Tier1RoleGateway,
			CallerFingerprint: peer, RequestDigest: digest}
		var (
			commissioned    bool
			commissionRcpt  dirintake.CommissionReceipt
			commissionBytes []byte
		)
		if a.StorageLayout == nativeidentity.DirCapsuleLayout && !lane.RequireContinuity {
			return none, 0, ErrUnavailable
		}
		var revalidation []admission.GuardedDirGrantRevalidation
		if needsRevalidation {
			proof, err := s.stagedGrantRevalidation(ctx, lane, authority, req.OperationID)
			if err != nil {
				return none, 0, err
			}
			revalidation = append(revalidation, proof)
		}
		if needsRevalidation || grant.PendingDirCreate {
			if err := s.store.BeginGuardedDirStockRegistration(ctx, env, placement, grant.ID, subject, lane.Route, source, owner, revalidation...); err != nil {
				return none, 0, err
			}
			registrationPending = true
		}
		if lane.RequireContinuity || runtime.RequireBrokerCommission || runtime.BrokerCommission != nil || len(runtime.BrokerPublicKey) > 0 || len(runtime.AllowedWorkflowIDs) > 0 {
			runnerArch := runnerArchForMediation(runtime.RunnerArch, profile.Execution.Arch)
			if runtime.BrokerCommission == nil || len(runtime.BrokerPublicKey) != ed25519.PublicKeySize ||
				runnerArch == "" || len(runtime.AllowedWorkflowIDs) == 0 {
				return none, 0, ErrUnavailable
			}
			if a.StorageLayout == nativeidentity.DirCapsuleLayout {
				registrar, ok := runtime.Owner.(guardedDirStockRegistrar)
				registration := nativeidentity.DirStockRegistration{AllocationSHA256: a.Digest(), RunnerName: b.Name,
					RunnerID: source.Observation().Record().RunnerID}
				if !ok || !registration.Valid() {
					return none, 0, ErrUnavailable
				}
				if !registrationPending {
					if err := s.store.BeginGuardedDirStockRegistration(ctx, env, placement, grant.ID, subject, lane.Route, source, owner); err != nil {
						return none, 0, err
					}
					registrationPending = true
				}
				if registrar.RegisterStock(ctx, registration) != nil {
					return none, 0, ErrUnavailable
				}
			}
			ownerRec := owner.Record()
			repoNumericID := lane.RepositoryNumericID
			if repoNumericID == 0 {
				repoNumericID = runtime.RepositoryNumericID
			}
			var allowedRepos []int64
			if lane.Rollout != nil {
				allowedRepos = slices.Clone(lane.Rollout.AllowedRepositoryIDs)
			}
			creq := dirintake.CommissionRequest{
				Allocation:           a,
				RunnerID:             source.Observation().Record().RunnerID,
				RunnerName:           b.Name,
				OwnerIncarnation:     ownerRec.Incarnation,
				OwnerScopeSHA256:     ownerRec.ScopeSHA256,
				WriterGeneration:     req.Generation,
				RequestKey:           a.RequestKey,
				RunnerRelease:        image.RunnerRelease,
				RunnerArch:           runnerArch,
				WorkflowLane:         protectedboot.WorkflowLaneControlledTest,
				RepositoryNumericID:  repoNumericID,
				AllowedRepositoryIDs: allowedRepos,
				AllowedWorkflowIDs:   slices.Clone(runtime.AllowedWorkflowIDs),
			}
			rcpt, err := runtime.BrokerCommission.Commission(ctx, creq)
			if err != nil || dirintake.VerifyCommissionReceipt(rcpt, runtime.BrokerPublicKey, creq) != nil {
				return none, 0, ErrUnavailable
			}
			if lane.RequireContinuity {
				binding := dirintake.BindContinuity(a, creq.RunnerID, b.Name)
				if lane.ContinuityPin.VerifyOpening(rcpt.Statement.Continuity, binding, rcpt.Statement.CommissionedAt) != nil {
					return none, 0, ErrUnavailable
				}
			}
			source, err = source.WithMediation(rcpt.Statement.Mediation)
			if err != nil {
				return none, 0, ErrUnavailable
			}
			commissionBytes, err = json.Marshal(rcpt)
			if err != nil {
				return none, 0, ErrUnavailable
			}
			commissionRcpt = rcpt
			commissioned = true
		}
		pressure := s.readPlacementPressure(ctx, req.OperationID, authority)
		request, err := runtime.Owner.Prepare(ctx, a)
		if err != nil || request.PreStart != nil {
			return none, 0, ErrUnavailable
		}
		lease, headroom, err := dirPlacementWitness(ctx, lane, request)
		if err != nil {
			return none, 0, err
		}

		plan, replay, _, err := s.store.ActiveAdmitStagedDirStockCreate(ctx, env, placement, authority, subject.StockCommandDigest, lane.Route,
			source, runtime.Policy, owner, lease, headroom, pressure...)
		if err != nil {
			return none, 0, err
		}
		registrationPending = false
		if replay {
			return none, 0, errGatewayCreateRecoveryRequired
		}
		if commissioned {
			commEnv := admission.Tier1WriterEnvelope{
				OperationID:       admission.Tier1GuardedDirCommissionOperationID(authority, b.Name),
				Generation:        req.Generation,
				Role:              admission.Tier1RoleGateway,
				CallerFingerprint: peer,
			}
			if _, _, err := s.store.RecordGuardedDirBrokerCommission(
				ctx, commEnv, lane.Route, authority,
				commissionRcpt.Statement.RunnerID, commissionRcpt.Statement.BrokerID,
				commissionRcpt.Statement.Mediation.CASHA256, commissionBytes,
			); err != nil {
				return none, 0, ErrUnavailable
			}
		}
		started, err := runtime.Owner.Create(ctx, req.Generation, a, plan, source.Payload())
		if err != nil {
			return none, 0, err
		}
		owner, err = nativeidentity.ObserveOwnerEpoch(ctx, lane.owner)
		if err != nil {
			return none, 0, err
		}
		handle, seq, err := s.store.PublishGuardedDirProviderStart(ctx, env, lane.Route, subject, started, owner)
		if err != nil {
			return none, 0, err
		}
		return common.ProviderInstance{ProviderID: handle, Name: b.Name, OSType: b.OSType, OSArch: b.OSArch, Status: common.InstanceRunning}, seq, nil
	}
	return none, 0, ErrUnavailable
}
