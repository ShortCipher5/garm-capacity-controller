//go:build linux

package tier1writer

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// Runtime lane reservation RPCs (#916). Reserve atomically claims the shared
// group slot in the writer's ledger BEFORE any allocation, enrollment or
// attach; Release frees it from the verified writer release path. Both are
// refused to any caller that is not a config-pinned provisioner identity.
const (
	RouteGuardedDirLaneAuthority = "/v1/tier1/dir/lane-authority"
	RouteGuardedDirLaneStatus    = "/v1/tier1/dir/lane-status"
	RouteGuardedDirLaneReserve   = "/v1/tier1/dir/lane-reserve"
	RouteGuardedDirLaneRelease   = "/v1/tier1/dir/lane-release"
)

// ErrSuccessorAdmissionRequired is a refusal of this reserve call only.
// It never proves resource absence or authorizes dropping an older attempt.
var ErrSuccessorAdmissionRequired = errors.New("successor requires full host admission")

const successorAdmissionCode = "successor_admission_required"

type GuardedDirLaneReserveRequest struct {
	BackingBytes     uint64    `json:"backing_bytes,omitempty"`
	WaitOnly         bool      `json:"wait_only,omitempty"`
	PlanningSequence int64     `json:"planning_sequence,omitempty"`
	PlanUntil        time.Time `json:"plan_until,omitzero"`
	MutationHeader
	Reservation admission.DirLaneReservation `json:"reservation"`
}

type GuardedDirLaneReserveResponse struct {
	MutationReceipt
	Reservation admission.DirLaneReservation `json:"reservation"`
}

type GuardedDirLaneReleaseRequest struct {
	MutationHeader
	LaneID string `json:"lane_id"`
}

func (r GuardedDirLaneReserveRequest) writerGeneration() uint64 { return r.Generation }
func (r GuardedDirLaneReleaseRequest) writerGeneration() uint64 { return r.Generation }

func (s *Server) serveDirLaneReserve(w http.ResponseWriter, r *http.Request, peer string, role admission.Tier1WriterRole) {
	failed := func(code string) {
		writeError(w, http.StatusConflict, code, "lane reserve refused; retain any existing charge")
	}
	if !s.isDirLaneProvisioner(peer) {
		failed("dir_held")
		return
	}
	var in GuardedDirLaneReserveRequest
	_, err := decodeStrictJSON(w, r, &in)
	if err != nil || (in.WaitOnly && in.PlanningSequence == 0) || in.PlanningSequence < 0 || ((in.PlanningSequence == 0) != in.PlanUntil.IsZero()) || !in.Reservation.Valid() || in.Reservation.State != "" || in.Reservation.Generation != 0 || in.Reservation.Sequence != 0 {
		failed("dir_held")
		return
	}
	s.mu.Lock()
	template, ok := s.dirLaneTemplates[laneTemplateKey{in.Reservation.Host, in.Reservation.Pool}]
	s.mu.Unlock()
	if !ok || template.Route.Allocation.GroupID != in.Reservation.GroupID || template.Route.Allocation.Controller != in.Reservation.Controller || template.Rollout == nil || template.RepositoryNumericID != in.Reservation.RepositoryNumericID ||
		!slices.Contains(template.AllowedWorkflowIDs, in.Reservation.WorkflowDefinitionID) {
		failed("dir_held")
		return
	}
	prospective := template.Rollout.AdmittedHosts[in.Reservation.Host].ProspectiveBirth
	a := in.Reservation
	wf := []int64{a.WorkflowDefinitionID}
	if prospective {
		if role != admission.Tier1RoleBirth || a.RequestKey == "" ||
			template.Rollout.AuthorizeProspectiveBirth(a.Host, a.RepositoryNumericID, wf) != nil {
			failed("dir_held")
			return
		}
	} else if template.Rollout.AuthorizeAdmission(a.Host, a.RepositoryNumericID, wf) != nil {
		failed("dir_held")
		return
	}
	digest, _ := CanonicalRequestDigest(r.URL.Path, in)
	env := admission.Tier1WriterEnvelope{OperationID: in.OperationID, Generation: in.Generation,
		Role: role, CallerFingerprint: peer, RequestDigest: digest}
	env.RequireSequence = in.PlanningSequence > 0
	env.ExpectedSequence = in.PlanningSequence
	fence := admission.DirLanePlanFence{Until: in.PlanUntil, WaitOnly: in.WaitOnly, BackingBytes: in.BackingBytes}
	if role == admission.Tier1RoleBirth {
		act, current, err := s.store.LookupTier1Activation(r.Context())
		a := in.Reservation
		if err != nil || !act.Spec.AuthorizesLanePeer(a.Host, a.Pool, peer) || in.PlanningSequence == 0 {
			failed("dir_held")
			return
		}
		b, pending := act.Spec.PendingBirthScope(a.Pool)
		if prospective && a.Epoch != 1 {
			// A promoted original is not standing authorization. Distinguish a
			// clean policy wait only for the pinned peer and a new operation.
			// Errors, collisions and ambiguous replays retain the generic hold.
			scope, ok := act.Spec.CommissionedBirthScope(a.Pool)
			key := admission.DirLaneIdentity{Controller: a.Controller, GroupID: a.GroupID, Host: a.Host, Epoch: a.Epoch}
			if act.Spec.ConcurrentDirPools {
				key.Pool = a.Pool
			}
			expected := key.AllocationID()
			if in.WaitOnly {
				expected = admission.DirLaneWaitKey(expected, a.RepositoryNumericID, a.WorkflowJobID)
			}
			if !pending && ok && a.Epoch > 1 && scope.BirthClientLeaf == peer &&
				current.Status == "active" && !current.GrantsPaused && current.Generation == in.Generation &&
				key.Digest() == a.LaneID && expected == a.RequestKey && scope.Scope.Controller == a.Controller && scope.Scope.GroupID == a.GroupID &&
				scope.Scope.Host == a.Host && scope.Scope.RepositoryNumericID == a.RepositoryNumericID {
				_, committed, lookupErr := s.store.LookupActiveTier1Operation(r.Context(), env.OperationID, env.Generation, role, peer, "reserve_guarded_dir_lane", digest)
				if lookupErr == nil && !committed {
					if _, rowErr := s.store.LookupDirLaneReservation(r.Context(), a.RequestKey); errors.Is(rowErr, sql.ErrNoRows) {
						failed(successorAdmissionCode)
						return
					}
				}
			}
			failed("dir_held")
			return
		}
		if pending || act.Spec.ConcurrentDirPools || prospective {
			if !pending {
				b, _ = act.Spec.CommissionedBirthScope(a.Pool)
			}
			birthKey := b.Scope.RequestKey
			if in.WaitOnly {
				birthKey = admission.DirLaneWaitKey(birthKey, a.RepositoryNumericID, a.WorkflowJobID)
			}
			if prospective && (birthKey != a.RequestKey || b.Scope.Host != a.Host ||
				b.Scope.PoolID != a.Pool || b.Scope.Controller != a.Controller || b.Scope.GroupID != a.GroupID ||
				b.Scope.RepositoryNumericID != a.RepositoryNumericID) {
				failed("dir_held")
				return
			}
			if b.BirthClientLeaf != peer {
				failed("dir_held")
				return
			}
			_, committed, err := s.store.LookupActiveTier1Operation(r.Context(), env.OperationID, env.Generation, role, peer, "reserve_guarded_dir_lane", digest)
			// Once promoted, a prospective host can only recover the exact
			// original committed reply. New capacity needs full admission.
			if err != nil || prospective && !pending && !committed {
				failed("dir_held")
				return
			}
			if !committed {
				if s.SuspendedDirPools()[a.Pool] {
					failed("dir_held")
					return
				}
				if pending {
					fence.PendingHost, err = template.observeBirth(r.Context(), b)
					if err != nil {
						failed("dir_held")
						return
					}
					fence.PendingOwnership, err = template.ObservePool(r.Context(), b.Authority)
				}
				if err == nil {
					fence.PendingJob, err = template.ObservePendingBirthJob(r.Context(), b, a)
					if err == nil {
						fence.Lending = s.observeLenders(r.Context(), act.Spec, b.Scope.RepositoryID)
					}
				}
				if err != nil {
					failed("dir_held")
					return
				}
			}
		}
	}
	res, replay, seq, err := s.reserveApprovedDirLane(r.Context(), env, in.Reservation, fence)
	if err != nil {
		if errors.Is(err, admission.ErrDirLaneUpgradeRequired) {
			failed("legacy_lane_reconciliation_required")
			return
		}
		if errors.Is(err, admission.ErrBrokerConflict) {
			failed("lane_plan_changed")
			return
		}
		if errors.Is(err, admission.ErrDirLaneCapacityHeld) {
			failed("capacity_held")
			return
		}
		failed("dir_held")
		return
	}
	writeJSON(w, http.StatusOK, GuardedDirLaneReserveResponse{
		MutationReceipt: MutationReceipt{OperationID: in.OperationID, Generation: in.Generation, AuditSequence: seq, Replayed: replay},
		Reservation:     res,
	})
}

func (s *Server) serveDirLaneRelease(w http.ResponseWriter, r *http.Request, peer string, role admission.Tier1WriterRole) {
	failed := func() {
		writeError(w, http.StatusConflict, "dir_held", "lane release refused; retain any existing charge")
	}
	if !s.isDirLaneProvisioner(peer) {
		failed()
		return
	}
	var in GuardedDirLaneReleaseRequest
	_, err := decodeStrictJSON(w, r, &in)
	if err != nil || !isHexLen(in.LaneID, 32) {
		failed()
		return
	}
	digest, _ := CanonicalRequestDigest(r.URL.Path, in)
	env := admission.Tier1WriterEnvelope{OperationID: in.OperationID, Generation: in.Generation,
		Role: role, CallerFingerprint: peer, RequestDigest: digest}
	replay, seq, err := s.store.ReleaseDirLane(r.Context(), env, in.LaneID)
	if err != nil {
		failed()
		return
	}
	writeJSON(w, http.StatusOK, MutationReceipt{OperationID: in.OperationID, Generation: in.Generation, Replayed: replay, AuditSequence: seq})
}

// ReserveDirLane claims the shared group slot for one lane before any
// staging effect runs. Retrying with the same deterministic operation id
// replays the original reservation, so a lost acknowledgement never strands
// or duplicates the claim.
func (c *Client) ReserveDirLane(ctx context.Context, request GuardedDirLaneReserveRequest) (GuardedDirLaneReserveResponse, error) {
	var out GuardedDirLaneReserveResponse
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirLaneReserve, request, &out)
	return out, err
}

// ReleaseDirLane frees the slot from the verified writer release path. It is
// idempotent for the owning lane and refuses to free transferred charges.
func (c *Client) ReleaseDirLane(ctx context.Context, request GuardedDirLaneReleaseRequest) (MutationReceipt, error) {
	var out MutationReceipt
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirLaneRelease, request, &out)
	return out, err
}

// DirLaneAuthority exposes only the active writer identity and provisioning
// gate. A pause still permits publication of an exact prior release.
type DirLaneAuthority struct {
	Generation   uint64 `json:"generation"`
	ControllerID string `json:"controller_id"`
	LineageID    string `json:"lineage_id"`
	Provisioning bool   `json:"provisioning"`
}

func hasActiveLaneScope(spec admission.Tier1ActivationSpec, role admission.Tier1WriterRole, peer string) bool {
	if role == admission.Tier1RoleBirth {
		return slices.ContainsFunc(spec.BirthScopes, func(b admission.Tier1BirthScope) bool {
			return b.BirthClientLeaf == peer && !spec.IsPoolDetached(b.Scope.PoolID)
		})
	}
	return role == admission.Tier1RoleOwner && !spec.ConcurrentDirPools && slices.ContainsFunc(spec.Scopes, func(sc admission.Tier1ScopePin) bool {
		return spec.GuardsDirPool(sc.PoolID) && spec.AuthorizesLanePeer(sc.Host, sc.PoolID, peer)
	})
}

func (c *Client) ReadDirLaneAuthority(ctx context.Context) (DirLaneAuthority, error) {
	var out DirLaneAuthority
	if err := c.doJSON(ctx, http.MethodGet, RouteGuardedDirLaneAuthority, nil, &out); err != nil {
		return DirLaneAuthority{}, err
	}
	if out.Generation == 0 || !c.matchesGeneration(out.Generation) || out.ControllerID == "" ||
		out.LineageID == "" || c.lineage != "" && out.LineageID != c.lineage {
		return DirLaneAuthority{}, ErrConflict
	}
	return out, nil
}

type GuardedDirLaneStatusRequest struct {
	Generation uint64 `json:"generation"`
	RequestKey string `json:"request_key"`
}

func (r GuardedDirLaneStatusRequest) writerGeneration() uint64 { return r.Generation }
func (c *Client) ReadDirLaneStatus(ctx context.Context, request GuardedDirLaneStatusRequest) (admission.DirLaneReservation, error) {
	var out admission.DirLaneReservation
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirLaneStatus, request, &out)
	return out, err
}
func (s *Server) serveDirLaneStatus(w http.ResponseWriter, r *http.Request, peer string) {
	var in GuardedDirLaneStatusRequest
	pinned := s.isDirLaneProvisioner(peer)
	if _, err := decodeStrictJSON(w, r, &in); err != nil || !pinned || !isHexLen(in.RequestKey, 32) {
		writeError(w, http.StatusForbidden, "role_forbidden", "enrolled lane owner required")
		return
	}
	act, auth, err := s.store.LookupTier1Activation(r.Context())
	if err == nil && auth.Generation == in.Generation {
		row, err := s.store.LookupDirLaneReservation(r.Context(), in.RequestKey)
		if err == nil && act.Spec.AuthorizesLanePeer(row.Host, row.Pool, peer) {
			writeJSON(w, http.StatusOK, row)
			return
		}
	}
	writeError(w, http.StatusConflict, "dir_held", "exact lane unavailable")
}

// SetDirLaneSuspended fences new work at the next admission boundary without
// replacing readers needed for receipt recovery, attach and retirement.
func (s *Server) SetDirLaneSuspended(pool string, suspended bool) {
	s.laneApproval.Lock()
	defer s.laneApproval.Unlock()
	if !suspended {
		delete(s.suspendedDirPools, pool)
		return
	}
	if s.suspendedDirPools == nil {
		s.suspendedDirPools = map[string]bool{}
	}
	s.suspendedDirPools[pool] = true
}

func (s *Server) SuspendedDirPools() map[string]bool {
	s.laneApproval.RLock()
	defer s.laneApproval.RUnlock()
	return maps.Clone(s.suspendedDirPools)
}

func (s *Server) reserveApprovedDirLane(ctx context.Context, env admission.Tier1WriterEnvelope, r admission.DirLaneReservation, fence admission.DirLanePlanFence) (admission.DirLaneReservation, bool, int64, error) {
	// Serialize only the durable decision with reload. No external observation
	// runs under this lock. Exact committed operations can still replay.
	s.laneApproval.RLock()
	defer s.laneApproval.RUnlock()
	if s.suspendedDirPools[r.Pool] {
		_, committed, err := s.store.LookupActiveTier1Operation(ctx, env.OperationID, env.Generation, env.Role, env.CallerFingerprint, "reserve_guarded_dir_lane", env.RequestDigest)
		if err != nil || !committed {
			return admission.DirLaneReservation{}, false, 0, admission.ErrDenied
		}
	}
	return s.store.ReserveDirLane(ctx, env, r, fence)
}
