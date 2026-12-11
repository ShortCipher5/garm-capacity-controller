//go:build linux

package tier1writer

import (
	"context"
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// Runtime lane reservation RPCs (#916). Reserve atomically claims the shared
// group slot in the writer's ledger BEFORE any allocation, enrollment or
// attach; Release frees it from the verified writer release path. Both are
// refused to any caller that is not a config-pinned provisioner identity.
const (
	RouteGuardedDirLaneReserve = "/v1/tier1/dir/lane-reserve"
	RouteGuardedDirLaneRelease = "/v1/tier1/dir/lane-release"
)

type GuardedDirLaneReserveRequest struct {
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

func (s *Server) serveDirLaneReserve(w http.ResponseWriter, r *http.Request, peer string) {
	failed := func(code string) {
		writeError(w, http.StatusConflict, code, "lane reserve refused; retain any existing charge")
	}
	if _, ok := s.dirLaneProvisioners[peer]; !ok {
		failed("dir_held")
		return
	}
	var in GuardedDirLaneReserveRequest
	raw, err := decodeStrictJSON(w, r, &in)
	if err != nil || !in.Reservation.Valid() {
		failed("dir_held")
		return
	}
	digest, _ := CanonicalRequestDigest(r.URL.Path, raw)
	env := admission.Tier1WriterEnvelope{OperationID: in.OperationID, Generation: in.Generation,
		Role: admission.Tier1RoleOwner, CallerFingerprint: peer, RequestDigest: digest}
	res, _, seq, err := s.store.ReserveDirLane(r.Context(), env, in.Reservation)
	if err != nil {
		if err == admission.ErrDirLaneCapacityHeld {
			failed("capacity_held")
			return
		}
		failed("dir_held")
		return
	}
	writeJSON(w, http.StatusOK, GuardedDirLaneReserveResponse{
		MutationReceipt: MutationReceipt{OperationID: in.OperationID, Generation: in.Generation, AuditSequence: seq},
		Reservation:     res,
	})
}

func (s *Server) serveDirLaneRelease(w http.ResponseWriter, r *http.Request, peer string) {
	failed := func() {
		writeError(w, http.StatusConflict, "dir_held", "lane release refused; retain any existing charge")
	}
	if _, ok := s.dirLaneProvisioners[peer]; !ok {
		failed()
		return
	}
	var in GuardedDirLaneReleaseRequest
	raw, err := decodeStrictJSON(w, r, &in)
	if err != nil || !isHexLen(in.LaneID, 64) {
		failed()
		return
	}
	digest, _ := CanonicalRequestDigest(r.URL.Path, raw)
	env := admission.Tier1WriterEnvelope{OperationID: in.OperationID, Generation: in.Generation,
		Role: admission.Tier1RoleOwner, CallerFingerprint: peer, RequestDigest: digest}
	if _, _, err := s.store.ReleaseDirLane(r.Context(), env, in.LaneID); err != nil {
		failed()
		return
	}
	writeJSON(w, http.StatusOK, MutationReceipt{OperationID: in.OperationID, Generation: in.Generation})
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
