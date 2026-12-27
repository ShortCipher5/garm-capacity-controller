package tier1writer

import (
	"context"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

const (
	RouteReadPreparation   = "/v1/tier1/dir/preparation/read"
	RouteReportPreparation = "/v1/tier1/dir/preparation/report"
	RoutePlanPreparation   = "/v1/tier1/dir/preparation/plan"
)

type preparationQuery struct {
	Pool string `json:"pool"`
}
type preparationPlan struct {
	Generation uint64    `json:"generation"`
	Sequence   int64     `json:"sequence"`
	Pool       string    `json:"pool"`
	WithdrawID string    `json:"withdraw_id,omitempty"`
	Until      time.Time `json:"until"`
}

func (p preparationPlan) writerGeneration() uint64 { return p.Generation }
func (c *Client) ReadDirPreparation(ctx context.Context, pool string) (admission.DirPreparation, error) {
	var out admission.DirPreparation
	err := c.doJSON(ctx, http.MethodPost, RouteReadPreparation, preparationQuery{pool}, &out)
	if err == nil && out.ID != "" && (out.Pool != pool || !c.matchesGeneration(out.Generation) || c.lineage != "" && out.LineageID != c.lineage) {
		return admission.DirPreparation{}, ErrConflict
	}
	return out, err
}
func (c *Client) ReportDirPreparation(ctx context.Context, receipt admission.DirPreparationReceipt) error {
	if !c.matchesGeneration(receipt.Row.Generation) {
		return ErrConflict
	}
	return c.doJSON(ctx, http.MethodPost, RouteReportPreparation, receipt, &struct{}{})
}
func (c *Client) PlanDirPreparation(ctx context.Context, generation uint64, sequence int64, pool, withdrawID string, until time.Time) error {
	return c.doJSON(ctx, http.MethodPost, RoutePlanPreparation, preparationPlan{generation, sequence, pool, withdrawID, until}, &struct{}{})
}

func (s *Server) servePreparation(w http.ResponseWriter, r *http.Request, role admission.Tier1WriterRole, peer string, act admission.Tier1ActivationRecord) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method_not_allowed", "POST required")
		return
	}
	ctx := r.Context()
	fail := func() { writeError(w, 409, "dir_held", "preparation refused, retain existing charges") }
	if r.URL.Path == RoutePlanPreparation {
		var in preparationPlan
		if _, err := decodeStrictJSON(w, r, &in); err != nil || role != admission.Tier1RoleAllocator || !act.Spec.CanPrepareDirPool(in.Pool) {
			fail()
			return
		}
		b, _ := act.Spec.CommissionedBirthScope(in.Pool)
		fence := admission.DirLanePlanFence{Until: in.Until}
		if in.WithdrawID == "" {
			if s.SuspendedDirPools()[in.Pool] {
				fail()
				return
			}
			s.mu.Lock()
			tpl, ok := s.dirLaneTemplates[laneTemplateKey{b.Scope.Host, in.Pool}]
			s.mu.Unlock()
			if !ok || tpl.ObservePool == nil || tpl.Rollout == nil || tpl.Rollout.AuthorizeAdmission(b.Scope.Host, b.Scope.RepositoryNumericID, tpl.AllowedWorkflowIDs) != nil {
				fail()
				return
			}
			var err error
			if _, pending := act.Spec.PendingBirthScope(in.Pool); pending {
				fence.PendingHost, err = tpl.observeBirth(ctx, b)
				if err != nil {
					fail()
					return
				}
			}
			fence.PreparationWorkflows = tpl.AllowedWorkflowIDs
			fence.PendingOwnership, err = tpl.ObservePool(ctx, b.Authority)
			if err != nil {
				fail()
				return
			}
		}
		digest, err := CanonicalRequestDigest(r.URL.Path, in)
		env := admission.Tier1WriterEnvelope{OperationID: digest, RequestDigest: digest, Generation: in.Generation, Role: role, CallerFingerprint: peer, RequireSequence: true, ExpectedSequence: in.Sequence}
		if err != nil {
			fail()
			return
		}
		s.laneApproval.RLock()
		if in.WithdrawID == "" && s.suspendedDirPools[in.Pool] {
			err = admission.ErrDenied
		} else {
			err = s.store.PlanDirPreparation(ctx, env, in.Pool, in.WithdrawID, fence)
		}
		s.laneApproval.RUnlock()
		if err != nil {
			fail()
			return
		}
	} else {
		if role != admission.Tier1RoleBirth || !s.isDirLaneProvisioner(peer) {
			fail()
			return
		}
		if r.URL.Path == RouteReadPreparation {
			var q preparationQuery
			if _, err := decodeStrictJSON(w, r, &q); err != nil {
				fail()
				return
			}
			out, err := s.store.ReadDirPreparation(ctx, peer, q.Pool)
			// The host re-reads before formatting. A suspended template
			// may still confirm cancellation or withdrawal of its charge.
			if err != nil || out.State == "preparing" && s.SuspendedDirPools()[q.Pool] {
				fail()
				return
			}
			writeJSON(w, 200, out)
			return
		}
		var receipt admission.DirPreparationReceipt
		if _, err := decodeStrictJSON(w, r, &receipt); err != nil || s.store.ReportDirPreparation(ctx, peer, receipt) != nil {
			fail()
			return
		}
	}
	writeJSON(w, 200, struct{}{})
}
