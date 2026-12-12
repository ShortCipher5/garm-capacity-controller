//go:build linux

package tier1writer

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

const routePreparationEligibility = "/v1/tier1/dir/preparation/eligibility"

type preparationEligibility struct {
	Generation uint64 `json:"generation"`
	Pool       string `json:"pool"`
	Job        int64  `json:"job"`
}

func (q preparationEligibility) writerGeneration() uint64 { return q.Generation }

type preparationEligibilityResult struct {
	Match *bool `json:"match"`
}

// ReadDirPreparationEligibility distinguishes a positively excluded workflow
// from absent or uncertain evidence. Neither outcome authorizes provisioning.
func (c *Client) ReadDirPreparationEligibility(ctx context.Context, generation uint64, pool string, job int64) (bool, error) {
	var out preparationEligibilityResult
	if err := c.doJSON(ctx, http.MethodPost, routePreparationEligibility, preparationEligibility{generation, pool, job}, &out); err != nil {
		return false, err
	}
	if out.Match == nil {
		return false, ErrConflict
	}
	return *out.Match, nil
}

func (s *Server) servePreparationEligibility(w http.ResponseWriter, r *http.Request, role admission.Tier1WriterRole, act admission.Tier1ActivationRecord, auth admission.Tier1WriterAuthorityState) {
	if r.Method != http.MethodPost || role != admission.Tier1RoleAllocator {
		writeError(w, http.StatusForbidden, "role_forbidden", "allocator required")
		return
	}
	hold := func() { writeError(w, http.StatusConflict, "dir_held", "workflow eligibility unavailable") }
	var q preparationEligibility
	if _, err := decodeStrictJSON(w, r, &q); err != nil || q.Generation != auth.Generation || auth.Status != "active" || q.Job <= 0 || !act.Spec.ConcurrentDirPools || len(act.Spec.DirPreparationKeys) == 0 {
		hold()
		return
	}
	b, ok := act.Spec.CommissionedBirthScope(q.Pool)
	if !ok || act.Spec.IsPoolDetached(q.Pool) || s.SuspendedDirPools()[q.Pool] {
		hold()
		return
	}
	sc := b.Scope
	s.mu.Lock()
	tpl, ok := s.dirLaneTemplates[laneTemplateKey{sc.Host, q.Pool}]
	s.mu.Unlock()
	if !ok || tpl.QueuedWorkflowDefinitionID == nil || tpl.RepositoryNumericID != sc.RepositoryNumericID || tpl.Rollout == nil ||
		tpl.Rollout.AuthorizeAdmission(sc.Host, sc.RepositoryNumericID, tpl.AllowedWorkflowIDs) != nil {
		hold()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	queue, err := observeLaneQueue(ctx, tpl, b.Authority)
	if err != nil || queue.SourceIdentity() != b.SourceIdentity || !slices.ContainsFunc(queue.Jobs, func(j garmapi.QueuedJob) bool {
		return !j.Locked && j.RepositoryID == sc.RepositoryID && j.WorkflowJobID == q.Job && slices.Contains(j.CandidatePoolIDs, q.Pool)
	}) {
		hold()
		return
	}
	workflow, err := tpl.QueuedWorkflowDefinitionID(ctx, sc.RepositoryID, q.Job, sc.RepositoryNumericID)
	if err != nil || workflow <= 0 || ctx.Err() != nil || !time.Now().Before(queue.StartedAt.Add(15*time.Second)) {
		hold()
		return
	}
	match := slices.Contains(tpl.AllowedWorkflowIDs, workflow)
	writeJSON(w, http.StatusOK, preparationEligibilityResult{Match: &match})
}
