//go:build linux

package tier1writer

import "context"

// DirRolloutStages describes configured admission only. It cannot establish
// runtime readiness, current headroom, owner custody or physical turnover.
func (s *Server) DirRolloutStages(ctx context.Context) map[string]string {
	act, auth, err := s.store.LookupTier1Activation(ctx)
	if err != nil || auth.Status != "active" {
		return nil
	}
	out := map[string]string{}
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, tpl := range s.dirLaneTemplates {
		if act.Spec.IsPoolDetached(key.pool) || tpl.Rollout == nil || tpl.RetainedOnly {
			continue
		}
		stage := "held"
		if tpl.Rollout.AuthorizeAdmission(key.host, tpl.RepositoryNumericID, tpl.AllowedWorkflowIDs) == nil {
			stage = "full_policy"
		} else if tpl.Rollout.AuthorizeProspectiveBirth(key.host, tpl.RepositoryNumericID, tpl.AllowedWorkflowIDs) == nil {
			if _, pending := act.Spec.PendingBirthScope(key.pool); pending {
				stage = "initial_only"
			} else if _, ok := act.Spec.CommissionedBirthScope(key.pool); ok {
				stage = "successor_approval"
			}
		}
		if prior, ok := out[key.host]; ok && prior != stage {
			stage = "mixed"
		}
		out[key.host] = stage
	}
	return out
}
