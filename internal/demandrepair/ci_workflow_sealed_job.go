package demandrepair

import "context"

// ciBindSealedJobDefinition correlates claims already authenticated by the
// caller's GitHub OIDC verifier with an exact, still-current attempt read by
// this concrete Actions source. Exported projection fields are informational;
// only the reader's private seal participates in the join.
//
// This does not validate an OIDC token, reserve a replay key, verify Contents
// access, or publish evidence. A caller must retain those independent controls
// and may not treat the derived reusable locator as proof of repo ownership.
func ciBindSealedJobDefinition(ctx context.Context, source *CIHealthSource, snapshot CIAttemptDefinitionInputs, claims ciAuthenticatedWorkflowClaims, now ciArtifactTick) (ciBoundJobDefinition, error) {
	s := snapshot.workflowJobSeal
	if source == nil || s == nil || s.attempt.source != source ||
		s.attempt.run.WorkflowID <= 0 || !now.notBefore(s.observed) || !ciArtifactLease(s.attempt, now) {
		return ciBoundJobDefinition{}, ErrObservation
	}
	a := s.attempt
	r, ok := source.enrolled(ctx, a.repository.GarmID)
	if !ok || r != a.repository {
		return ciBoundJobDefinition{}, ErrObservation
	}
	out, err := ciBindJobDefinition(r, CIAttemptDefinitionInputs{
		RepositoryID:         r.GitHubID,
		RunID:                a.run.RunID,
		Attempt:              a.run.Attempt,
		ReportedWorkflowPath: s.path,
		ReferencesReported:   s.refsReported,
		ReferencedWorkflows:  s.refs,
		Jobs:                 s.jobs,
	}, claims)
	if err != nil || ctx.Err() != nil {
		return ciBoundJobDefinition{}, ErrObservation
	}
	return out, nil
}
