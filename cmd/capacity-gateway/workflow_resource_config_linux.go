package main

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/workflowevidence"
)

func validateWorkflowEvidenceConfig(c configuration) error {
	if c.CIHealth == nil || c.CIHealth.WorkflowEvidence == nil {
		return nil
	}
	p, h := c.CIHealth.WorkflowEvidence, c.CIHealth.History
	if !c.EnableCIWorkflowResources || h == nil || !p.Valid() {
		return errCIHealthConfiguration
	}
	for _, w := range h.Workflows {
		if w.RepositoryID == p.RepositoryID && w.WorkflowID == p.WorkflowID {
			return nil
		}
	}
	return errCIHealthConfiguration
}
func configureWorkflowOwner(ctx context.Context, c configuration, override workflowResourceSource) (workflowResourceSource, error) {
	if err := validateWorkflowEvidenceConfig(c); err != nil {
		return nil, err
	}
	if c.CIHealth == nil || c.CIHealth.WorkflowEvidence == nil {
		return override, nil
	}
	if override != nil {
		return nil, errCIHealthConfiguration
	} // two independent owners cannot race publication
	p := *c.CIHealth.WorkflowEvidence
	for _, repo := range c.CIHealth.Repositories {
		if repo.GitHubID == p.RepositoryID {
			return workflowevidence.New(ctx, p, c.CIHealth.History.SourceID, repo.GarmID)
		}
	}
	return nil, errCIHealthConfiguration
}
