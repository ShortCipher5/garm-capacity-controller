package demandrepair

import "strings"

// ciAuthenticatedWorkflowClaims is the projection supplied only after a
// trusted verifier has validated GitHub's signature, issuer, audience, time
// window, and enrollment policy. It is not an ingress or token parser.
type ciAuthenticatedWorkflowClaims struct {
	repositoryID, runID, attempt, checkRunID int64
	workflowRef, workflowSHA                 string
	jobWorkflowRef, jobWorkflowSHA           string
}

type ciWorkflowLocator struct {
	repository, path, commit string
}

type ciBoundJobDefinition struct {
	jobID, checkRunID int64
	caller            ciWorkflowLocator
	reusable          *ciWorkflowLocator
}

// ciBindJobDefinition is a pure join. Inputs must come from the live exact
// attempt reader and the trusted claims verifier, not a caller's JSON.
// It never treats a REST head SHA, an execution checkout, a branch name or a
// job display name as the workflow's immutable revision.
func ciBindJobDefinition(r CIRepository, d CIAttemptDefinitionInputs, c ciAuthenticatedWorkflowClaims) (ciBoundJobDefinition, error) {
	var out ciBoundJobDefinition
	if d.RepositoryID <= 0 || d.RepositoryID != r.GitHubID || c.repositoryID != d.RepositoryID ||
		d.RunID <= 0 || c.runID != d.RunID || d.Attempt <= 0 || c.attempt != d.Attempt || c.checkRunID <= 0 {
		return out, ErrObservation
	}
	for _, job := range d.Jobs {
		if job.CheckRunID == c.checkRunID {
			if out.jobID != 0 || job.JobID <= 0 {
				return ciBoundJobDefinition{}, ErrObservation
			}
			out.jobID, out.checkRunID = job.JobID, job.CheckRunID
		}
	}
	if out.jobID == 0 || !ciValidRunPath(d.ReportedWorkflowPath) {
		return ciBoundJobDefinition{}, ErrObservation
	}
	caller, _, ok := ciParseWorkflowLocator(c.workflowRef, c.workflowSHA)
	reportedPath, _, _ := strings.Cut(d.ReportedWorkflowPath, "@")
	if !ok || !strings.EqualFold(caller.repository, r.Owner+"/"+r.Name) || caller.path != reportedPath {
		return ciBoundJobDefinition{}, ErrObservation
	}
	out.caller = caller
	// A partial reusable claim never silently falls back to the caller.
	if c.jobWorkflowRef == "" && c.jobWorkflowSHA == "" {
		return out, nil
	}
	called, selector, ok := ciParseWorkflowLocator(c.jobWorkflowRef, c.jobWorkflowSHA)
	if !ok || !d.ReferencesReported {
		return ciBoundJobDefinition{}, ErrObservation
	}
	n := 0
	for _, ref := range d.ReferencedWorkflows {
		loc, refSelector, ok := ciParseWorkflowLocator(ref.Path, ref.SHA)
		if ok && loc.commit == called.commit && loc.path == called.path &&
			strings.EqualFold(loc.repository, called.repository) &&
			(selector == refSelector || selector == ref.Ref) {
			n++
		}
	}
	if n != 1 {
		return ciBoundJobDefinition{}, ErrObservation
	}
	out.reusable = &called
	return out, nil
}

func ciParseWorkflowLocator(ref, sha string) (ciWorkflowLocator, string, bool) {
	if !ciValidReference(CIReferencedWorkflow{Path: ref, SHA: sha}) {
		return ciWorkflowLocator{}, "", false
	}
	file, selector, _ := strings.Cut(ref, "@")
	p := strings.SplitN(file, "/", 3)
	return ciWorkflowLocator{p[0] + "/" + p[1], p[2], sha}, selector, true
}
