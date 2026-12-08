package demandrepair

import "github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"

// This opaque copy comes only from the bounded double read. Replacing any
// exported snapshot fields or populating a new snapshot cannot change its jobs.
type ciWorkflowDefinitionSeal struct {
	attempt      CIAttempt
	observed     ciArtifactTick
	path         string
	refsReported bool
	refs         []CIReferencedWorkflow
	jobs         []CIJobCheckLink
}

func (s *ciWorkflowDefinitionSeal) exactJob(key cihealth.JobKey, now ciArtifactTick) (int64, bool) {
	if s == nil || s.attempt.source == nil || !now.notBefore(s.observed) || !ciArtifactLease(s.attempt, now) {
		return 0, false
	}
	a := s.attempt
	if key.Attempt != (cihealth.AttemptKey{Source: a.source.id, RepositoryID: a.repository.GitHubID, WorkflowID: a.run.WorkflowID, RunID: a.run.RunID, Attempt: a.run.Attempt}) ||
		key.JobID <= 0 || !ciValidRunPath(s.path) {
		return 0, false
	}
	var check int64
	for _, job := range s.jobs {
		if job.JobID == key.JobID {
			if check != 0 || job.CheckRunID <= 0 {
				return 0, false
			}
			check = job.CheckRunID
		}
	}
	return check, check > 0
}
