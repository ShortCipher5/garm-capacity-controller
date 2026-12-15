//go:build linux

package tier1writer

import "time"

// Add another job for the same pool after the original has reserved it.
// History delivery can be late even when this job has an older creation time.
func (x *UnattendedFixture) QueueLateCompetitor(repo int, job int64) {
	h := x.Hosts[repo]
	labels := []string{"self-hosted", "linux", "x64", []string{"repo-a", "repo-b"}[repo]}
	at := time.Now().UTC().Add(-2 * time.Minute)
	x.history.publishQueued(fixtureJobParams{RepositoryGarmID: h.Spec.RepositoryID, GitHubID: h.Numeric, WorkflowID: h.Workflow, RunID: job + 100, Attempt: 2, JobID: job}, labels, at)
	rows := append([]map[string]any{{"workflow_job_id": job, "repo_id": h.Spec.RepositoryID, "status": "queued", "labels": labels, "created_at": at}}, (*x.f.laneJobs.Load())...)
	x.f.laneJobs.Store(&rows)
}
