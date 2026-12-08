package demandrepair

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// The pinned Worker receives Check Run IDs as NumberContextData (binary64).
// Do not claim that an integer beyond the safe range was preserved by that
// context. Repository/run/runner/Actions job IDs remain full int64 values.
const maxWorkerCheckRunID = 1<<53 - 1

type ActiveRunnerCheckRunQuery struct {
	Attempt    cihealth.AttemptKey
	CheckRunID int64
	RunnerID   int64
	RunnerName string
}

// ReadActiveRunnerAssignmentForCheckRun resolves the Check Run carried by an
// already trusted original Worker message to the separate numeric Actions job.
// The controller must independently obtain the check ID from protected launch
// custody BEFORE workflow code, and the expected runner from original
// enrollment. A step environment, caller string, same-name runner, dispatch
// GUID, or job context read after execution is not that authority. This
// method performs only GitHub identity corroboration; no clock or phase proof.
func (s *CIHealthSource) ReadActiveRunnerAssignmentForCheckRun(ctx context.Context, repoID string,
	want ActiveRunnerCheckRunQuery) (ActiveRunnerAssignment, error) {
	var none ActiveRunnerAssignment
	if s == nil || !activeAssignmentLive(ctx) || want.CheckRunID <= 0 || want.CheckRunID > maxWorkerCheckRunID ||
		want.RunnerID <= 0 || want.RunnerName == "" || len(want.RunnerName) > 128 || ciLabel(want.RunnerName, false) != want.RunnerName {
		return none, ErrObservation
	}
	repo, ok := s.enrolled(ctx, repoID)
	k := want.Attempt
	if !ok || k.Source != s.SourceID() || k.RepositoryID != repo.GitHubID || k.WorkflowID <= 0 || k.RunID <= 0 || k.Attempt <= 0 {
		return none, ErrObservation
	}
	lookup, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// The child timeout may have snapshotted an older caller Deadline.
	// Re-sample both before token resolution and immediately before Do;
	// waiting for a context timer is not sufficient for this proof.
	live := func() bool { return activeAssignmentLive(ctx) && activeAssignmentLive(lookup) }
	a, err := s.readCIAttemptBeforeSource(lookup, repoID, k.RunID, k.Attempt, live)
	if err != nil || !live() || a.RepositoryID() != k.RepositoryID ||
		a.run.WorkflowID != k.WorkflowID || a.run.Status != "in_progress" {
		return none, ErrObservation
	}
	member, receipt, present, err := s.findMatchingAttemptJobMember(lookup, a, true, func(w ciJobWire) (bool, bool) {
		// A missing/malformed link in another row cannot establish that the
		// pinned Check Run uniquely names one job in this validated scan.
		id, ok := exactJobCheckRunID(w.checkRunURL, s.client.base, repo.Repository)
		return id == want.CheckRunID, ok
	}, live)
	observed, current := receipt.Evidence(a)
	if err != nil || !present || !current || !live() || member.Status != "in_progress" ||
		member.RunnerID != want.RunnerID || member.RunnerName != want.RunnerName ||
		observed.JobID != member.ID || observed.StartedAt.IsZero() || !observed.EndedAt.IsZero() {
		return none, ErrObservation
	}
	direct, err := s.client.observeExactJobForCheckRun(lookup, repo.Repository, member.ID, true, want.CheckRunID, live)
	if err != nil || !direct.Valid() || !live() {
		return none, ErrObservation
	}
	d := direct.Record()
	if d.Repository != repo.Repository || d.Status != "in_progress" || d.RunnerID != want.RunnerID || d.RunnerName != want.RunnerName ||
		d.JobID != member.ID || d.RunID != k.RunID || (d.RunAttempt != 0 && d.RunAttempt != k.Attempt) ||
		d.CompletedAt != nil || !d.StartedAt.Equal(observed.StartedAt) || d.ObservedAt.Before(observed.ObservedAt) {
		return none, ErrObservation
	}
	// Use the original page receipt's older expiry, never the direct read
	// timestamp to extend it. Cancellation and source checks remain live.
	result, err := s.sealActiveRunnerAssignment(ctx, repoID, a, receipt, want.CheckRunID)
	if err != nil || !live() {
		return none, ErrObservation
	}
	return result, nil
}

// FactsForCheckRun refuses a plain numeric-job receipt that was not joined to
// the exact pinned Check Run. This still proves no installed Worker custody.
func (r ActiveRunnerAssignment) FactsForCheckRun(source *CIHealthSource, repository string, checkRunID int64) (CIRunnerAssignmentFacts, bool) {
	if checkRunID <= 0 || r.checkRunID != checkRunID {
		return CIRunnerAssignmentFacts{}, false
	}
	return r.Facts(source, repository)
}

func exactJobCheckRunID(raw json.RawMessage, base string, repo Repository) (int64, bool) {
	if len(raw) == 0 || len(raw) > 1024 {
		return 0, false
	}
	var link string
	if json.Unmarshal(raw, &link) != nil {
		return 0, false
	}
	part, ok := strings.CutPrefix(link, base+"/repos/"+repo.Owner+"/"+repo.Name+"/check-runs/")
	if !ok {
		return 0, false
	}
	id, err := strconv.ParseInt(part, 10, 64)
	// Treat the link only as an exact data field. Never dereference it or
	// guess that its ID is the Actions job ID.
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != part {
		return 0, false
	}
	return id, true
}
