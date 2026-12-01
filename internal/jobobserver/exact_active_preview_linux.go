//go:build linux

package jobobserver

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

// withExactActivePreview is an uncalled disposable qualification hook. The
// caller-supplied job ID is a discovery locator, not proof. The callback runs
// only for the short-lived original exact-member witness and may perform its
// own transactional admission. This does not alter Cycle, add an active
// recorder, authorize retirement, or fall back to legacy direct observations.
func (s *Service) withExactActivePreview(ctx context.Context, permit string, jobID int64, use func(context.Context, *demandrepair.CIHealthSource, demandrepair.ExactActiveJob) error) error {
	if s == nil || s.store == nil || s.github == nil || s.exactGitHub == nil || ctx == nil || ctx.Err() != nil ||
		s.store.RuntimeLineageBound() || permit == "" || jobID <= 0 || use == nil || s.lookback < time.Minute || s.lookback > 31*24*time.Hour {
		return ErrConfiguration
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	b, err := s.store.LookupNativeRunnerBinding(ctx, permit)
	if err != nil || b.PermitID != permit || b.Runner.RunnerID <= 0 || b.Runner.Name == "" {
		return ErrConfiguration
	}
	repo, known := s.repos[b.Instance.Repository]
	owner, owned := s.owners[b.DomainID]
	if !known || !owned || owner.Policy.Digest() != b.PolicyDigest ||
		b.Runner.GitHubURL != "https://"+repo.Host+"/"+repo.Owner+"/"+repo.Name {
		return ErrConfiguration
	}
	history, err := s.store.NativeJobHistory(ctx, permit)
	if err != nil || !previewActiveHistoryCompatible(history, jobID) {
		return ErrConfiguration
	}
	now := time.Now().UTC()
	jobs, err := s.github.Read(ctx, repo, now.Add(-s.lookback), now)
	if err != nil || !previewActiveCandidate(jobs, jobID) {
		return ErrConfiguration
	}
	witness, err := s.exactGitHub.ResolveExactRunnerActive(ctx, repo.GarmID, jobID, b.Runner.RunnerID, b.Runner.Name)
	if err != nil || ctx.Err() != nil {
		return ErrConfiguration
	}
	// Discovery and a positive read can race terminal ledger recording. Do
	// not offer a witness after that transition. The sink must still enforce
	// its transactional terminal fence to close the final check/use race.
	history, err = s.store.NativeJobHistory(ctx, permit)
	if err != nil || !previewActiveHistoryCompatible(history, jobID) {
		return ErrConfiguration
	}
	obs, ok := witness.Observation(s.exactGitHub)
	if !ok || ctx.Err() != nil {
		return ErrConfiguration
	}
	facts := obs.Record()
	if facts.Status != "in_progress" || facts.ExactJob == nil || facts.JobID != jobID ||
		facts.RunnerID != b.Runner.RunnerID || facts.RunnerName != b.Runner.Name ||
		facts.CompletedAt != nil || facts.Conclusion != "" {
		return ErrConfiguration
	}
	return use(ctx, s.exactGitHub, witness)
}

func previewActiveCandidate(jobs []demandrepair.Job, id int64) bool {
	found := false
	for _, j := range jobs {
		if j.ID != id {
			continue
		}
		if found || j.Status != "in_progress" {
			return false
		}
		found = true
	}
	return found
}

func previewActiveHistoryCompatible(history []admission.NativeJobRecord, id int64) bool {
	if len(history) > 1 {
		return false
	}
	for _, stored := range history {
		r := stored.Observation
		if r.Status != "in_progress" || r.JobID != id || r.CompletedAt != nil || r.Conclusion != "" {
			return false
		}
	}
	return true
}
