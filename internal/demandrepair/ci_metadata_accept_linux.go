package demandrepair

import (
	"context"
	"strings"
	"sync"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// An authority covers one reviewed workflow. The owning service synchronizes all
// reconfiguration through this guard, not by mutating a previous source/pin map.
// No automatic enrollment or runtime wiring is provided here.
type ciMetadataEnrollmentConfig struct {
	SourceID   string
	WorkflowID int64
	OIDC       ciOIDCEnrollment
	Files      []ciWorkflowFilePin
}
type ciMetadataEnrollmentScope struct {
	sourceID   string
	workflowID int64
	oidc       ciOIDCEnrollment
	files      map[ciWorkflowLocator]CIRepository
}
type ciMetadataEnrollment struct {
	mu    sync.RWMutex
	scope *ciMetadataEnrollmentScope
}

func ciMetadataLocatorKey(loc ciWorkflowLocator) ciWorkflowLocator {
	loc.repository = strings.ToLower(loc.repository)
	return loc
}

// replace installs a reviewed immutable copy. Revoke explicitly to remove an
// enrollment. A bad replacement does not silently alter the accepted scope.
func (a *ciMetadataEnrollment) replace(cfg ciMetadataEnrollmentConfig) error {
	if a == nil || !ciReceiptDigest(cfg.SourceID) || cfg.WorkflowID <= 0 || cfg.OIDC.OwnerID <= 0 || cfg.OIDC.Repo.GitHubID <= 0 ||
		cfg.OIDC.Repo.Host != "github.com" || cfg.OIDC.Repo.GarmID == "" ||
		!ciOIDCText(cfg.OIDC.Audience, 512) || !ciOIDCText(cfg.OIDC.Subject, 1024) || len(cfg.Files) == 0 || len(cfg.Files) > 256 {
		return ErrObservation
	}
	files := make(map[ciWorkflowLocator]CIRepository, len(cfg.Files))
	names := make(map[string]CIRepository)
	ids := make(map[int64]CIRepository)
	garm := make(map[string]CIRepository)
	callerPresent := false
	for _, pin := range cfg.Files {
		repo := pin.Repository
		if repo.Host != "github.com" || repo.GarmID == "" || repo.GitHubID <= 0 || !segment.MatchString(repo.Owner) || !segment.MatchString(repo.Name) {
			return ErrObservation
		}
		loc := ciMetadataLocatorKey(ciWorkflowLocator{repo.Owner + "/" + repo.Name, pin.Path, pin.Commit})
		if !ciValidReference(CIReferencedWorkflow{Path: loc.repository + "/" + pin.Path + "@" + pin.Commit, SHA: pin.Commit}) {
			return ErrObservation
		}
		if _, exists := files[loc]; exists {
			return ErrObservation
		}
		if prev, ok := names[loc.repository]; ok && prev != repo {
			return ErrObservation
		}
		if prev, ok := ids[repo.GitHubID]; ok && prev != repo {
			return ErrObservation
		}
		if prev, ok := garm[repo.GarmID]; ok && prev != repo {
			return ErrObservation
		}
		names[loc.repository] = repo
		ids[repo.GitHubID] = repo
		garm[repo.GarmID] = repo
		if repo == cfg.OIDC.Repo {
			callerPresent = true
		}
		files[loc] = repo
	}
	if !callerPresent {
		return ErrObservation
	}
	a.mu.Lock()
	a.scope = &ciMetadataEnrollmentScope{cfg.SourceID, cfg.WorkflowID, cfg.OIDC, files}
	a.mu.Unlock()
	return nil
}

func (a *ciMetadataEnrollment) revoke() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.scope = nil
	a.mu.Unlock()
}

func (s *ciMetadataEnrollmentScope) allows(e ciResolvedWorkflowEvidence) bool {
	if s == nil || s.sourceID != e.sourceID || s.workflowID != e.workflowID || s.oidc != e.enrollment ||
		s.oidc.Repo.GarmID != e.garmID || s.oidc.Repo.GitHubID != e.repositoryID || s.oidc.OwnerID != e.ownerID {
		return false
	}
	caller, ok := s.files[ciMetadataLocatorKey(e.caller.locator)]
	if !ok || caller != s.oidc.Repo || caller.GitHubID != e.caller.repositoryID {
		return false
	}
	if e.hasReusable {
		called, ok := s.files[ciMetadataLocatorKey(e.reusable.locator)]
		return ok && called.GitHubID == e.reusable.repositoryID
	}
	return e.reusable == (ciImmutableWorkflowFile{})
}

// acceptResolved is intentionally package-private and unwired. Its caller
// supplies only the resolver's opaque short-lived handoff, never raw claims or
// JSON from a workflow. Enrollment config is an independent trust input.
func (s *ciMetadataReceiptStore) acceptResolved(ctx context.Context, a *ciMetadataEnrollment, e ciResolvedWorkflowEvidence) (bool, error) {
	return s.acceptResolvedAt(ctx, a, e, ciArtifactNow)
}

func (s *ciMetadataReceiptStore) acceptResolvedAt(ctx context.Context, a *ciMetadataEnrollment, e ciResolvedWorkflowEvidence, clock func() ciArtifactTick) (bool, error) {
	if ctx == nil || ctx.Err() != nil || a == nil || clock == nil || !ciReceiptsTime(e.observedAt) || !ciReceiptsTime(e.validUntil) ||
		!e.validUntil.After(e.observedAt) || e.validUntil.After(e.verified.expires) ||
		e.validUntil.Sub(e.observedAt) > ciAttemptLifetime {
		return false, ErrObservation
	}
	start := e.observedTick
	if !start.wall.Equal(e.observedAt) || !start.monotonic.UTC().Equal(start.wall) ||
		start.monotonic == start.monotonic.Round(0) {
		return false, ErrObservation
	}
	lease := e.validUntil.Sub(e.observedAt)
	current := func(now ciArtifactTick) bool {
		return now.monotonic != now.monotonic.Round(0) && now.wall.Equal(now.monotonic.UTC()) &&
			now.notBefore(start) && now.wall.Before(e.validUntil) && now.monotonic.Sub(start.monotonic) < lease
	}
	now := clock()
	if !current(now) {
		return false, ErrObservation
	}
	a.mu.RLock()
	approved := a.scope.allows(e)
	a.mu.RUnlock()
	if !approved {
		return false, ErrObservation
	}
	ctx, cancel := context.WithTimeout(ctx, min(e.validUntil.Sub(now.wall), lease-now.monotonic.Sub(start.monotonic)))
	defer cancel()
	raw := func(f ciImmutableWorkflowFile) ciWorkflowReceiptFile {
		return ciWorkflowReceiptFile{f.repositoryID, f.locator, f.sha256}
	}
	if e.caller.size < 1 || e.caller.size > ciMaxWorkflowBytes ||
		e.hasReusable && (e.reusable.size < 1 || e.reusable.size > ciMaxWorkflowBytes) {
		return false, ErrObservation
	}
	r := ciJobMetadataReceipt{
		Job: cihealth.JobKey{
			Attempt: cihealth.AttemptKey{Source: e.sourceID, RepositoryID: e.repositoryID, WorkflowID: e.workflowID, RunID: e.runID, Attempt: e.attempt},
			JobID:   e.jobID,
		},
		CheckRunID: e.checkRunID, Caller: raw(e.caller),
		EnrollmentBinding: ciMetadataEnrollmentBinding(e.sourceID, e.workflowID, e.enrollment),
	}
	if e.hasReusable {
		v := raw(e.reusable)
		r.Reusable = &v
	}
	return s.commit(ctx, now.wall, e.verified, r, func() (func(), error) {
		a.mu.RLock()
		end := clock()
		if ctx.Err() != nil || !a.scope.allows(e) || !end.notBefore(now) || !current(end) {
			a.mu.RUnlock()
			return nil, ErrObservation
		}
		return a.mu.RUnlock, nil
	})
}
