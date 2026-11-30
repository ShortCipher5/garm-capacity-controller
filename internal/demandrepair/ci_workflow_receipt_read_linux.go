package demandrepair

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// Persist only a domain-separated hash of the current verified enrollment, not
// its audience/subject text. The v1 receipt's optional field is backward-read
// compatible for audit storage: records without this mark never earn a view
// and cannot be updated into one by replaying a claim.
func ciMetadataEnrollmentBinding(source string, workflow int64, e ciOIDCEnrollment) string {
	raw, _ := json.Marshal(struct {
		Source                                             string
		Workflow, RepositoryID, OwnerID                    int64
		GarmID, Host, Owner, Repository, Audience, Subject string
	}{
		source, workflow, e.Repo.GitHubID, e.OwnerID, e.Repo.GarmID,
		e.Repo.Host, e.Repo.Owner, e.Repo.Name, e.Audience, e.Subject,
	})
	sum := sha256.Sum256(append([]byte("garm/ci-metadata-enrollment/v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}

// This scoped projection attests a file digest, not a YAML job key, matrix,
// runner identity, sample, resource envelope, coverage, or sizing decision.
type ciVerifiedWorkflowDefinition struct {
	Job            cihealth.JobKey
	CallerSHA256   string
	ReusableSHA256 string
	ExpiresAt      time.Time
}

type ciWorkflowDefinitionView struct {
	unseal func(context.Context, ciArtifactTick) (ciVerifiedWorkflowDefinition, bool)
}

func (v ciWorkflowDefinitionView) current(ctx context.Context) (ciVerifiedWorkflowDefinition, bool) {
	if v.unseal == nil {
		return ciVerifiedWorkflowDefinition{}, false
	}
	return v.unseal(ctx, ciArtifactNow())
}

func (s *ciMetadataEnrollmentScope) permitsDefinitionRead(source *CIHealthSource, p *ciWorkflowDefinitionSeal) bool {
	if s == nil || p == nil || source == nil || p.attempt.source != source {
		return false
	}
	a := p.attempt
	return a.source.client != nil && a.source.client.base == ciDefinitionGitHubAPI &&
		s.sourceID == a.source.id && s.workflowID == a.run.WorkflowID && s.oidc.Repo == a.repository
}

func (s *ciMetadataEnrollmentScope) matchesDefinitionReceipt(source *CIHealthSource, proof *ciWorkflowDefinitionSeal, r ciJobMetadataReceipt) bool {
	if !s.permitsDefinitionRead(source, proof) || r.EnrollmentBinding == "" ||
		r.EnrollmentBinding != ciMetadataEnrollmentBinding(s.sourceID, s.workflowID, s.oidc) {
		return false
	}
	callerPath, _, _ := strings.Cut(proof.path, "@")
	caller, ok := s.files[ciMetadataLocatorKey(r.Caller.Locator)]
	if !ok || caller != s.oidc.Repo || r.Caller.RepositoryID != caller.GitHubID || r.Caller.Locator.path != callerPath {
		return false
	}
	if r.Reusable == nil {
		return true
	}
	called, ok := s.files[ciMetadataLocatorKey(r.Reusable.Locator)]
	if !ok || called.GitHubID != r.Reusable.RepositoryID || !ciDistinctOrSameWorkflowRepo(called, caller) || !proof.refsReported {
		return false
	}
	matches := 0
	for _, ref := range proof.refs {
		loc, _, ok := ciParseWorkflowLocator(ref.Path, ref.SHA)
		if ok && ciSameReceiptLocator(loc, r.Reusable.Locator) {
			matches++
		}
	}
	return matches == 1
}

// The read boundary pins the independently approved Actions client instance;
// a second client at the same API endpoint has the same SourceID but not
// necessarily the same credentials or TLS authority.
type ciWorkflowDefinitionReader struct {
	source     *CIHealthSource
	enrollment *ciMetadataEnrollment
	store      *ciMetadataReceiptStore
}

func newCIWorkflowDefinitionReader(source *CIHealthSource, enrollment *ciMetadataEnrollment, store *ciMetadataReceiptStore) (*ciWorkflowDefinitionReader, error) {
	if source == nil || source.client == nil || source.client.base != ciDefinitionGitHubAPI ||
		enrollment == nil || store == nil || store.db == nil {
		return nil, ErrObservation
	}
	return &ciWorkflowDefinitionReader{source, enrollment, store}, nil
}

// lookupVerifiedDefinition does only a local bounded lookup, never invokes the
// Actions/Contents clients and never returns locators or raw receipts. Supply
// the previously collected exact attempt facts; it must not trigger collection
// from a browser request. A caller may project just the short-lived metadata
// handle under its independently verified viewer authorization, never use it
// as a substitute for the signed resource-evidence contract.
func (r *ciWorkflowDefinitionReader) lookupVerifiedDefinition(ctx context.Context, observation CIAttemptDefinitionInputs, job cihealth.JobKey) (ciWorkflowDefinitionView, error) {
	return r.lookupVerifiedDefinitionAt(ctx, observation, job, ciArtifactNow)
}

func (r *ciWorkflowDefinitionReader) lookupVerifiedDefinitionAt(ctx context.Context, observation CIAttemptDefinitionInputs, job cihealth.JobKey, clock func() ciArtifactTick) (ciWorkflowDefinitionView, error) {
	none := ciWorkflowDefinitionView{}
	if r == nil || ctx == nil || ctx.Err() != nil || r.enrollment == nil || clock == nil || !r.enrollment.mu.TryRLock() {
		return none, ErrObservation
	}
	enrollment, source := r.enrollment, r.source
	scope := enrollment.scope
	proof := observation.workflowJobSeal
	allowed := scope.permitsDefinitionRead(source, proof)
	enrollment.mu.RUnlock()
	if !allowed {
		return none, ErrObservation
	}
	start := clock()
	check, ok := proof.exactJob(job, start)
	if !ok {
		return none, ErrObservation
	}
	a := proof.attempt
	if repo, ok := source.enrolled(ctx, a.repository.GarmID); !ok || repo != a.repository {
		return none, ErrObservation
	}
	window := min(2*time.Second, a.minted.Add(ciAttemptLifetime).Sub(start.monotonic), a.at.Add(ciAttemptLifetime).Sub(start.wall))
	if window <= 0 {
		return none, ErrObservation
	}
	bounded, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	// Enrollment is not held across the SQLite call: writers take the DB lock
	// before their final authorization. Recheck the same generation afterwards.
	receipt, retainUntil, err := r.store.lookupRetained(bounded, start.wall, job)
	if err != nil || receipt.CheckRunID != check || !scope.matchesDefinitionReceipt(source, proof, receipt) {
		return none, ErrObservation
	}
	end := clock()
	expires := minWallTime(a.at.Add(ciAttemptLifetime), retainUntil)
	// Record both the original observation lease and the remaining wall retention
	// on a monotonic reference so a clock rollback cannot prolong the view.
	remaining := expires.Sub(end.wall)
	if bounded.Err() != nil || !end.notBefore(start) || remaining <= 0 {
		return none, ErrObservation
	}
	cutoff := end.monotonic.Add(remaining)
	v := ciVerifiedWorkflowDefinition{Job: job, CallerSHA256: hex.EncodeToString(receipt.Caller.Digest[:]), ExpiresAt: expires}
	if receipt.Reusable != nil {
		v.ReusableSHA256 = hex.EncodeToString(receipt.Reusable.Digest[:])
	}
	view := ciWorkflowDefinitionView{unseal: func(ctx context.Context, now ciArtifactTick) (ciVerifiedWorkflowDefinition, bool) {
		if ctx == nil || ctx.Err() != nil || !now.notBefore(end) || !now.wall.Before(expires) || !now.monotonic.Before(cutoff) ||
			!enrollment.mu.TryRLock() {
			return ciVerifiedWorkflowDefinition{}, false
		}
		defer enrollment.mu.RUnlock()
		if enrollment.scope != scope || !ciArtifactLease(a, now) {
			return ciVerifiedWorkflowDefinition{}, false
		}
		return v, true
	}}
	if _, ok := view.unseal(bounded, end); !ok {
		return none, ErrObservation
	}
	return view, nil
}

func minWallTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
