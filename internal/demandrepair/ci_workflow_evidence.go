package demandrepair

import (
	"context"
	"crypto/sha256"
	"strings"
	"time"
)

const ciDefinitionGitHubAPI = "https://api.github.com"

// ciImmutableWorkflowFile holds only immutable identity for a separately
// enrolled file. The original source bytes are not retained here.
type ciImmutableWorkflowFile struct {
	repositoryID int64
	locator      ciWorkflowLocator
	size         int
	sha256       [sha256.Size]byte
}

// ciResolvedWorkflowEvidence is a short-lived handoff, not stored evidence or
// a replay receipt. A future writer must atomically claim verified.replayKey and
// commit the receipt before validUntil, checking current enrollment at commit.
// Retain the replay marker through verified.expires (the original JWT expiry).
// This alone does not identify a YAML job key, matrix or runner allocation.
type ciResolvedWorkflowEvidence struct {
	sourceID, garmID                                                     string
	repositoryID, ownerID, workflowID, runID, attempt, jobID, checkRunID int64
	caller, reusable                                                     ciImmutableWorkflowFile
	hasReusable                                                          bool
	verified                                                             ciVerifiedOIDC
	observedAt, validUntil                                               time.Time
	enrollment                                                           ciOIDCEnrollment
	observedTick                                                         ciArtifactTick
}

// ciResolveWorkflowEvidence accepts only a locally minted request and an
// operator-pinned dotcom source, not a client-supplied REST projection. It
// reads through separately enrolled Actions and Contents clients. It performs
// no persistence, ingest, publication or configuration changes.
func ciResolveWorkflowEvidence(ctx context.Context, source *CIHealthSource, files *ciWorkflowFileReader, keys *ciOIDCKeys, e ciOIDCEnrollment, a CIAttempt, token string) (ciResolvedWorkflowEvidence, error) {
	return ciResolveWorkflowEvidenceAt(ctx, source, files, keys, e, a, token, ciArtifactNow)
}

func ciResolveWorkflowEvidenceAt(ctx context.Context, source *CIHealthSource, files *ciWorkflowFileReader, keys *ciOIDCKeys, e ciOIDCEnrollment, a CIAttempt, token string, clock func() ciArtifactTick) (ciResolvedWorkflowEvidence, error) {
	fail := func() (ciResolvedWorkflowEvidence, error) { return ciResolvedWorkflowEvidence{}, ErrObservation }
	if ctx == nil || ctx.Err() != nil || source == nil || source.client == nil || files == nil || files.client == nil ||
		source.client.base != ciDefinitionGitHubAPI || files.client.base != ciDefinitionGitHubAPI || source.client == files.client || source.client.ref == files.client.ref ||
		e.Repo.Host != "github.com" || a.source != source || a.repository != e.Repo || a.run.WorkflowID <= 0 {
		return fail()
	}
	authRepo, ok := source.enrolled(ctx, e.Repo.GarmID)
	if !ok || authRepo != e.Repo {
		return fail()
	}
	before := clock()
	if !ciArtifactLease(a, before) {
		return fail()
	}
	v, err := keys.verify(token, e, before.wall)
	if err != nil || v.claims.runID != a.run.RunID || v.claims.attempt != a.run.Attempt {
		return fail()
	}

	// Respect both the attempt's shorter lease and the signed assertion's
	// expiry. Use relative duration so time spent reading cannot renew either.
	expires := a.at.Add(ciAttemptLifetime)
	if v.expires.Before(expires) {
		expires = v.expires
	}
	keyExpires := keys.fetched.Add(ciOIDCKeyTTL)
	if keyExpires.Before(expires) {
		expires = keyExpires
	}
	if !before.wall.Before(expires) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, min(30*time.Second, expires.Sub(before.wall)))
	defer cancel()
	current := func() (ciArtifactTick, bool) {
		now := clock()
		r, ok := source.enrolled(ctx, e.Repo.GarmID)
		return now, ok && r == authRepo && ctx.Err() == nil && now.notBefore(before) && ciArtifactLease(a, now) && now.wall.Before(expires)
	}

	d, err := source.ReadCIAttemptDefinitionInputs(ctx, a)
	if err != nil || d.SourceID != source.id || d.WorkflowID != a.run.WorkflowID {
		return fail()
	}
	bound, err := ciBindJobDefinition(authRepo, d, v.claims)
	if err != nil {
		return fail()
	}

	// Check BOTH pins before fetching either file. The caller pin must match
	// the whole Actions enrollment, including its immutable repository ID.
	// A reusable pin has independent repo identity and Contents authority.
	checkPin := func(loc ciWorkflowLocator) (CIRepository, bool) {
		loc.repository = strings.ToLower(loc.repository)
		p, ok := files.pins[loc]
		return p, ok && p.Host == "github.com" && p.GitHubID > 0 && files.client.scope[p.GarmID] == p.Repository
	}
	callerRepo, ok := checkPin(bound.caller)
	if !ok || callerRepo != authRepo {
		return fail()
	}
	var reuseRepo CIRepository
	if bound.reusable != nil {
		reuseRepo, ok = checkPin(*bound.reusable)
		if !ok || !ciDistinctOrSameWorkflowRepo(reuseRepo, callerRepo) {
			return fail()
		}
	}

	readFile := func(loc ciWorkflowLocator, r CIRepository) (ciImmutableWorkflowFile, error) {
		if _, ok := current(); !ok {
			return ciImmutableWorkflowFile{}, ErrObservation
		}
		data, err := files.read(ctx, loc)
		if err != nil {
			return ciImmutableWorkflowFile{}, ErrObservation
		}
		return ciImmutableWorkflowFile{repositoryID: r.GitHubID, locator: loc, size: len(data), sha256: sha256.Sum256(data)}, nil
	}
	caller, err := readFile(bound.caller, callerRepo)
	if err != nil {
		return fail()
	}
	out := ciResolvedWorkflowEvidence{sourceID: d.SourceID, garmID: authRepo.GarmID, repositoryID: authRepo.GitHubID, ownerID: e.OwnerID, workflowID: d.WorkflowID,
		runID: d.RunID, attempt: d.Attempt, jobID: bound.jobID, checkRunID: bound.checkRunID, caller: caller, verified: v, validUntil: expires}
	if bound.reusable != nil {
		out.reusable, err = readFile(*bound.reusable, reuseRepo)
		if err != nil {
			return fail()
		}
		out.hasReusable = true
	}
	last, ok := current()
	if !ok || last.wall.Before(d.ObservedAt) {
		return fail()
	}
	out.observedAt = last.wall
	out.observedTick = last
	out.enrollment = e
	return out, nil
}

// A reusable file can be in the same repository or an independently
// enrolled repository. A repo rename, numeric-ID collision, or enrollment
// key alias cannot turn one into the other.
func ciDistinctOrSameWorkflowRepo(a, b CIRepository) bool {
	if a == b {
		return true
	}
	return a.GitHubID != b.GitHubID && a.GarmID != b.GarmID && !strings.EqualFold(a.Owner+"/"+a.Name, b.Owner+"/"+b.Name)
}
