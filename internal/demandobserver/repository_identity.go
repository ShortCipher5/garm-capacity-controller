package demandobserver

import (
	"context"
	"regexp"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

// RepositoryIdentityPin narrows an existing protected demand-observer locator
// to one exact GitHub numeric ID and slug. It does not enroll a new credential.
type RepositoryIdentityPin struct {
	GarmID   string `json:"garm_id"`
	GitHubID int64  `json:"github_id"`
	Slug     string `json:"slug"`
}

var reviewLocator = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var reviewSlug = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)

func (p RepositoryIdentityPin) Valid() bool {
	return p.GitHubID > 0 && reviewLocator.MatchString(p.GarmID) &&
		p.GarmID != "00000000-0000-0000-0000-000000000000" && reviewSlug.MatchString(p.Slug)
}

type RepositoryIdentityReader struct {
	source  *CIHealthSource
	locator string
}

// NewRepositoryIdentityReader reuses the exact standard app/read credential
// resolver, TLS trust, endpoint and allowlist; it starts no polling worker.
func NewRepositoryIdentityReader(c Config, pin RepositoryIdentityPin) (*RepositoryIdentityReader, error) {
	if !pin.Valid() {
		return nil, ErrObserver
	}
	source, err := NewCIHealthSource(c, CIHealthInput{Enabled: true, Repositories: []CIHealthRepositoryPin{{GarmID: pin.GarmID, GitHubID: pin.GitHubID}}})
	if err != nil {
		return nil, ErrObserver
	}
	repos := source.Repositories()
	if len(repos) != 1 || repos[0].Owner+"/"+repos[0].Name != pin.Slug {
		source.Close()
		return nil, ErrObserver
	}
	return &RepositoryIdentityReader{source: source, locator: pin.GarmID}, nil
}

func (r *RepositoryIdentityReader) Review(caller context.Context) (demandrepair.RepositoryIdentity, error) {
	if r == nil || r.source == nil {
		return demandrepair.RepositoryIdentity{}, ErrObserver
	}
	ctx, release, err := r.source.BindLocalLifetime(caller)
	if err != nil {
		return demandrepair.RepositoryIdentity{}, ErrObserver
	}
	defer release()
	v, err := r.source.source.ObserveRepositoryIdentity(ctx, r.locator)
	if err != nil || ctx.Err() != nil || caller.Err() != nil || !r.source.LifetimeActive() {
		return demandrepair.RepositoryIdentity{}, ErrObserver
	}
	return v, nil
}

func (r *RepositoryIdentityReader) Close() {
	if r != nil && r.source != nil {
		r.source.Close()
	}
}
