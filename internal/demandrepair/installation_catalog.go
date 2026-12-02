package demandrepair

import (
	"context"
	"crypto/tls"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// InstallationCatalog is a separate read-only capability for operator-approved
// candidate repository IDs that need not exist in GARM. It does not return a
// forge registration, a credential reference, or a webhook secret.
type InstallationCatalog struct {
	client     *GitHubClient
	scope      map[int64]bool
	ownerScope bool
}
type InstallationRepository struct {
	ID          int64
	Owner, Name string
	OwnerID     int64
}

func NewInstallationCatalog(endpoint, authority, ref string, resolve CredentialResolver, trust *tls.Config, ids []int64) (*InstallationCatalog, error) {
	if len(ids) == 0 || len(ids) > 100 {
		return nil, ErrObservation
	}
	scope := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || scope[id] {
			return nil, ErrObservation
		}
		scope[id] = true
	}
	c, e := newGitHubGET(endpoint, authority, ref, resolve, trust)
	if e != nil {
		return nil, e
	}
	return &InstallationCatalog{client: c, scope: scope}, nil
}

// NewOwnerInstallationCatalog limits discovery to immutable GitHub account IDs
// chosen by the deployment. Newly granted repositories require no config edit.
func NewOwnerInstallationCatalog(endpoint, authority, ref string, resolve CredentialResolver, trust *tls.Config, owners []int64) (*InstallationCatalog, error) {
	c, err := NewInstallationCatalog(endpoint, authority, ref, resolve, trust, owners)
	if err != nil {
		return nil, err
	}
	c.ownerScope = true
	return c, nil
}
func (c *InstallationCatalog) Close() {
	if c != nil {
		c.client.Close()
	}
}

// A repository name is a single URL path segment, not an account login.
func validCatalogRepositoryName(s string) bool {
	return len(s) > 0 && len(s) <= 100 && s != "." && s != ".." && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-')
	})
}

type installationPage struct {
	Total        *int                      `json:"total_count"`
	Repositories *[]repositoryIdentityWire `json:"repositories"`
}
type repositoryIdentityWire struct {
	ID    int64 `json:"id"`
	Owner struct {
		Login string `json:"login"`
		ID    int64  `json:"id"`
	} `json:"owner"`
	Name     string `json:"name"`
	FullName string `json:"full_name"`
}

// List takes one installation token snapshot per enumeration, so rotating the
// file cannot combine pages from different credentials. A repository that was
// not observed is not proof of deletion; never infer registration from a slug.
func (c *InstallationCatalog) List(ctx context.Context) ([]InstallationRepository, error) {
	if c == nil || c.client == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client, e := c.snapshotClient(ctx)
	if e != nil {
		return nil, e
	}
	return c.listWith(ctx, client)
}

func (c *InstallationCatalog) snapshotClient(ctx context.Context) (*GitHubClient, error) {
	token, e := c.client.resolve(ctx, c.client.ref)
	if e != nil || token == "" || len(token) > 16384 || strings.ContainsAny(token, "\r\n") {
		return nil, ErrObservation
	}
	client := *c.client
	client.resolve = func(context.Context, string) (string, error) { return token, nil }
	return &client, nil
}

func (c *InstallationCatalog) listWith(ctx context.Context, client *GitHubClient) ([]InstallationRepository, error) {
	total := -1
	seen := map[int64]bool{}
	names := map[string]bool{}
	out := []InstallationRepository{}
	for page := 1; page <= 10; page++ {
		var result installationPage
		if e := client.get(ctx, "/installation/repositories", url.Values{"per_page": {"100"}, "page": {strconv.Itoa(page)}}, &result); e != nil || result.Total == nil || result.Repositories == nil {
			return nil, ErrObservation
		}
		if total < 0 {
			total = *result.Total
		}
		if total < 0 || total > 1000 || total != *result.Total {
			return nil, ErrObservation
		}
		rows := *result.Repositories
		if len(rows) != min(100, total-len(seen)) {
			return nil, ErrObservation
		}
		for _, r := range rows {
			full := strings.ToLower(r.Owner.Login + "/" + r.Name)
			if r.ID <= 0 || seen[r.ID] || names[full] || !segment.MatchString(r.Owner.Login) || !validCatalogRepositoryName(r.Name) || !strings.EqualFold(r.FullName, r.Owner.Login+"/"+r.Name) {
				return nil, ErrObservation
			}
			seen[r.ID] = true
			names[full] = true
			if c.ownerScope && r.Owner.ID <= 0 {
				return nil, ErrObservation
			}
			if (!c.ownerScope && c.scope[r.ID]) || (c.ownerScope && c.scope[r.Owner.ID]) {
				out = append(out, InstallationRepository{ID: r.ID, Owner: r.Owner.Login, Name: r.Name, OwnerID: r.Owner.ID})
			}
		}
		if len(seen) == total {
			sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
			return out, nil
		}
	}
	return nil, ErrObservation
}

// RepositoryReview is read evidence, not registration or webhook authorization.
type RepositoryReview struct {
	Repository InstallationRepository
	Archived   bool
	Disabled   bool
}

// Review resolves an immutable ID against the *current* installation and
// then independently reads the named repository using the same token
// snapshot. It deliberately does not accept a caller's slug, URL, or owner.
// If a transfer or rename races the two reads, request a fresh review.
func (c *InstallationCatalog) Review(ctx context.Context, id int64) (RepositoryReview, error) {
	if c == nil || c.client == nil || ctx == nil || ctx.Err() != nil || id <= 0 {
		return RepositoryReview{}, ErrObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client, e := c.snapshotClient(ctx)
	if e != nil {
		return RepositoryReview{}, e
	}
	rows, e := c.listWith(ctx, client)
	if e != nil {
		return RepositoryReview{}, e
	}
	for _, repo := range rows {
		if repo.ID != id {
			continue
		}
		if repo.OwnerID <= 0 {
			return RepositoryReview{}, ErrObservation
		}
		var metadata struct {
			repositoryIdentityWire
			Archived *bool `json:"archived"`
			Disabled *bool `json:"disabled"`
		}
		if e := client.get(ctx, "/repos/"+repo.Owner+"/"+repo.Name, nil, &metadata); e != nil || ctx.Err() != nil || metadata.ID != id || metadata.Owner.ID != repo.OwnerID || metadata.Archived == nil || metadata.Disabled == nil || !strings.EqualFold(metadata.Name, repo.Name) || !strings.EqualFold(metadata.Owner.Login, repo.Owner) || !strings.EqualFold(metadata.FullName, repo.Owner+"/"+repo.Name) {
			return RepositoryReview{}, ErrObservation
		}
		return RepositoryReview{repo, *metadata.Archived, *metadata.Disabled}, nil
	}
	return RepositoryReview{}, ErrObservation
}
