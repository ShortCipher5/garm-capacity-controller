package demandrepair

import "crypto/tls"

// NewFleetJobGitHub returns an immutable startup reader and a separate capability
// for the writer to bind independently approved repositories. Only the factory
// holder may extend scope. Ordinary CI clients have no such capability.
func NewFleetJobGitHub(endpoint, authority, ref string, resolve CredentialResolver, trust *tls.Config, repos []Repository) (*GitHubClient, func(Repository) (*GitHubClient, error), error) {
	base, err := NewCIHealthGitHub(endpoint, authority, ref, resolve, trust, repos)
	if err != nil {
		return nil, nil, err
	}
	return base, func(repo Repository) (*GitHubClient, error) {
		if repo.Host != authority || repo.GarmID == "" || !segment.MatchString(repo.Owner) || !segment.MatchString(repo.Name) {
			return nil, ErrObservation
		}
		// Share the already opened HTTP transport, credential resolver and
		// rate gate. Never reload trust or introduce another request budget.
		view := *base
		view.scope = map[string]Repository{repo.GarmID: repo}
		return &view, nil
	}, nil
}
