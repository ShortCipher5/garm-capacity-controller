package demandrepair

import (
	"crypto/tls"
	"strings"
)

// NewFleetJobGitHub returns an immutable startup reader and a separate capability
// for the writer to bind independently approved repositories. Only the factory
// holder may extend scope. Ordinary CI clients have no such capability.
func NewFleetJobGitHub(endpoint, authority, ref string, resolve CredentialResolver, trust *tls.Config, repos []Repository) (*GitHubClient, func([]Repository) (*GitHubClient, error), error) {
	base, err := NewCIHealthGitHub(endpoint, authority, ref, resolve, trust, repos)
	if err != nil {
		return nil, nil, err
	}
	return base, func(approved []Repository) (*GitHubClient, error) {
		if len(approved) == 0 || len(approved) > 100 {
			return nil, ErrObservation
		}
		// Share the already opened HTTP transport, credential resolver and
		// rate gate. Never reload trust or introduce another request budget.
		view := *base
		view.scope = make(map[string]Repository, len(approved))
		names := map[string]bool{}
		for _, repo := range approved {
			name := strings.ToLower(repo.Owner + "/" + repo.Name)
			if repo.Host != authority || repo.GarmID == "" || !segment.MatchString(repo.Owner) || !segment.MatchString(repo.Name) || names[name] || view.scope[repo.GarmID].GarmID != "" {
				return nil, ErrObservation
			}
			view.scope[repo.GarmID] = repo
			names[name] = true
		}
		return &view, nil
	}, nil
}
