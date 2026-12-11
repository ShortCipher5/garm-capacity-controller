//go:build linux

package main

import (
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
)

// Each entry commissions an exact native registration and disabled-pool recipe.
// Readers use the corresponding protected demand-observer installation.
type nativeRepositoryScopeConfiguration struct {
	Repository demandobserver.RepositoryIdentityPin `json:"github_repository_review"`
	Stage      tier2StockStageConfiguration         `json:"guided_stock_pool_stage"`
}

func (s *nativeRepositoryScopeConfiguration) admin(a *adminConfiguration) *adminConfiguration {
	scoped := *a
	scoped.NativeRepositoryScopes = nil
	scoped.Tier2StockStage = &s.Stage
	scoped.RepositoryIdentityReview = &s.Repository
	return &scoped
}

func validNativeRepositoryScopes(a *adminConfiguration) bool {
	if a == nil || len(a.NativeRepositoryScopes) == 0 {
		return true
	}
	if len(a.NativeRepositoryScopes) > 32 || a.Tier2StockStage != nil || a.Tier2RepoOrigin != nil {
		return false
	}
	ids, slugs, githubIDs := map[string]bool{}, map[string]bool{}, map[int64]bool{}
	for i := range a.NativeRepositoryScopes {
		s := &a.NativeRepositoryScopes[i]
		id, slug, githubID := s.Repository.GarmID, strings.ToLower(s.Repository.Slug), s.Repository.GitHubID
		// The legacy dormant-group and broad settings capabilities have one
		// commissioning identity. Collection entries use the per-repo lifecycle.
		if ids[id] || slugs[slug] || githubIDs[githubID] || s.Stage.ManualHandoff == nil || s.Stage.DormantGroup != nil || s.Stage.SettingsWriter != nil {
			return false
		}
		if _, ok := tier2StockStagePin(s.admin(a)); !ok {
			return false
		}
		ids[id], slugs[slug], githubIDs[githubID] = true, true, true
	}
	return true
}

func buildNativeRepositoryScopes(c configuration, dc *demandobserver.Config, store *admission.SQLiteStore, inventoryToken string) ([]*tier2StockStageRuntime, func(), error) {
	var releases []func()
	closeAll := func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}
	if c.Admin == nil || len(c.Admin.NativeRepositoryScopes) == 0 {
		return nil, closeAll, nil
	}
	if dc == nil || !validNativeRepositoryScopes(c.Admin) {
		return nil, closeAll, adminview.ErrConfiguration
	}
	var runtimes []*tier2StockStageRuntime
	for i := range c.Admin.NativeRepositoryScopes {
		scope := &c.Admin.NativeRepositoryScopes[i]
		github, err := demandobserver.NewRepositoryIdentityReader(*dc, scope.Repository)
		if err != nil {
			closeAll()
			return nil, func() {}, err
		}
		releases = append(releases, github.Close)
		runtime, closeStage, err := buildTier2StockStageRuntime(scope.admin(c.Admin), store, github, inventoryToken, c.Database)
		if err != nil {
			closeAll()
			return nil, func() {}, err
		}
		releases = append(releases, closeStage)
		runtimes = append(runtimes, runtime)
	}
	return runtimes, closeAll, nil
}
