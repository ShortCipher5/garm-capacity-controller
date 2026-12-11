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
		return a == nil || a.Tier2StockStage == nil || a.Tier2StockStage.PoolRecipeID == ""
	}
	if len(a.NativeRepositoryScopes) > 32 || a.Tier2StockStage != nil || a.Tier2RepoOrigin != nil {
		return false
	}

	originals := map[string]*nativeRepositoryScopeConfiguration{}
	slugs, githubIDs := map[string]bool{}, map[int64]bool{}
	targets, hosts := map[[2]string]bool{}, map[[2]string]bool{}
	recipes := map[string]bool{}
	for i := range a.NativeRepositoryScopes {
		scope := &a.NativeRepositoryScopes[i]
		stage := scope.Stage
		repo := scope.Repository
		target, host := [2]string{repo.GarmID, stage.TargetID}, [2]string{repo.GarmID, stage.HostID}
		if stage.ManualHandoff == nil || stage.DormantGroup != nil || stage.SettingsWriter != nil || targets[target] || hosts[host] {
			return false
		}
		if _, ok := tier2StockStagePin(scope.admin(a)); !ok {
			return false
		}
		targets[target], hosts[host] = true, true
		if stage.PoolRecipeID != "" {
			if !admission.ValidOnboardingRequestID(stage.PoolRecipeID) || recipes[stage.PoolRecipeID] {
				return false
			}
			recipes[stage.PoolRecipeID] = true
			continue
		}
		slug := strings.ToLower(repo.Slug)
		if originals[repo.GarmID] != nil || slugs[slug] || githubIDs[repo.GitHubID] {
			return false
		}
		originals[repo.GarmID], slugs[slug], githubIDs[repo.GitHubID] = scope, true, true
	}
	for _, scope := range a.NativeRepositoryScopes {
		original := originals[scope.Repository.GarmID]
		if original == nil || original.Repository != scope.Repository || original.Stage.ForgeEndpoint != scope.Stage.ForgeEndpoint ||
			*original.Stage.ManualHandoff != *scope.Stage.ManualHandoff || original.Stage.ServerLeafSHA256 != scope.Stage.ServerLeafSHA256 {
			return false
		}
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
