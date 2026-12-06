//go:build linux

package main

import "slices"

func validGuidedDormantLinkage(config *adminConfiguration) bool {
	if config == nil || config.IncusOnboarding == nil || config.IncusOnboarding.DormantLinkage == nil {
		return true
	}
	onboarding := config.IncusOnboarding
	scope := onboarding.DormantLinkage
	if !onboarding.GuidedEnrollment || !config.EnableExperimentalManagement ||
		!config.EnableExperimentalOnboardingProbes || !config.EnableIncusSetup || config.IncusSetup == nil ||
		!scope.Valid() || config.EnableExperimentalGarmManagement {
		return false
	}
	if _, exists := config.IncusSetup.Targets[scope.TargetID]; !exists {
		return false
	}
	target, exists := onboarding.Targets[scope.CredentialRef]
	stock := config.GarmManagement
	return exists && target.Project == scope.Project && target.StoragePool != "" &&
		stock != nil && !stock.DiscoveryOnly && !stock.ManagedSupervisor &&
		stock.DisabledPoolStageReview != nil && stock.DisabledPoolStageReview.Valid() &&
		stock.RepositoryPreactivationOriginRequestID != nil &&
		slices.Contains(stock.Providers, scope.Provider)
}
