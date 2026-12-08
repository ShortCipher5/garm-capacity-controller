//go:build linux

package main

import (
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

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
	setup, hasSetup := config.IncusSetup.Targets[scope.TargetID]
	profile, hasProfile := onboarding.Profiles[setup.Profile]
	target, exists := onboarding.Targets[scope.CredentialRef]
	// The Add Server card and the independent enrollment route must refer
	// to the same Incus endpoint and project before advertising linkage.
	if !hasSetup || !hasProfile || !admission.ValidConnectionEndpoint(target.Endpoint) ||
		profile.Endpoint != target.Endpoint || profile.Project != target.Project ||
		(profile.ServerKeySHA256 != "" && target.ServerKeySHA256 != "" && profile.ServerKeySHA256 != target.ServerKeySHA256) {
		return false
	}
	stock := config.GarmManagement
	return exists && target.Project == scope.Project && target.StoragePool != "" &&
		stock != nil && !stock.DiscoveryOnly && !stock.ManagedSupervisor &&
		stock.DisabledPoolStageReview != nil && stock.DisabledPoolStageReview.Valid() &&
		stock.RepositoryPreactivationOriginRequestID != nil &&
		slices.Contains(stock.Providers, scope.Provider)
}
