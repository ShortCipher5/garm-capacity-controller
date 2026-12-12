package main

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
)

func validateRepositoryIdentityReviewConfig(c configuration) error {
	if !validRepositoryPreactivationConfiguration(c.Admin) || !validOriginalRegistrationRecoveryConfiguration(c.Admin) {
		return adminview.ErrConfiguration
	}
	if c.Admin != nil && len(c.Admin.NativeRepositoryScopes) > 0 && (c.DemandObserverConfigFile == "" || !validNativeRepositoryScopes(c.Admin)) {
		return adminview.ErrConfiguration
	}
	if c.Admin == nil || c.Admin.RepositoryIdentityReview == nil {
		return nil
	}
	p := c.Admin.RepositoryIdentityReview
	if !p.Valid() || c.DemandObserverConfigFile == "" {
		return adminview.ErrConfiguration
	}
	// If both reports are explicitly enabled, refuse accidentally displaying
	// distinct configured GARM locators as one onboarding review. This is
	// configuration consistency, not independently proven cross-service binding.
	if m := c.Admin.GarmManagement; m != nil && m.DisabledPoolStageReview != nil && m.DisabledPoolStageReview.RepositoryID != p.GarmID {
		return adminview.ErrConfiguration
	}
	return nil
}

func buildRepositoryIdentityReview(c configuration, dc *demandobserver.Config) (*demandobserver.RepositoryIdentityReader, error) {
	if c.Admin == nil || c.Admin.RepositoryIdentityReview == nil {
		return nil, nil
	}
	if dc == nil || validateRepositoryIdentityReviewConfig(c) != nil {
		return nil, adminview.ErrConfiguration
	}
	return demandobserver.NewRepositoryIdentityReader(*dc, *c.Admin.RepositoryIdentityReview)
}
