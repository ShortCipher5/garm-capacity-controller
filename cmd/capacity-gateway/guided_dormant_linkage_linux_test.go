//go:build linux

package main

import (
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

func TestGuidedDormantLinkageConfigurationRequiresPrivateFixedScope(t *testing.T) {
	origin := "11111111-1111-4111-8111-111111111111"
	makeConfig := func() *adminConfiguration {
		return &adminConfiguration{
			EnableExperimentalManagement: true, EnableExperimentalOnboardingProbes: true,
			EnableIncusSetup: true, IncusSetup: &incusSetupConfiguration{Targets: map[string]incusSetupEntry{"target-one": {}}},
			IncusOnboarding: &onboardingConfiguration{
				GuidedEnrollment: true,
				Targets: map[string]onboardingProfileConfiguration{
					"reviewed-alias": {Project: "runners", StoragePool: "exact-pool"},
				},
				DormantLinkage: &adminview.GuidedDormantLinkageScope{
					TargetID: "target-one", HostID: "host-one", ConnectionID: "conn-one",
					CredentialRef: "reviewed-alias", Project: "runners", Provider: "exact-provider",
					Actor: "reviewed-management-credential", GroupID: "22222222-2222-4222-8222-222222222222", GroupRevision: 3,
				},
			},
			GarmManagement: &garmManagementConfiguration{
				RepositoryPreactivationOriginRequestID: &origin, Providers: []string{"exact-provider"},
				DisabledPoolStageReview: &garmmanagement.DisabledPoolStageScope{
					RequestID: "33333333-3333-4333-8333-333333333333", RepositoryID: "44444444-4444-4444-8444-444444444444",
					PoolID: "55555555-5555-4555-8555-555555555555", ForgeEndpoint: "reviewed-forge",
				},
			},
		}
	}
	if !validGuidedDormantLinkage(makeConfig()) || !validGuidedDormantLinkage(&adminConfiguration{}) {
		t.Fatal("refused configured reviewed scope or default-off runtime")
	}
	for name, intervene := range map[string]func(*adminConfiguration){
		"no management":   func(c *adminConfiguration) { c.EnableExperimentalManagement = false },
		"guided off":      func(c *adminConfiguration) { c.IncusOnboarding.GuidedEnrollment = false },
		"stock writer":    func(c *adminConfiguration) { c.EnableExperimentalGarmManagement = true },
		"wrong project":   func(c *adminConfiguration) { c.IncusOnboarding.DormantLinkage.Project = "foreign" },
		"wrong provider":  func(c *adminConfiguration) { c.IncusOnboarding.DormantLinkage.Provider = "foreign" },
		"no setup target": func(c *adminConfiguration) { delete(c.IncusSetup.Targets, "target-one") },
		"no stage":        func(c *adminConfiguration) { c.GarmManagement.DisabledPoolStageReview = nil },
	} {
		t.Run(name, func(t *testing.T) {
			c := makeConfig()
			intervene(c)
			if validGuidedDormantLinkage(c) {
				t.Fatal("unreviewed or writable linkage scope accepted")
			}
		})
	}
}
