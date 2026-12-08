//go:build linux

package main

import (
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func TestTier2StockStageConfigurationDoesNotNeedAnExistingPool(t *testing.T) {
	repo := "22222222-2222-4222-8222-222222222222"
	origin := "9af2a305-ee23-8426-b0cb-efbb58f1b5c8"
	makeConfig := func() *adminConfiguration {
		return &adminConfiguration{
			EnableExperimentalManagement: true, EnableExperimentalOnboardingProbes: true, EnableIncusSetup: true,
			ManagementTokenFile: "management-token", RepositoryIdentityReview: &demandobserver.RepositoryIdentityPin{GitHubID: 7, GarmID: repo, Slug: "fixture/repository"},
			IncusSetup: &incusSetupConfiguration{Targets: map[string]incusSetupEntry{"target-one": {Profile: "setup-profile"}}},
			IncusOnboarding: &onboardingConfiguration{GuidedEnrollment: true,
				Profiles: map[string]onboardingProfileConfiguration{"setup-profile": {Endpoint: "https://192.0.2.10:8443", Project: "runners"}},
				Targets:  map[string]onboardingProfileConfiguration{"reviewed-alias": {Endpoint: "https://192.0.2.10:8443", Project: "runners", StoragePool: "exact-pool"}},
			},
			GarmManagement: &garmManagementConfiguration{
				Endpoint: "https://192.0.2.14", TokenFile: "reader-cred", TLS: securefiles.TLSFiles{Key: "read-tls"},
				RepositoryIDs: []string{repo}, Providers: []string{"exact-provider"}, Journal: "original", JournalLineage: strings.Repeat("e", 64),
			},
			Tier2StockStage: &tier2StockStageConfiguration{
				TargetID: "target-one", HostID: "host-one", CredentialRef: "reviewed-alias", OriginRequestID: origin, RepositoryID: repo, ForgeEndpoint: "exact-forge",
				WriterTokenFile: "writer-cred", WriterTLS: securefiles.TLSFiles{Key: "write-tls"}, ServerLeafSHA256: strings.Repeat("a", 64),
				Spec: garmapi.DisabledPoolSpec{ProviderName: "exact-provider", MaxRunners: 1, TemplateID: 4, Image: "fixture", Flavor: "small", Arch: "amd64", Tags: []string{"test"}},
			},
		}
	}
	if p, ok := tier2StockStagePin(makeConfig()); !ok || p.StoragePool != "exact-pool" {
		t.Fatal("stage unexpectedly depends on a known existing pool or link configuration")
	}
	if _, ok := tier2StockStagePin(&adminConfiguration{}); !ok {
		t.Fatal("default-off state rejected")
	}
	for name, edit := range map[string]func(*adminConfiguration){
		"broad-writes":    func(c *adminConfiguration) { c.EnableExperimentalGarmManagement = true },
		"shared-token":    func(c *adminConfiguration) { c.Tier2StockStage.WriterTokenFile = c.GarmManagement.TokenFile },
		"shared-tls":      func(c *adminConfiguration) { c.Tier2StockStage.WriterTLS.Key = c.GarmManagement.TLS.Key },
		"native-template": func(c *adminConfiguration) { c.Tier2StockStage.Spec.TemplateID = 0 },
		"wrong-provider":  func(c *adminConfiguration) { c.Tier2StockStage.Spec.ProviderName = "foreign" },
		"wrong-target":    func(c *adminConfiguration) { c.Tier2StockStage.TargetID = "foreign" },
		"wrong-incus-route": func(c *adminConfiguration) {
			p := c.IncusOnboarding.Targets["reviewed-alias"]
			p.Endpoint = "https://192.0.2.11:8443"
			c.IncusOnboarding.Targets["reviewed-alias"] = p
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := makeConfig()
			edit(c)
			if _, ok := tier2StockStagePin(c); ok {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
}
