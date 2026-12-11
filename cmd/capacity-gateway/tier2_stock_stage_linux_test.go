//go:build linux

package main

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func stockStageFixtureConfig() *adminConfiguration {
	repo := "22222222-2222-4222-8222-222222222222"
	origin := "9af2a305-ee23-8426-b0cb-efbb58f1b5c8"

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

func TestTier2StockStageConfigurationDoesNotNeedAnExistingPool(t *testing.T) {
	if p, ok := tier2StockStagePin(stockStageFixtureConfig()); !ok || p.StoragePool != "exact-pool" {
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
			c := stockStageFixtureConfig()
			edit(c)
			if _, ok := tier2StockStagePin(c); ok {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
}

func TestNativeRepositoryScopesRequireIndependentCommissioning(t *testing.T) {
	const secondID = "33333333-3333-4333-8333-333333333333"
	build := func() *adminConfiguration {
		c := stockStageFixtureConfig()
		first := nativeRepositoryScopeConfiguration{Repository: *c.RepositoryIdentityReview, Stage: *c.Tier2StockStage}
		first.Stage.OriginRequestID = ""
		first.Stage.ManualHandoff = &garmmanagement.StockRepositoryHandoffPin{Controller: "11111111-1111-4111-8111-111111111111", GitHubSource: strings.Repeat("a", 64), GitHubOwnerID: 42, CredentialName: "native-app", CredentialID: 99, CredentialUpdatedAt: time.Now()}
		second := first
		second.Repository = demandobserver.RepositoryIdentityPin{GarmID: secondID, Slug: "fixture/second", GitHubID: 8}
		second.Stage.RepositoryID = secondID
		c.GarmManagement.RepositoryIDs = append(c.GarmManagement.RepositoryIDs, secondID)
		c.NativeRepositoryScopes = []nativeRepositoryScopeConfiguration{first, second}
		c.RepositoryIdentityReview, c.Tier2StockStage = nil, nil
		return c
	}
	if !validNativeRepositoryScopes(build()) {
		t.Fatal("two commissioned registrations on the same target were refused")
	}
	for name, change := range map[string]func(*adminConfiguration){
		"duplicate IDs": func(c *adminConfiguration) { c.NativeRepositoryScopes[1] = c.NativeRepositoryScopes[0] },
		"aliased slug":  func(c *adminConfiguration) { c.NativeRepositoryScopes[1].Repository.Slug = "Fixture/Repository" },
		"aliased numeric identity": func(c *adminConfiguration) {
			c.NativeRepositoryScopes[1].Repository.GitHubID = c.NativeRepositoryScopes[0].Repository.GitHubID
		},
		"uncommissioned registration": func(c *adminConfiguration) { c.NativeRepositoryScopes[1].Stage.ManualHandoff = nil },
		"missing reader allowlist":    func(c *adminConfiguration) { c.GarmManagement.RepositoryIDs = c.GarmManagement.RepositoryIDs[:1] },
		"overlapping legacy config":   func(c *adminConfiguration) { c.Tier2StockStage = &c.NativeRepositoryScopes[0].Stage },
		"too many scopes":             func(c *adminConfiguration) { c.NativeRepositoryScopes = make([]nativeRepositoryScopeConfiguration, 33) },
	} {
		t.Run(name, func(t *testing.T) {
			c := build()
			change(c)
			if validNativeRepositoryScopes(c) {
				t.Fatal("accepted ambiguous or uncommissioned scope")
			}
		})
	}
}
