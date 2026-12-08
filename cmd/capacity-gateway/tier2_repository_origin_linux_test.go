//go:build linux

package main

import (
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func TestTier2RepoOriginConfigurationValidation(t *testing.T) {
	locator := "22222222-2222-4222-8222-222222222222"
	makeConfig := func() *adminConfiguration {
		return &adminConfiguration{
			EnableExperimentalManagement:       true,
			EnableExperimentalOnboardingProbes: true,
			EnableIncusSetup:                   true,
			ManagementTokenFile:                "management-token",
			RepositoryIdentityReview:           &demandobserver.RepositoryIdentityPin{GitHubID: 901, GarmID: locator, Slug: "fixture-org/fixture-repo"},
			IncusSetup:                         &incusSetupConfiguration{Targets: map[string]incusSetupEntry{"target-one": {Profile: "setup-profile"}}},
			IncusOnboarding:                    &onboardingConfiguration{GuidedEnrollment: true},
			GarmManagement: &garmManagementConfiguration{
				Endpoint:       "https://192.0.2.14",
				TokenFile:      "reader-cred",
				TLS:            securefiles.TLSFiles{Key: "read-tls"},
				Journal:        "original",
				JournalLineage: strings.Repeat("e", 64),
			},
			Tier2RepoOrigin: &tier2RepoOriginConfiguration{
				TargetID:           "target-one",
				Recipe:             "tier2-new-repo/v1",
				GitHubSource:       "github-app-main",
				Controller:         "controller-01",
				CredentialName:     "github-app-cred",
				CredentialID:       7,
				CredentialRevision: "rev-2026-01",
				ForgeEndpoint:      "github.com",
				GitHubHost:         "github.com",
				GitHubID:           901,
				GitHubOwnerID:      42,
				Owner:              "fixture-org",
				Name:               "fixture-repo",
				WriterTokenFile:    "writer-cred",
				WriterTLS:          securefiles.TLSFiles{Key: "write-tls"},
				ServerLeafSHA256:   strings.Repeat("a", 64),
			},
		}
	}

	if !validTier2RepoOriginConfig(makeConfig()) {
		t.Fatal("valid guided repository origin configuration rejected")
	}
	if !validTier2RepoOriginConfig(&adminConfiguration{}) {
		t.Fatal("default-off state rejected")
	}
	rt, closeFn, err := buildTier2RepoOriginRuntime(&adminConfiguration{}, nil, "", "")
	if err != nil || rt != nil {
		t.Fatalf("default-off build expected nil, got rt=%v err=%v", rt, err)
	}
	closeFn()

	for name, edit := range map[string]func(*adminConfiguration){
		"broad-writes":        func(c *adminConfiguration) { c.EnableExperimentalGarmManagement = true },
		"shared-token":        func(c *adminConfiguration) { c.Tier2RepoOrigin.WriterTokenFile = c.GarmManagement.TokenFile },
		"shared-tls":          func(c *adminConfiguration) { c.Tier2RepoOrigin.WriterTLS.Key = c.GarmManagement.TLS.Key },
		"github-id-mismatch":  func(c *adminConfiguration) { c.Tier2RepoOrigin.GitHubID = 902 },
		"slug-mismatch":       func(c *adminConfiguration) { c.Tier2RepoOrigin.Name = "other-repo" },
		"zero-owner-id":       func(c *adminConfiguration) { c.Tier2RepoOrigin.GitHubOwnerID = 0 },
		"missing-cred-rev":    func(c *adminConfiguration) { c.Tier2RepoOrigin.CredentialRevision = "" },
		"wrong-target":        func(c *adminConfiguration) { c.Tier2RepoOrigin.TargetID = "foreign" },
		"discovery-only-garm": func(c *adminConfiguration) { c.GarmManagement.DiscoveryOnly = true },
	} {
		t.Run(name, func(t *testing.T) {
			c := makeConfig()
			edit(c)
			if validTier2RepoOriginConfig(c) {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
}
