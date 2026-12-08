//go:build linux

package main

import (
	"bytes"
	"path/filepath"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// tier2RepoOriginConfiguration commissions the optional default-off compatible
// new-repository origination lane (garm-repository-origin/v1). Against stock
// GARM v0.2.2 every review/confirm/status call fails closed with HTTP 501
// without falling back to stock POST or slug adoption.
type tier2RepoOriginConfiguration struct {
	TargetID           string               `json:"target_id"`
	Recipe             string               `json:"recipe"`
	GitHubSource       string               `json:"github_source"`
	Controller         string               `json:"controller"`
	CredentialName     string               `json:"credential_name"`
	CredentialID       uint64               `json:"credential_id"`
	CredentialRevision string               `json:"credential_revision"`
	ForgeEndpoint      string               `json:"forge_endpoint"`
	GitHubHost         string               `json:"github_host"`
	GitHubID           int64                `json:"github_id"`
	GitHubOwnerID      int64                `json:"github_owner_id"`
	Owner              string               `json:"owner"`
	Name               string               `json:"name"`
	WriterTokenFile    string               `json:"writer_token_file"`
	WriterTLS          securefiles.TLSFiles `json:"writer_tls"`
	ServerLeafSHA256   string               `json:"server_leaf_sha256"`
}

func validTier2RepoOriginConfig(a *adminConfiguration) bool {
	if a == nil || a.Tier2RepoOrigin == nil {
		return true
	}
	c := a.Tier2RepoOrigin
	r := a.GarmManagement
	o := a.IncusOnboarding
	if !a.EnableExperimentalManagement || a.ManagementTokenFile == "" || a.EnableExperimentalGarmManagement ||
		!a.EnableIncusSetup || !a.EnableExperimentalOnboardingProbes ||
		o == nil || !o.GuidedEnrollment || a.IncusSetup == nil ||
		r == nil || r.DiscoveryOnly || r.ManagedSupervisor || r.ExperimentalConditionalSettings ||
		r.Endpoint == "" || r.TokenFile == "" || r.Journal == "" || !canonicalTier2StageHex(r.JournalLineage) ||
		a.RepositoryIdentityReview == nil || !a.RepositoryIdentityReview.Valid() ||
		a.RepositoryIdentityReview.GitHubID != c.GitHubID ||
		a.RepositoryIdentityReview.Slug != c.Owner+"/"+c.Name ||
		!admission.ValidOnboardingProfileID(c.TargetID) ||
		!tier2StockForgeLabel(c.ForgeEndpoint) ||
		!canonicalTier2StageHex(c.ServerLeafSHA256) ||
		c.WriterTokenFile == "" || c.WriterTokenFile == r.TokenFile ||
		c.WriterTLS.Key == "" || c.WriterTLS.Key == r.TLS.Key ||
		strings.TrimSpace(c.Recipe) == "" ||
		strings.TrimSpace(c.GitHubSource) == "" ||
		strings.TrimSpace(c.Controller) == "" ||
		strings.TrimSpace(c.CredentialName) == "" ||
		c.CredentialID == 0 ||
		strings.TrimSpace(c.CredentialRevision) == "" ||
		strings.TrimSpace(c.GitHubHost) == "" ||
		c.GitHubID <= 0 || c.GitHubOwnerID <= 0 ||
		strings.TrimSpace(c.Owner) == "" || strings.TrimSpace(c.Name) == "" {
		return false
	}
	if _, ok := a.IncusSetup.Targets[c.TargetID]; !ok {
		return false
	}
	return true
}

type tier2RepoOriginRuntime struct {
	target    string
	registrar *garmmanagement.ReviewedRepositoryOriginRegistrar
}

func buildTier2RepoOriginRuntime(a *adminConfiguration, github *demandobserver.RepositoryIdentityReader, inventoryToken, ledger string) (*tier2RepoOriginRuntime, func(), error) {
	noop := func() {}
	if a == nil || a.Tier2RepoOrigin == nil {
		return nil, noop, nil
	}
	if !validTier2RepoOriginConfig(a) || github == nil {
		return nil, noop, adminview.ErrConfiguration
	}
	r, c := a.GarmManagement, a.Tier2RepoOrigin
	journalAbs, e1 := filepath.Abs(r.Journal)
	ledgerAbs, e2 := filepath.Abs(ledger)
	if e1 != nil || e2 != nil || ledger == "" || journalAbs == ledgerAbs {
		return nil, noop, adminview.ErrConfiguration
	}
	readRaw, err := securefiles.Read(r.TokenFile, 16384)
	if err != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	defer clear(readRaw)
	writeRaw, err := securefiles.Read(c.WriterTokenFile, 16384)
	if err != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	defer clear(writeRaw)
	rt, wt := string(bytes.TrimSpace(readRaw)), string(bytes.TrimSpace(writeRaw))
	if rt == "" || wt == "" || rt == wt || strings.TrimSpace(inventoryToken) == "" ||
		rt == strings.TrimSpace(inventoryToken) || wt == strings.TrimSpace(inventoryToken) {
		return nil, noop, adminview.ErrConfiguration
	}
	for _, p := range []string{a.TokenFile, a.ManagementTokenFile, a.IncusSetup.TokenFile} {
		raw, err := securefiles.Read(p, 256)
		if err != nil {
			return nil, noop, adminview.ErrConfiguration
		}
		value := string(bytes.TrimSpace(raw))
		clear(raw)
		if value == "" || value == rt || value == wt {
			return nil, noop, adminview.ErrConfiguration
		}
	}
	readTLS, err := securefiles.LoadTLS(r.TLS)
	if err != nil || tier2PinStockStageTLS(readTLS, c.ServerLeafSHA256) != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	writeTLS, err := securefiles.LoadTLS(c.WriterTLS)
	if err != nil || tier2PinStockStageTLS(writeTLS, c.ServerLeafSHA256) != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	if len(readTLS.Certificates) != 1 || len(writeTLS.Certificates) != 1 ||
		readTLS.Certificates[0].Leaf == nil || writeTLS.Certificates[0].Leaf == nil ||
		bytes.Equal(readTLS.Certificates[0].Leaf.RawSubjectPublicKeyInfo, writeTLS.Certificates[0].Leaf.RawSubjectPublicKeyInfo) {
		return nil, noop, adminview.ErrConfiguration
	}
	readClient, err := garmapi.NewManagement(garmapi.ManagementConfig{
		Endpoint: r.Endpoint,
		Token:    rt,
		Trust:    readTLS,
	})
	if err != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	originClient, err := garmapi.NewRepositoryOriginClient(garmapi.RepositoryOriginClientConfig{
		Endpoint: r.Endpoint,
		Token:    wt,
		Trust:    writeTLS,
	})
	if err != nil {
		readClient.Close()
		return nil, noop, adminview.ErrConfiguration
	}
	journal, err := garmmanagement.OpenJournal(r.Journal, r.JournalLineage)
	if err != nil {
		originClient.Close()
		readClient.Close()
		return nil, noop, adminview.ErrConfiguration
	}
	manager, err := garmmanagement.New(readClient, journal)
	if err != nil {
		_ = journal.Close()
		originClient.Close()
		readClient.Close()
		return nil, noop, adminview.ErrConfiguration
	}
	registrar, err := garmmanagement.NewReviewedRepositoryOriginRegistrar(manager, originClient, github, garmmanagement.Tier2RepositoryOriginScope{
		Recipe:             c.Recipe,
		GitHubSource:       c.GitHubSource,
		Controller:         c.Controller,
		CredentialName:     c.CredentialName,
		CredentialID:       c.CredentialID,
		CredentialRevision: c.CredentialRevision,
		ForgeEndpoint:      c.ForgeEndpoint,
		GitHubHost:         c.GitHubHost,
		GitHubID:           c.GitHubID,
		GitHubOwnerID:      c.GitHubOwnerID,
		Owner:              c.Owner,
		Name:               c.Name,
	})
	if err != nil {
		_ = journal.Close()
		originClient.Close()
		readClient.Close()
		return nil, noop, adminview.ErrConfiguration
	}
	return &tier2RepoOriginRuntime{
		target:    c.TargetID,
		registrar: registrar,
	}, func() { originClient.Close(); readClient.Close(); _ = journal.Close() }, nil
}
