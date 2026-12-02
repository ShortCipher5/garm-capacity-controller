package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"path/filepath"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type stockRepositoryConfig struct {
	Pool                  *garmmanagement.StockRepositoryPoolRecipe `json:"disabled_pool,omitempty"`
	Recipe                garmapi.StockRepositoryRecipe             `json:"recipe"`
	RecipeRevision        string                                    `json:"recipe_revision"`
	BudgetRevision        string                                    `json:"budget_revision"`
	WebhookSecretFile     string                                    `json:"webhook_secret_file"`
	WebhookPreprovisioned bool                                      `json:"webhook_preprovisioned"`
	StockRelease          string                                    `json:"stock_release"`
}

func stockRepositoryConfiguration(a *adminConfiguration) error {
	m := a.GarmManagement
	if m == nil || m.StockRepository == nil {
		return nil
	}
	v := m.StockRepository
	if m.TokenFile != "" && a.RepositoryCatalog != nil && filepath.Clean(m.TokenFile) == a.RepositoryCatalog.InstallationTokenFile {
		return adminview.ErrConfiguration
	}
	if a.RepositoryCatalog == nil || !a.EnableExperimentalManagement || !a.EnableExperimentalGarmManagement ||
		m.ManagedSupervisor || m.DiscoveryOnly || !m.ExclusiveSettingsWriter || !m.QualifiedAdmissionRouting ||
		!v.Recipe.Valid() || !v.WebhookPreprovisioned || v.StockRelease != "v0.2.2" ||
		!filepath.IsAbs(v.WebhookSecretFile) || filepath.Clean(v.WebhookSecretFile) != v.WebhookSecretFile {
		return adminview.ErrConfiguration
	}
	for _, s := range []string{v.RecipeRevision, v.BudgetRevision} {
		b, e := hex.DecodeString(s)
		if e != nil || len(b) != 32 || hex.EncodeToString(b) != s {
			return adminview.ErrConfiguration
		}
	}
	if v.Pool != nil {
		if _, e := v.Pool.Canonical(); e != nil {
			return adminview.ErrConfiguration
		}
		approved := false
		for _, p := range m.Providers {
			if p == v.Pool.Spec.ProviderName {
				approved = true
			}
		}
		if !approved {
			return adminview.ErrConfiguration
		}
	}
	for _, path := range []string{a.TokenFile, a.ManagementTokenFile, a.RepositoryCatalog.InstallationTokenFile, m.TokenFile, m.TLS.Key, m.TLS.Certificate, m.TLS.CA, m.Journal} {
		if path != "" && filepath.Clean(path) == v.WebhookSecretFile {
			return adminview.ErrConfiguration
		}
	}
	return nil
}

func stockRepositoryWriter(a *adminConfiguration, c *garmapi.ManagementClient, active [][]byte) (*garmmanagement.StockRepositoryWriter, func(), error) {
	noop := func() {}
	if stockRepositoryConfiguration(a) != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	catalog, e := repoCatalogFor(a)
	if e != nil {
		return nil, noop, e
	}
	cfg := a.GarmManagement.StockRepository
	// Save the actual already-loaded role snapshots. File rotation cannot
	// cause the resolver to stop comparing what a live handler accepts.
	fixed := make([][]byte, len(active))
	for i, value := range active {
		fixed[i] = bytes.Clone(value)
	}
	resolve := stockWebhookResolver(cfg.WebhookSecretFile, fixed, []string{
		a.RepositoryCatalog.InstallationTokenFile, a.GarmManagement.TokenFile, a.TokenFile, a.ManagementTokenFile,
	})
	writer, e := garmmanagement.NewStockRepositoryWriter(c, catalog, cfg.Recipe, cfg.BudgetRevision, cfg.RecipeRevision, resolve)
	if e != nil {
		catalog.Close()
		return nil, noop, adminview.ErrConfiguration
	}
	if cfg.Pool != nil && writer.SetPoolRecipe(*cfg.Pool) != nil {
		catalog.Close()
		return nil, noop, adminview.ErrConfiguration
	}
	return writer, catalog.Close, nil
}

// stockWebhookSecretShape keeps browser tokens and GitHub installation tokens
// out of this role by construction. Configure this complete string as the
// upstream webhook secret. Bare random hex is NOT accepted here.
func stockWebhookSecretShape(v []byte) bool {
	const label = "garm-repo-hook-v1:"
	if len(v) != len(label)+64 || !bytes.HasPrefix(v, []byte(label)) {
		return false
	}
	b, e := hex.DecodeString(string(v[len(label):]))
	return e == nil && hex.EncodeToString(b) == string(v[len(label):])
}
func stockWebhookResolver(path string, active [][]byte, rolePaths []string) garmmanagement.WebhookSecretResolver {
	return func(ctx context.Context) (string, error) {
		if e := ctx.Err(); e != nil {
			return "", e
		}
		raw, e := securefiles.Read(path, 1025)
		secret := bytes.TrimSpace(raw)
		if e != nil || !stockWebhookSecretShape(secret) {
			return "", adminview.ErrConfiguration
		}
		for _, value := range active {
			if subtle.ConstantTimeCompare(secret, bytes.TrimSpace(value)) == 1 {
				return "", adminview.ErrConfiguration
			}
		}
		// Fail closed if an active role is unavailable or if configuration copied
		// bytes/hardlinked the files. Read only via the owner-private loader.
		for _, role := range rolePaths {
			if role == "" {
				continue
			}
			value, e := securefiles.Read(role, 16384)
			if e != nil || subtle.ConstantTimeCompare(secret, bytes.TrimSpace(value)) == 1 {
				return "", adminview.ErrConfiguration
			}
		}
		return string(secret), nil
	}
}

func githubInstallationCredentialShape(v []byte) bool {
	if len(v) < 20 || len(v) > 1024 || !bytes.HasPrefix(v, []byte("ghs_")) {
		return false
	}
	for _, b := range v[4:] {
		if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') && (b < '0' || b > '9') && b != '_' && b != '-' {
			return false
		}
	}
	return true
}
