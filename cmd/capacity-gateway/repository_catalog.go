package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"path/filepath"
)

type repositoryCatalogConfig struct {
	InstallationTokenFile string  `json:"installation_token_file"`
	AllowedOwnerIDs       []int64 `json:"allowed_owner_ids"`
}

func repoCatalogFor(a *adminConfiguration) (*demandrepair.InstallationCatalog, error) {
	c := a.RepositoryCatalog
	if c == nil || !filepath.IsAbs(c.InstallationTokenFile) || filepath.Clean(c.InstallationTokenFile) != c.InstallationTokenFile || c.InstallationTokenFile == a.TokenFile || c.InstallationTokenFile == a.ManagementTokenFile {
		return nil, adminview.ErrConfiguration
	}
	roots, e := x509.SystemCertPool()
	if e != nil || roots == nil {
		return nil, adminview.ErrConfiguration
	}
	file := c.InstallationTokenFile
	// No auth grant is minted here. The operator provides a rotating installation
	// token via a private file, re-read on each explicit discovery request.
	return demandrepair.NewOwnerInstallationCatalog("https://api.github.com", "github.com", "installation", func(ctx context.Context, _ string) (string, error) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		v, e := securefiles.Read(file, 16384)
		if e != nil {
			return "", adminview.ErrConfiguration
		}
		v = bytes.TrimSpace(v)
		if !githubInstallationCredentialShape(v) {
			return "", adminview.ErrConfiguration
		}
		return string(v), nil
	}, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, c.AllowedOwnerIDs)
}
