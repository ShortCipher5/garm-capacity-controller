package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"path/filepath"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/githubappcatalog"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// The signer and GitHub roots are dedicated private files, not inline values,
// environment credentials, the GARM password, or the generic observer token.
type repositoryCatalogConfiguration struct {
	AppID                 int64  `json:"app_id"`
	InstallationID        int64  `json:"installation_id"`
	OwnerID               int64  `json:"owner_id"`
	OwnerType             string `json:"owner_type"`
	SignerKeyFile         string `json:"signer_key_file"`
	SignerPublicKeySHA256 string `json:"signer_public_key_sha256"`
	GitHubCAFile          string `json:"github_ca_file"`
	GitHubCABundleSHA256  string `json:"github_ca_bundle_sha256"`
}

func pinnedCatalogFileName(path string) bool {
	return len(path) <= 4096 && filepath.IsAbs(path) && filepath.Clean(path) == path &&
		!strings.ContainsAny(path, "\x00\r\n")
}

func validCatalogDigest(pin string) bool {
	data, err := hex.DecodeString(pin)
	return err == nil && len(data) == sha256.Size && strings.ToLower(pin) == pin &&
		subtle.ConstantTimeCompare(data, make([]byte, sha256.Size)) != 1
}

func matchesCatalogDigest(data []byte, pin string) bool {
	if !validCatalogDigest(pin) {
		return false
	}
	want, _ := hex.DecodeString(pin)
	got := sha256.Sum256(data)
	return subtle.ConstantTimeCompare(got[:], want) == 1
}

func validateRepositoryCatalogConfig(a *adminConfiguration) error {
	if a == nil {
		return nil
	}
	v := a.RepositoryCatalog
	if a.EnableRepositoryCatalog != (v != nil) {
		return adminview.ErrConfiguration
	}
	if v == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(a.Listen)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() ||
		v.AppID <= 0 || v.InstallationID <= 0 || v.OwnerID <= 0 ||
		(v.OwnerType != "User" && v.OwnerType != "Organization") ||
		!pinnedCatalogFileName(v.SignerKeyFile) || !pinnedCatalogFileName(v.GitHubCAFile) ||
		v.SignerKeyFile == v.GitHubCAFile || v.SignerKeyFile == a.TLS.Key ||
		v.SignerKeyFile == a.TokenFile || v.SignerKeyFile == a.ManagementTokenFile ||
		!validCatalogDigest(v.SignerPublicKeySHA256) || !validCatalogDigest(v.GitHubCABundleSHA256) {
		return adminview.ErrConfiguration
	}
	return nil
}

// buildRepositoryCatalog reads only local private configuration. The GitHub
// installation/owner pins are verified against GitHub at an authorized read,
// never in startup or check-config. This does not register a background job.
func buildRepositoryCatalog(a *adminConfiguration, adminTLS, gatewayTLS *tls.Config) (*githubappcatalog.Issuer, error) {
	if err := validateRepositoryCatalogConfig(a); err != nil {
		return nil, err
	}
	if a == nil || a.RepositoryCatalog == nil {
		return nil, nil
	}
	v := a.RepositoryCatalog
	raw, err := securefiles.Read(v.SignerKeyFile, 16<<10)
	if err != nil {
		return nil, adminview.ErrConfiguration
	}
	defer clear(raw)
	key, err := parsedRepositoryCatalogKey(raw)
	if err != nil {
		return nil, adminview.ErrConfiguration
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil || !matchesCatalogDigest(der, v.SignerPublicKeySHA256) {
		return nil, adminview.ErrConfiguration
	}
	// A copied/hard-linked key is still the same identity. Compare canonical
	// SPKIs of both actual TLS leaves, not file paths or raw PEM encodings.
	for _, certs := range []*tls.Config{adminTLS, gatewayTLS} {
		leaf, e := repositoryCatalogTLSLeafSPKI(certs)
		if e != nil || bytes.Equal(der, leaf) {
			return nil, adminview.ErrConfiguration
		}
	}
	ca, err := securefiles.Read(v.GitHubCAFile, 1<<20)
	if err != nil || !matchesCatalogDigest(ca, v.GitHubCABundleSHA256) {
		return nil, adminview.ErrConfiguration
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, adminview.ErrConfiguration
	}
	binding := githubappcatalog.Binding{AppID: v.AppID, InstallationID: v.InstallationID, OwnerID: v.OwnerID, OwnerType: v.OwnerType}
	issuer, err := githubappcatalog.New(binding, &key.PublicKey, func(ctx context.Context, digest [sha256.Size]byte) ([]byte, error) {
		if ctx.Err() != nil {
			return nil, adminview.ErrConfiguration
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil || ctx.Err() != nil {
			return nil, adminview.ErrConfiguration
		}
		return sig, nil
	}, roots)
	if err != nil {
		return nil, adminview.ErrConfiguration
	}
	return issuer, nil
}

func repositoryCatalogTLSLeafSPKI(config *tls.Config) ([]byte, error) {
	if config == nil || len(config.Certificates) != 1 || len(config.Certificates[0].Certificate) == 0 {
		return nil, adminview.ErrConfiguration
	}
	leaf, err := x509.ParseCertificate(config.Certificates[0].Certificate[0])
	if err != nil {
		return nil, adminview.ErrConfiguration
	}
	return x509.MarshalPKIXPublicKey(leaf.PublicKey)
}

func parsedRepositoryCatalogKey(raw []byte) (*rsa.PrivateKey, error) {
	raw = bytes.TrimSpace(raw)
	heading, _, _ := bytes.Cut(raw, []byte{'\n'})
	block, more := pem.Decode(raw)
	if block == nil || strings.TrimSuffix(string(heading), "\r") != "-----BEGIN "+block.Type+"-----" ||
		len(block.Headers) != 0 || len(bytes.TrimSpace(more)) != 0 {
		return nil, adminview.ErrConfiguration
	}
	defer clear(block.Bytes)
	var key *rsa.PrivateKey
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		key, _ = parsed.(*rsa.PrivateKey)
	default:
		return nil, adminview.ErrConfiguration
	}
	if err != nil || key == nil || len(key.Primes) != 2 || key.N.BitLen() < 2048 ||
		key.N.BitLen() > 4096 || key.E != 65537 || key.Validate() != nil {
		return nil, adminview.ErrConfiguration
	}
	return key, nil
}
