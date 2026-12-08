package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func repositoryCatalogTestConfig(t *testing.T) *adminConfiguration {
	t.Helper()
	fixture := credentials(t)
	pinFile := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		fingerprint := sha256.Sum256(data)
		return hex.EncodeToString(fingerprint[:])
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signerFile := filepath.Join(t.TempDir(), "dedicated-app.pem")
	if err := os.WriteFile(signerFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600); err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(der)
	return &adminConfiguration{
		Listen: "127.0.0.1:9443", TLS: fixture.serverFiles, EnableRepositoryCatalog: true,
		RepositoryCatalog: &repositoryCatalogConfiguration{
			AppID: 14, InstallationID: 43, OwnerID: 100, OwnerType: "Organization",
			SignerKeyFile: signerFile, SignerPublicKeySHA256: hex.EncodeToString(fingerprint[:]),
			GitHubCAFile: fixture.otherFiles.CA, GitHubCABundleSHA256: pinFile(fixture.otherFiles.CA),
		},
	}
}

func testRepositoryCatalogTLS(t *testing.T, a *adminConfiguration) *tls.Config {
	t.Helper()
	config, err := securefiles.LoadTLS(a.TLS)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func TestRepositoryCatalogBuildIsLocalAndDefaultOff(t *testing.T) {
	for _, a := range []*adminConfiguration{nil, {}} {
		if source, err := buildRepositoryCatalog(a, nil, nil); err != nil || source != nil {
			t.Fatal("default plumbing unexpectedly installed")
		}
	}
	a := repositoryCatalogTestConfig(t)
	actualTLS := testRepositoryCatalogTLS(t, a)
	source, err := buildRepositoryCatalog(a, actualTLS, actualTLS)
	if err != nil || source == nil {
		t.Fatal("valid dedicated pinned file setup failed", err)
	}
	// Constructing the source only reads local inputs. Never call Mint here.
	source.CloseIdleConnections()
	missing := *a
	missing.RepositoryCatalog = nil
	for _, test := range []struct {
		name   string
		change func(*adminConfiguration, *repositoryCatalogConfiguration)
	}{
		{"absent opt-in", func(a *adminConfiguration, _ *repositoryCatalogConfiguration) { a.EnableRepositoryCatalog = false }},
		{"non-loopback", func(a *adminConfiguration, _ *repositoryCatalogConfiguration) { a.Listen = "0.0.0.0:9443" }},
		{"wrong signer hash", func(_ *adminConfiguration, c *repositoryCatalogConfiguration) {
			c.SignerPublicKeySHA256 = strings.Repeat("a", 64)
		}},
		{"wrong CA hash", func(_ *adminConfiguration, c *repositoryCatalogConfiguration) {
			c.GitHubCABundleSHA256 = strings.Repeat("b", 64)
		}},
		{"wrong app identity", func(_ *adminConfiguration, c *repositoryCatalogConfiguration) { c.AppID = 0 }},
		{"unknown account type", func(_ *adminConfiguration, c *repositoryCatalogConfiguration) { c.OwnerType = "Enterprise" }},
		{"relative key path", func(_ *adminConfiguration, c *repositoryCatalogConfiguration) { c.SignerKeyFile = "signer.pem" }},
		{"private key reused as admin secret", func(a *adminConfiguration, c *repositoryCatalogConfiguration) { a.TokenFile = c.SignerKeyFile }},
	} {
		t.Run(test.name, func(t *testing.T) {
			copyA, copyCatalog := *a, *a.RepositoryCatalog
			copyA.RepositoryCatalog = &copyCatalog
			test.change(&copyA, &copyCatalog)
			if source, err := buildRepositoryCatalog(&copyA, actualTLS, actualTLS); err == nil || source != nil {
				t.Fatal("unreviewed private configuration activated")
			}
		})
	}
	if source, err := buildRepositoryCatalog(&missing, actualTLS, actualTLS); err == nil || source != nil {
		t.Fatal("opt-in with no dedicated source enabled")
	}
}

func TestRepositoryCatalogRefusesUntrustedPrivateFile(t *testing.T) {
	a := repositoryCatalogTestConfig(t)
	actualTLS := testRepositoryCatalogTLS(t, a)
	keyPath := a.RepositoryCatalog.SignerKeyFile
	link := filepath.Join(t.TempDir(), "symlinked-signing-key.pem")
	if err := os.Symlink(keyPath, link); err != nil {
		t.Fatal(err)
	}
	a.RepositoryCatalog.SignerKeyFile = link
	if source, err := buildRepositoryCatalog(a, actualTLS, actualTLS); err == nil || source != nil {
		t.Fatal("symlink was used as private signing key")
	}
	a.RepositoryCatalog.SignerKeyFile = keyPath
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	if source, err := buildRepositoryCatalog(a, actualTLS, actualTLS); err == nil || source != nil {
		t.Fatal("non-owner-only private key was accepted")
	}
}

func TestRepositoryCatalogRefusesActualTLSKeyUnderDistinctPaths(t *testing.T) {
	a := repositoryCatalogTestConfig(t)
	other := testRepositoryCatalogTLS(t, a)
	if source, err := buildRepositoryCatalog(a, other, nil); err == nil || source != nil {
		t.Fatal("enabled without the actual provider gateway leaf")
	}
	if source, err := buildRepositoryCatalog(a, nil, other); err == nil || source != nil {
		t.Fatal("enabled without the actual admin TLS leaf")
	}
	raw, err := os.ReadFile(a.RepositoryCatalog.SignerKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	key, err := parsedRepositoryCatalogKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	copied := filepath.Join(d, "tls-key-not-the-configured-app-path.pem")
	if err := os.WriteFile(copied, raw, 0600); err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Hour)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(3), NotBefore: expiry.Add(-2 * time.Hour), NotAfter: expiry,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		DNSNames: []string{"fixture.invalid"},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(d, "tls-leaf.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	TLS, err := securefiles.LoadTLS(securefiles.TLSFiles{CA: certFile, Certificate: certFile, Key: copied})
	if err != nil {
		t.Fatal(err)
	}
	if source, err := buildRepositoryCatalog(a, TLS, other); err == nil || source != nil {
		t.Fatal("same key in a distinct admin TLS file enabled catalog")
	}
	if source, err := buildRepositoryCatalog(a, other, TLS); err == nil || source != nil {
		t.Fatal("same key in a distinct gateway TLS file enabled catalog")
	}
}
