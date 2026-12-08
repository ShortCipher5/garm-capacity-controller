//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func observerPressureLoopbackTLSFixture(t *testing.T) (securefiles.TLSFiles, *x509.CertPool) {
	t.Helper()
	rootPub, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafPub, leafKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, root, root, rootPub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	certDER, err := x509.CreateCertificate(rand.Reader, leaf, root, leafPub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, kind string, der []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	trust := x509.NewCertPool()
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	trust.AddCert(ca)
	return securefiles.TLSFiles{CA: write("ca.pem", "CERTIFICATE", caDER), Certificate: write("leaf.pem", "CERTIFICATE", certDER), Key: write("key.pem", "PRIVATE KEY", keyDER)}, trust
}

func observerPressureLoopbackConfigFixture(t *testing.T, address string) (observerDashboardConfig, *x509.CertPool) {
	t.Helper()
	c := observerDashboardTLSStageFixture(t)
	inventory, _ := observerDashboardSSHStageFixture(t)
	c.WholeHosts, c.WholeHostKeyFiles = inventory.WholeHosts, inventory.WholeHostKeyFiles
	c.Listen = address
	tlsFiles, roots := observerPressureLoopbackTLSFixture(t)
	c.ServerTLS = tlsFiles
	c.TokenFile = filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(c.TokenFile, []byte("synthetic-loopback-pressure-observer-token-1"), 0600); err != nil {
		t.Fatal(err)
	}
	return c, roots
}

func TestObserverPressureLoopbackTLSFixtureBindsRealSignedStartup(t *testing.T) {
	c, roots := observerPressureLoopbackConfigFixture(t, "127.0.0.1:0")
	raw, bundle, _, expiry := observerPressurePreparedBundleFixture(t)
	proof := combinedObserverPressureApprovalFixture(t, c)
	bundle.reservations = combinedObserverPressureReservationsFixture(t, proof)
	config, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "observer.json")
	if err := os.WriteFile(path, config, 0600); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(config)
	envelope, trust := signObserverPressureBundleFixture(t, bundle, digest, key, expiry)
	canonical := completeObserverPressureArtifactFixture(t, bundle, digest, proof)
	_, expected, err := freezeObserverPressureSignedBundle(bundle, digest)
	if err != nil || sha256.Sum256(canonical) != expected {
		t.Fatalf("full loopback claims did not encode canonical bytes: %v", err)
	}
	prepared, err := prepareSignedObserverPressureWithStartupIdentities(t.Context(), path, &observerSignedPressureLaunchInput{
		manifest: raw, envelope: envelope, bundle: bundle, trust: trust,
	})
	if err != nil || prepared == nil {
		t.Fatalf("signed startup did not retain loopback credentials: %v", err)
	}
	loaded, err := loadObserverDashboardTLS(observerDashboardTLSSlot{role: observerTLSDashboard}, c.ServerTLS, prepared.tls)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(loaded.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.1"}); err != nil {
		t.Fatalf("strict loopback certificate verification: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.2"}); err == nil {
		t.Fatal("fixture certificate authorized a different loopback address")
	}
}
