//go:build linux

package admission

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRenewalCertificateScope(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key := func() ed25519.PrivateKey {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	issue := func(c, parent *x509.Certificate, subject, signer ed25519.PrivateKey) (*x509.Certificate, string) {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, c, parent, subject.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "cert.pem")
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		return cert, path
	}
	pair := func(role string, server, replace bool) (RenewalCertificate, RenewalPin) {
		issuer, service := key(), key()
		usage := x509.ExtKeyUsageClientAuth
		if server {
			usage = x509.ExtKeyUsageServerAuth
		}
		generation := func(serial int64, end time.Time) (string, string) {
			root := &x509.Certificate{
				Subject: pkix.Name{CommonName: "fixture issuer"}, SerialNumber: big.NewInt(serial),
				NotBefore: now.Add(-3 * time.Hour), NotAfter: end,
				BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
			}
			ca, caPath := issue(root, root, issuer, issuer)
			leaf := &x509.Certificate{
				Subject: pkix.Name{CommonName: role}, SerialNumber: big.NewInt(serial + 1),
				NotBefore: root.NotBefore, NotAfter: end.Add(10 * time.Minute),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			}
			_, leafPath := issue(leaf, ca, service, issuer)
			return leafPath, caPath
		}
		r := RenewalCertificate{Role: role}
		r.Previous, r.PreviousCA = generation(1, now.Add(-time.Hour))
		if replace {
			issuer = key()
		}
		r.Installed, r.InstalledCA = generation(3, now.Add(time.Hour))
		p, err := r.inspect(now, server)
		if err != nil || p.Installed == p.Previous || !p.ValidUntil.Equal(now.Add(time.Hour)) ||
			(p.PreviousCAKey != p.InstalledCAKey) != replace || p.LeafKey != renewalKeyDigest(service.Public()) {
			t.Fatalf("invalid renewal for %s: %v", role, err)
		}
		return r, p
	}
	r, writer := pair("writer", true, true)
	other, client := pair("gateway", false, false)
	reject := func(c RenewalCertificate, at time.Time, server bool) {
		t.Helper()
		if _, err := c.inspect(at, server); err == nil {
			t.Fatal("accepted invalid certificate transition")
		}
	}
	reject(r, now, false)
	reject(r, writer.ValidUntil, true)
	reject(r, now.Add(-4*time.Hour), true)
	bad := r
	bad.InstalledCA = other.InstalledCA
	reject(bad, now, true)
	bad = r
	bad.Installed, bad.InstalledCA = other.Installed, other.InstalledCA
	reject(bad, now, false)
	bad.Installed, bad.InstalledCA = r.Previous, r.PreviousCA
	reject(bad, now, true)

	pins := []RenewalPin{writer, client}
	plan := DIRRenewalPlan{Pins: pins}
	if !plan.MatchesCertificates([]RenewalCertificate{other, r}) {
		t.Fatal("reordered certificate proofs refused")
	}
	substitute := r
	substitute.PreviousCA = r.InstalledCA
	for _, replay := range [][]RenewalCertificate{nil, {r}, {r, r}, {bad, other}, {other, substitute}} {
		if plan.MatchesCertificates(replay) {
			t.Fatal("accepted incomplete or changed certificate replay")
		}
	}
	fence := renewalKeyDigest(key().Public())
	if !separateRenewalKeys(pins, fence) {
		t.Fatal("distinct role keys refused")
	}
	for _, k := range []string{writer.LeafKey, writer.PreviousCAKey, writer.InstalledCAKey} {
		if separateRenewalKeys(pins, k) {
			t.Fatal("fence overlaps a service or issuer key")
		}
		for _, field := range []*string{&pins[1].LeafKey, &pins[1].PreviousCAKey, &pins[1].InstalledCAKey} {
			*field = k
			if separateRenewalKeys(pins, fence) {
				t.Fatal("cross-role key reuse accepted")
			}
			pins[1] = client
		}
	}
}
