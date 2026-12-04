//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"path/filepath"

	"filippo.io/edwards25519"
	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
)

// Files come from private deployment configuration under trusted ancestors;
// they contain public verification material only, and cannot select its pin.
type observerPressureTrustInput struct {
	host                   string
	monitoring             enrolledmonitoring.OptIn
	transport              sshinventory.PressureOptIn
	enrollmentReviewerFile string
	observerReviewerFile   string
}

// Pins must already be authenticated out of band by deployment for both
// independent roles and this exact host. File contents cannot supply them.
type observerPressureTrustPins struct {
	enrollmentReviewer string
	observerReviewer   string
}

// loadObserverPressureTrust resolves a finite set of already-approved options,
// verifies public keys against separately held expectations, and reuses the
// exact cross-role preflight. It contacts no issuers, reads no SSH private
// keys, and creates no review, poller, startup configuration or authority.
func loadObserverPressureTrust(input []observerPressureTrustInput, expected map[string]observerPressureTrustPins, reservedSPKIs, reservedAliases []string) ([]observerPressureCohort, error) {
	if len(input) > maxObserverPressureCohorts || len(input) != len(expected) {
		return nil, gatewayrpc.ErrConfiguration
	}
	seen := make(map[string]bool, len(input))
	// Refuse unmatched hosts or missing independent pins for the entire set
	// before opening any key file. No fallback to keys supplied by another host.
	for _, in := range input {
		pins, ok := expected[in.host]
		if !ok || seen[in.host] || !observerPressureHostID.MatchString(in.host) ||
			in.monitoring.Enrollment.HostID != in.host || !in.monitoring.Enabled || !in.transport.Enabled ||
			!observerPressurePin(pins.enrollmentReviewer) || !observerPressurePin(pins.observerReviewer) ||
			pins.enrollmentReviewer == pins.observerReviewer {
			return nil, gatewayrpc.ErrConfiguration
		}
		seen[in.host] = true
	}
	cohorts := make([]observerPressureCohort, 0, len(input))
	for _, in := range input {
		pins := expected[in.host]
		enrollment, err := loadObserverPressurePublicKey(in.enrollmentReviewerFile, pins.enrollmentReviewer)
		if err != nil {
			return nil, err
		}
		observer, err := loadObserverPressurePublicKey(in.observerReviewerFile, pins.observerReviewer)
		if err != nil {
			return nil, err
		}
		cohorts = append(cohorts, observerPressureCohort{
			host: in.host, monitoring: in.monitoring, transport: in.transport,
			enrollmentReviewer: enrollment, observerReviewer: observer,
		})
	}
	return freezeObserverPressureCohorts(cohorts, reservedSPKIs, reservedAliases)
}

// Only a single canonical Ed25519 SubjectPublicKeyInfo DER object is accepted.
// No PEM, certificate, private key, raw key, or trailing bytes.
func loadObserverPressurePublicKey(path, expectedPin string) (ed25519.PublicKey, error) {
	// securefiles.Read checks owner-only regular files without following a
	// final symlink. Trusted deployment still owns every ancestor directory.
	const maxSPKIDER = 64 // Canonical Ed25519 SubjectPublicKeyInfo is 44 bytes.
	if !observerPressurePin(expectedPin) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, gatewayrpc.ErrConfiguration
	}
	raw, err := securefiles.Read(path, maxSPKIDER)
	if err != nil {
		return nil, gatewayrpc.ErrConfiguration
	}
	key, err := x509.ParsePKIXPublicKey(raw)
	public, ok := key.(ed25519.PublicKey)
	if err != nil || !ok || observerPressureReviewerPin(public) != expectedPin {
		return nil, gatewayrpc.ErrConfiguration
	}
	canonical, err := x509.MarshalPKIXPublicKey(public)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, gatewayrpc.ErrConfiguration
	}
	return bytes.Clone(public), nil
}

// observerPressurePrimeOrderKey accepts a canonical, nonidentity point in
// the Ed25519 prime-order subgroup. ASN.1 SPKI parsing only validates the
// envelope, and Edwards decoding alone allows aliases and mixed order.
func observerPressurePrimeOrderKey(key ed25519.PublicKey) bool {
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	p, err := new(edwards25519.Point).SetBytes(key)
	if err != nil || !bytes.Equal(p.Bytes(), key) || p.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return false
	}

	// Clearing the cofactor removes any torsion component. Inverting 8
	// modulo the prime order recovers only the original prime-order
	// component, so equality with p also rejects mixed-order points.
	eightBytes := [32]byte{8}
	eight, err := edwards25519.NewScalar().SetCanonicalBytes(eightBytes[:])
	if err != nil {
		return false
	}
	inverseEight := edwards25519.NewScalar().Invert(eight)
	cleared := new(edwards25519.Point).MultByCofactor(p)
	return new(edwards25519.Point).ScalarMult(inverseEight, cleared).Equal(p) == 1
}
