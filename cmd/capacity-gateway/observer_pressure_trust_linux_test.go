//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/edwards25519"
	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

func writePressureReviewerFixture(t *testing.T, raw []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "public.der")
	if err := os.WriteFile(path, raw, mode); err != nil {
		t.Fatal(err)
	}
	// Make permission cases deterministic even under a restrictive umask.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func pressureReviewerFixtureDER(t *testing.T, public ed25519.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pressureTrustInputFixture(t *testing.T) (observerPressureTrustInput, observerPressureTrustPins) {
	t.Helper()
	c := observerPressureFixture(t, "test", "192.0.2.10", 10)
	in := observerPressureTrustInput{
		host: c.host, monitoring: c.monitoring, transport: c.transport,
		enrollmentReviewerFile: writePressureReviewerFixture(t, pressureReviewerFixtureDER(t, c.enrollmentReviewer), 0600),
		observerReviewerFile:   writePressureReviewerFixture(t, pressureReviewerFixtureDER(t, c.observerReviewer), 0600),
	}
	pins := observerPressureTrustPins{
		enrollmentReviewer: observerPressureReviewerPin(c.enrollmentReviewer),
		observerReviewer:   observerPressureReviewerPin(c.observerReviewer),
	}
	return in, pins
}

func TestObserverPressureTrustLoadsOnlySpecifiedPublicRoleKeys(t *testing.T) {
	in, pins := pressureTrustInputFixture(t)
	out, err := loadObserverPressureTrust([]observerPressureTrustInput{in}, map[string]observerPressureTrustPins{in.host: pins}, nil, nil)
	if err != nil || len(out) != 1 {
		t.Fatalf("valid public trust files refused: %v", err)
	}
	c := out[0]
	if c.host != in.host || c.monitoring != in.monitoring || c.transport != in.transport ||
		observerPressureReviewerPin(c.enrollmentReviewer) != pins.enrollmentReviewer ||
		observerPressureReviewerPin(c.observerReviewer) != pins.observerReviewer {
		t.Fatal("trust loader changed approved enrollment or role binding")
	}
	// Trust anchors merely allow verification. They cannot mint a review.
	p, err := enrolledmonitoring.NewPressureProjection(c.monitoring, c.enrollmentReviewer, c.observerReviewer)
	if err != nil {
		t.Fatal(err)
	}
	if review, err := p.Current(t.Context(), in.host); review.Allowed || !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
		t.Fatal("loading public material produced a live review")
	}
	if empty, err := loadObserverPressureTrust(nil, nil, nil, nil); len(empty) != 0 || err != nil {
		t.Fatal("empty deployment did not stay dormant")
	}
}

func TestObserverPressureTrustRefusesSubstitutionsAndUnreviewedCohorts(t *testing.T) {
	in, pins := pressureTrustInputFixture(t)
	reject := func(in []observerPressureTrustInput, expected map[string]observerPressureTrustPins, reserved []string) {
		t.Helper()
		got, err := loadObserverPressureTrust(in, expected, reserved, nil)
		if got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
			t.Fatalf("unreviewed or substituted trust accepted: %v", err)
		}
	}
	known := map[string]observerPressureTrustPins{in.host: pins}
	reject([]observerPressureTrustInput{in}, nil, nil)
	reject(nil, known, nil)
	reject([]observerPressureTrustInput{in}, map[string]observerPressureTrustPins{"other": pins}, nil)
	reject([]observerPressureTrustInput{in, in}, map[string]observerPressureTrustPins{in.host: pins, "other": pins}, nil)
	reject([]observerPressureTrustInput{in}, map[string]observerPressureTrustPins{
		in.host: {enrollmentReviewer: pins.enrollmentReviewer},
	}, nil)
	reject([]observerPressureTrustInput{in}, map[string]observerPressureTrustPins{
		in.host: {enrollmentReviewer: pins.enrollmentReviewer, observerReviewer: pins.enrollmentReviewer},
	}, nil)
	reject([]observerPressureTrustInput{in}, known, []string{pins.observerReviewer})
	swapped := in
	swapped.enrollmentReviewerFile, swapped.observerReviewerFile = in.observerReviewerFile, in.enrollmentReviewerFile
	reject([]observerPressureTrustInput{swapped}, known, nil)
	reject([]observerPressureTrustInput{in}, map[string]observerPressureTrustPins{
		in.host: {enrollmentReviewer: pins.observerReviewer, observerReviewer: pins.enrollmentReviewer},
	}, nil)
	oneFile := in
	oneFile.observerReviewerFile = in.enrollmentReviewerFile
	reject([]observerPressureTrustInput{oneFile}, known, nil)
}

func TestObserverPressureTrustRefusesNoncanonicalOrUnprotectedFiles(t *testing.T) {
	pk := observerPressureFixturePublicKey(240)
	pin := observerPressureReviewerPin(pk)
	der := pressureReviewerFixtureDER(t, pk)
	ok := writePressureReviewerFixture(t, der, 0600)
	link := filepath.Join(t.TempDir(), "link.der")
	if err := os.Symlink(ok, link); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"missing":           filepath.Join(t.TempDir(), "absent.der"),
		"relative":          "public.der",
		"noncanonical-path": filepath.Dir(ok) + "/./" + filepath.Base(ok),
		"symlink":           link,
		"directory":         t.TempDir(),
		"group-readable":    writePressureReviewerFixture(t, der, 0640),
		"trailing-data":     writePressureReviewerFixture(t, append(bytes.Clone(der), 0), 0600),
		"raw-ed25519":       writePressureReviewerFixture(t, pk, 0600),
		"oversized":         writePressureReviewerFixture(t, bytes.Repeat([]byte{1}, 65), 0600),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := loadObserverPressurePublicKey(path, pin)
			if got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatalf("invalid public anchor accepted: %v", err)
			}
		})
	}
	for _, malformed := range []string{"", strings.Repeat("0", 64), strings.ToUpper(pin)} {
		if got, err := loadObserverPressurePublicKey(ok, malformed); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
			t.Fatalf("invalid pin accepted: %v", err)
		}
	}
}

func TestObserverPressureTrustRejectsInvalidEdwardsPointsEvenWithExactPins(t *testing.T) {
	identity := edwards25519.NewIdentityPoint().Bytes()
	signAlias := bytes.Clone(identity)
	signAlias[31] = 0x80 // x = 0 must not have the negative sign bit.
	orderTwo := bytes.Repeat([]byte{0xff}, ed25519.PublicKeySize)
	orderTwo[0], orderTwo[31] = 0xec, 0x7f // y = p - 1, x = 0.
	torsion, err := new(edwards25519.Point).SetBytes(orderTwo)
	if err != nil {
		t.Fatal(err)
	}
	mixed := new(edwards25519.Point).Add(edwards25519.NewGeneratorPoint(), torsion)
	// This point passes a nonidentity cofactor-only screen, but is not
	// in the prime-order subgroup.
	if new(edwards25519.Point).MultByCofactor(mixed).Equal(edwards25519.NewIdentityPoint()) == 1 {
		t.Fatal("fixture has no prime-order component")
	}
	yAlias := bytes.Clone(orderTwo)
	yAlias[0] = 0xee // y = p + 1 is a noncanonical encoding of y = 1.
	for name, value := range map[string][]byte{
		"identity":               identity,
		"noncanonical-zero-sign": signAlias,
		"noncanonical-y":         yAlias,
		"order-two":              orderTwo,
		"mixed-order":            mixed.Bytes(),
		"off-curve":              append([]byte{2}, make([]byte, ed25519.PublicKeySize-1)...),
	} {
		t.Run(name, func(t *testing.T) {
			key := ed25519.PublicKey(value)
			der := pressureReviewerFixtureDER(t, key)
			pin := observerPressureDERPin(key) // Exact SPKI hash without point validation.
			if pin == "" {
				t.Fatal("fixture is not marshalable SPKI")
			}
			path := writePressureReviewerFixture(t, der, 0600)
			if out, err := loadObserverPressurePublicKey(path, pin); out != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatalf("an exact pin accepted a malformed or wrong-order point: %v", err)
			}

			cohort := observerPressureFixture(t, "test", "192.0.2.10", 10)
			cohort.enrollmentReviewer = key
			if out, err := freezeObserverPressureCohorts([]observerPressureCohort{cohort}, nil, nil); out != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatalf("typed preflight bypassed reviewer point validation: %v", err)
			}
		})
	}
}
