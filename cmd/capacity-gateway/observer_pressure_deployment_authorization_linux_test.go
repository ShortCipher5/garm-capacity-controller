//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

func observerPressureDeploymentSignatureFixture(t *testing.T) (observerPressureDeploymentAuthorization, observerPressureDeploymentTrust, [sha256.Size]byte, time.Time, ed25519.PrivateKey) {
	t.Helper()
	now := time.Unix(1_800_000_000, 0).UTC()
	bundle := sha256.Sum256([]byte("fixture: exact validated deployment bundle"))
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{88}, ed25519.SeedSize))
	authorization := observerPressureDeploymentAuthorization{
		Version:    observerPressureDeploymentAuthorizationVersion,
		Deployment: "fixture-deployment", Environment: "isolated-pilot", Epoch: 12,
		NotBeforeUnix: now.Unix(), ExpiresUnix: now.Add(time.Hour).Unix(),
		BundleSHA256: hex.EncodeToString(bundle[:]),
	}
	trust := observerPressureDeploymentTrust{deployment: authorization.Deployment, environment: authorization.Environment,
		epoch: authorization.Epoch, publisher: private.Public().(ed25519.PublicKey)}
	return authorization, trust, bundle, now, private
}

func observerPressureDeploymentSignFixture(t *testing.T, authorization observerPressureDeploymentAuthorization, domain string, private ed25519.PrivateKey) []byte {
	t.Helper()
	payload, err := json.Marshal(authorization)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(observerPressureDeploymentEnvelope{Authorization: authorization,
		Signature: ed25519.Sign(private, append([]byte(domain), payload...))})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestObserverPressureDeploymentEnvelopeRequiresIndependentPublisherAndExactPin(t *testing.T) {
	auth, trust, bundle, now, private := observerPressureDeploymentSignatureFixture(t)
	raw := observerPressureDeploymentSignFixture(t, auth, observerPressureDeploymentSignatureDomain, private)
	trust.envelopeSHA256 = sha256.Sum256(raw)
	got, err := verifyObserverPressureDeploymentEnvelope(raw, bundle, trust, now)
	if err != nil || !got.Equal(time.Unix(auth.ExpiresUnix, 0)) {
		t.Fatalf("valid pinned authorization refused: %v", err)
	}
	for name, mutate := range map[string]func(*observerPressureDeploymentTrust, *[sha256.Size]byte){
		"missing anchor": func(x *observerPressureDeploymentTrust, _ *[sha256.Size]byte) { x.publisher = nil },
		"other publisher": func(x *observerPressureDeploymentTrust, _ *[sha256.Size]byte) {
			x.publisher = observerPressureFixturePublicKey(89)
		},
		"missing pin":       func(x *observerPressureDeploymentTrust, _ *[sha256.Size]byte) { x.envelopeSHA256 = [sha256.Size]byte{} },
		"different pin":     func(x *observerPressureDeploymentTrust, _ *[sha256.Size]byte) { x.envelopeSHA256[0] ^= 1 },
		"different bundle":  func(_ *observerPressureDeploymentTrust, b *[sha256.Size]byte) { b[0] ^= 1 },
		"previous epoch":    func(x *observerPressureDeploymentTrust, _ *[sha256.Size]byte) { x.epoch++ },
		"future epoch":      func(x *observerPressureDeploymentTrust, _ *[sha256.Size]byte) { x.epoch-- },
		"other deployment":  func(x *observerPressureDeploymentTrust, _ *[sha256.Size]byte) { x.deployment = "different" },
		"other environment": func(x *observerPressureDeploymentTrust, _ *[sha256.Size]byte) { x.environment = "different" },
	} {
		t.Run(name, func(t *testing.T) {
			x, b := trust, bundle
			mutate(&x, &b)
			if got, err := verifyObserverPressureDeploymentEnvelope(raw, b, x, now); !got.IsZero() || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatal("untrusted deployment authorization was accepted")
			}
		})
	}
}

func TestObserverPressureDeploymentEnvelopeRejectsInvalidWireDomainAndLifetime(t *testing.T) {
	auth, trust, bundle, now, private := observerPressureDeploymentSignatureFixture(t)
	valid := observerPressureDeploymentSignFixture(t, auth, observerPressureDeploymentSignatureDomain, private)
	tooLong := auth
	tooLong.ExpiresUnix = auth.NotBeforeUnix + int64(maxObserverPressureManifestAge/time.Second) + 1
	malformed := map[string][]byte{
		"other signature domain": observerPressureDeploymentSignFixture(t, auth, "some-other-signature-purpose", private),
		"too long":               observerPressureDeploymentSignFixture(t, tooLong, observerPressureDeploymentSignatureDomain, private),
		"trailing whitespace":    append(bytes.Clone(valid), '\n'),
		"case folded field":      bytes.Replace(valid, []byte(`"version"`), []byte(`"Version"`), 1),
		"unknown field":          bytes.Replace(valid, []byte(`"version":1`), []byte(`"version":1,"unknown":true`), 1),
		"duplicate field":        bytes.Replace(valid, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		"oversized":              make([]byte, maxObserverPressureDeploymentEnvelopeBytes+1),
	}
	for name, raw := range malformed {
		t.Run(name, func(t *testing.T) {
			x := trust
			x.envelopeSHA256 = sha256.Sum256(raw)
			if got, err := verifyObserverPressureDeploymentEnvelope(raw, bundle, x, now); !got.IsZero() || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatal("malformed but pinned envelope was accepted")
			}
		})
	}
	trust.envelopeSHA256 = sha256.Sum256(valid)
	for _, outside := range []time.Time{time.Time{}, now.Add(-time.Second), time.Unix(auth.ExpiresUnix, 0)} {
		if got, err := verifyObserverPressureDeploymentEnvelope(valid, bundle, trust, outside); !got.IsZero() || !errors.Is(err, gatewayrpc.ErrConfiguration) {
			t.Fatal("envelope outside its signed window was accepted")
		}
	}
}
