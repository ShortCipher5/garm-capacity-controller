//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

const (
	observerPressureDeploymentAuthorizationVersion = 1
	maxObserverPressureDeploymentEnvelopeBytes     = 4 << 10
	observerPressureDeploymentSignatureDomain      = "garm-capacity-controller/host-pressure/deployment-authorization/v1\x00"
)

// The trusted local operator and the independent signer are separate inputs.
// The current envelope hash and epoch must be provisioned outside the
// observer-writable configuration. A valid signature on a previously enabled
// envelope does not by itself make that envelope current.
type observerPressureDeploymentTrust struct {
	deployment, environment string
	publisher               ed25519.PublicKey
	epoch                   uint64
	envelopeSHA256          [sha256.Size]byte
}

type observerPressureDeploymentAuthorization struct {
	Version       int    `json:"version"`
	Deployment    string `json:"deployment"`
	Environment   string `json:"environment"`
	Epoch         uint64 `json:"epoch"`
	NotBeforeUnix int64  `json:"not_before_unix"`
	ExpiresUnix   int64  `json:"expires_unix"`
	BundleSHA256  string `json:"bundle_sha256"`
}

type observerPressureDeploymentEnvelope struct {
	Authorization observerPressureDeploymentAuthorization `json:"authorization"`
	Signature     []byte                                  `json:"signature"`
}

// verifyObserverPressureDeploymentEnvelope verifies an otherwise dormant
// authorization. expectedBundle is the digest of the exact, canonical
// already-validated bundle the caller will consume, including the manifest,
// exact host set, observer config, role/file approvals and complete typed
// reservations. It must not be copied from the incoming envelope. This
// function does not define or load that bundle, enroll a publisher, start
// observation, or observe authority withdrawals. The returned expiry is an
// upper bound that future installed composition must enforce.
func verifyObserverPressureDeploymentEnvelope(raw []byte, expectedBundle [sha256.Size]byte, trust observerPressureDeploymentTrust, now time.Time) (time.Time, error) {
	bad := gatewayrpc.ErrConfiguration
	zero := [sha256.Size]byte{}
	if len(raw) == 0 || len(raw) > maxObserverPressureDeploymentEnvelopeBytes || now.IsZero() ||
		expectedBundle == zero || trust.envelopeSHA256 == zero || trust.epoch == 0 ||
		!observerPressureID.MatchString(trust.deployment) || !observerPressureID.MatchString(trust.environment) ||
		observerPressureReviewerPin(trust.publisher) == "" {
		return time.Time{}, bad
	}
	raw = bytes.Clone(raw)
	if sha256.Sum256(raw) != trust.envelopeSHA256 {
		return time.Time{}, bad
	}
	var envelope observerPressureDeploymentEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return time.Time{}, bad
	}
	auth := envelope.Authorization
	if auth.Version != observerPressureDeploymentAuthorizationVersion ||
		auth.Deployment != trust.deployment || auth.Environment != trust.environment || auth.Epoch != trust.epoch ||
		auth.BundleSHA256 != hex.EncodeToString(expectedBundle[:]) || len(envelope.Signature) != ed25519.SignatureSize ||
		auth.NotBeforeUnix <= 0 || auth.ExpiresUnix <= auth.NotBeforeUnix ||
		auth.ExpiresUnix-auth.NotBeforeUnix > int64(maxObserverPressureManifestAge/time.Second) ||
		now.Unix() < auth.NotBeforeUnix || now.Unix() >= auth.ExpiresUnix {
		return time.Time{}, bad
	}
	// Require one exact wire encoding (no duplicate, unknown, case-folded,
	// or trailing fields) before authenticating the domain-separated bytes.
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(raw, canonical) {
		return time.Time{}, bad
	}
	payload, err := json.Marshal(auth)
	if err != nil || !ed25519.Verify(trust.publisher, append([]byte(observerPressureDeploymentSignatureDomain), payload...), envelope.Signature) {
		return time.Time{}, bad
	}
	return time.Unix(auth.ExpiresUnix, 0), nil
}
