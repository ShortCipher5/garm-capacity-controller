//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const (
	observerPressureOperatorTrustPath     = "/etc/garm-capacity-controller/observer-pressure-trust.json"
	observerPressureOperatorTrustVersion  = 1
	maxObserverPressureOperatorTrustBytes = 4 << 10
)

type observerPressureOperatorTrustRecord struct {
	Version                   int    `json:"version"`
	Deployment                string `json:"deployment"`
	Environment               string `json:"environment"`
	CurrentEpoch              uint64 `json:"current_epoch"`
	PublisherEd25519PublicKey string `json:"publisher_ed25519_public_key"`
	CurrentEnvelopeSHA256     string `json:"current_envelope_sha256"`
}

// readObserverPressureOperatorTrust is an explicit dormant seam. It accepts
// neither a caller path nor env/config trust. Nothing in current observer
// startup calls it. This record selects the current root-approved envelope;
// it does not supply a live authority context or withdraw a running owner.
func readObserverPressureOperatorTrust() (observerPressureDeploymentTrust, error) {
	raw, err := securefiles.ReadRootPublicRecord(observerPressureOperatorTrustPath)
	if err != nil {
		return observerPressureDeploymentTrust{}, gatewayrpc.ErrConfiguration
	}
	return parseObserverPressureOperatorTrust(raw)
}

func parseObserverPressureOperatorTrust(raw []byte) (observerPressureDeploymentTrust, error) {
	bad := gatewayrpc.ErrConfiguration
	if len(raw) == 0 || len(raw) > maxObserverPressureOperatorTrustBytes {
		return observerPressureDeploymentTrust{}, bad
	}
	var record observerPressureOperatorTrustRecord
	if err := json.Unmarshal(raw, &record); err != nil ||
		record.Version != observerPressureOperatorTrustVersion || record.CurrentEpoch == 0 ||
		!observerPressureID.MatchString(record.Deployment) || !observerPressureID.MatchString(record.Environment) ||
		!observerPressurePin(record.CurrentEnvelopeSHA256) ||
		len(record.PublisherEd25519PublicKey) != ed25519.PublicKeySize*2 {
		return observerPressureDeploymentTrust{}, bad
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, raw) {
		return observerPressureDeploymentTrust{}, bad
	}
	key, err := hex.DecodeString(record.PublisherEd25519PublicKey)
	if err != nil || hex.EncodeToString(key) != record.PublisherEd25519PublicKey ||
		observerPressureReviewerPin(ed25519.PublicKey(key)) == "" {
		return observerPressureDeploymentTrust{}, bad
	}
	envelope, err := hex.DecodeString(record.CurrentEnvelopeSHA256)
	if err != nil || len(envelope) != sha256.Size {
		return observerPressureDeploymentTrust{}, bad
	}
	return observerPressureDeploymentTrust{
		deployment: record.Deployment, environment: record.Environment, epoch: record.CurrentEpoch,
		publisher: ed25519.PublicKey(key), envelopeSHA256: [sha256.Size]byte(envelope),
	}, nil
}
