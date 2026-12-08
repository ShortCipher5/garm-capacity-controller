//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const (
	observerPressureDeploymentManifestPath = "/etc/garm-capacity-controller/observer-pressure-manifest.json"
	observerPressureDeploymentEnvelopePath = "/etc/garm-capacity-controller/observer-pressure-authorization.json"
	observerPressureDeploymentBundlePath   = "/etc/garm-capacity-controller/observer-pressure-bundle.json"
	// The existing typed canonicalizer bounds the roster and paths. This
	// separate byte limit also bounds an arbitrary on-disk artifact before
	// digest verification, including JSON path escapes.
	maxObserverPressureDeploymentBundleBytes = 2 << 20
)

type observerPressureArtifactReader func(string, int64) ([]byte, error)

// readObserverPressureDeploymentArtifacts uses the fixed root trust record
// and separately protected service-owned artifact files. The caller must
// supply actual observer config digest and independent, already-verified
// complete topology with its live trusted epoch. No installed startup calls
// this function, and it does not create the epoch or obtain topology.
func readObserverPressureDeploymentArtifacts(bundle *observerPressurePilotApprovalBundle, observerConfig [sha256.Size]byte) (*observerSignedPressureLaunchInput, error) {
	if bundle == nil || !observerPressureAuthorityLive(bundle.authority) {
		return nil, gatewayrpc.ErrConfiguration
	}
	trust, err := readObserverPressureOperatorTrust()
	if err != nil {
		return nil, gatewayrpc.ErrConfiguration
	}
	return loadObserverPressureDeploymentArtifacts(bundle, observerConfig, trust, securefiles.Read, time.Now)
}

// loadObserverPressureDeploymentArtifacts authenticates the detached
// bundle artifact by exact digest equality to the canonical encoding of
// independently constructed typed approval. It does not parse raw claims
// into a fictitiously complete snapshot or follow any paths in a signed
// artifact. The envelope is checked before reading either detached artifact.
func loadObserverPressureDeploymentArtifacts(bundle *observerPressurePilotApprovalBundle, observerConfig [sha256.Size]byte, trust observerPressureDeploymentTrust,
	read observerPressureArtifactReader, now func() time.Time) (*observerSignedPressureLaunchInput, error) {
	return loadObserverPressureDeploymentArtifactsByPolicy(bundle, observerConfig, trust, read, now, false)
}

// The explicit policy-aware candidate retains approval without enabling a
// history composer. The existing protected-file caller remains v1-only.
func loadObserverPressureDeploymentArtifactsWithRetention(bundle *observerPressurePilotApprovalBundle, observerConfig [sha256.Size]byte, trust observerPressureDeploymentTrust,
	read observerPressureArtifactReader, now func() time.Time) (*observerSignedPressureLaunchInput, error) {
	return loadObserverPressureDeploymentArtifactsByPolicy(bundle, observerConfig, trust, read, now, true)
}

func loadObserverPressureDeploymentArtifactsByPolicy(bundle *observerPressurePilotApprovalBundle, observerConfig [sha256.Size]byte, trust observerPressureDeploymentTrust,
	read observerPressureArtifactReader, now func() time.Time, allowV2 bool) (*observerSignedPressureLaunchInput, error) {
	bad := gatewayrpc.ErrConfiguration
	if bundle == nil || !observerPressureAuthorityLive(bundle.authority) || read == nil || now == nil {
		return nil, bad
	}
	frozen, digest, err := freezeObserverPressureSignedBundle(bundle, observerConfig)
	if err != nil {
		return nil, bad
	}
	trust.publisher = bytes.Clone(trust.publisher)
	envelope, err := read(observerPressureDeploymentEnvelopePath, maxObserverPressureDeploymentEnvelopeBytes)
	if err != nil || len(envelope) == 0 || len(envelope) > maxObserverPressureDeploymentEnvelopeBytes {
		return nil, bad
	}
	envelope = bytes.Clone(envelope)
	expires, err := verifyObserverPressureDeploymentEnvelope(envelope, digest, trust, now())
	if err != nil || !observerPressureArtifactEpochLive(frozen, expires, now()) {
		return nil, bad
	}
	topology, err := read(observerPressureDeploymentBundlePath, maxObserverPressureDeploymentBundleBytes)
	if err != nil || len(topology) == 0 || len(topology) > maxObserverPressureDeploymentBundleBytes ||
		sha256.Sum256(topology) != digest || !observerPressureArtifactEpochLive(frozen, expires, now()) {
		return nil, bad
	}
	manifest, err := read(observerPressureDeploymentManifestPath, maxObserverPressureManifestBytes)
	if err != nil || len(manifest) == 0 || len(manifest) > maxObserverPressureManifestBytes {
		return nil, bad
	}
	manifest = bytes.Clone(manifest)
	if sha256.Sum256(manifest) != frozen.digest {
		return nil, bad
	}
	_, retention, err := frozen.reservations.preflightManifestByPolicy(manifest, frozen.digest, frozen.hosts, now(), allowV2)
	if err != nil || !observerPressureArtifactEpochLive(frozen, expires, now()) {
		return nil, bad
	}
	// Retain only verified detached inputs. The current-only launch refuses
	// positive history policy and re-verifies legacy inputs before accepting.
	return &observerSignedPressureLaunchInput{manifest: manifest, envelope: envelope, bundle: frozen, trust: trust, historyRetention: retention}, nil
}

func observerPressureArtifactEpochLive(bundle *observerPressurePilotApprovalBundle, expires, now time.Time) bool {
	return !now.IsZero() && now.Before(expires) && observerPressureAuthorityLive(bundle.authority)
}
