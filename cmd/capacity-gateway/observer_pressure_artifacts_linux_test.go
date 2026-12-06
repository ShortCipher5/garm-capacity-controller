//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

func observerPressureCanonicalArtifactFixture(t *testing.T, bundle *observerPressurePilotApprovalBundle, config [sha256.Size]byte) []byte {
	t.Helper()
	// Build the exact known synthetic single-host V2 wire with the same
	// schema types; the production loader does not deserialise this wire
	// into an asserted topology or call this producer.
	file := func(path string, sum [sha256.Size]byte) observerPressureSignedKeyFile {
		return observerPressureSignedKeyFile{Path: path, SHA256: sum}
	}
	wire := observerPressureSignedBundleV2{
		Version: 2, ManifestSHA256: bundle.digest, ObserverConfigSHA256: config, Hosts: []string{"east"},
		Metadata:     file(bundle.files.reviewerMetadata, bundle.fileApproval.reviewerMetadata),
		ReservedPins: []string{}, ReservedAliases: []string{}, Claims: []observerPressureSignedReservationClaim{},
	}
	for alias, path := range bundle.files.sshKeys {
		wire.SSH = append(wire.SSH, observerPressureSignedSSHFile{Alias: alias, File: file(path, bundle.fileApproval.sshKeys[alias])})
	}
	for _, r := range bundle.files.reviewers {
		d := bundle.fileApproval.reviewers[observerPressureReviewerTLSIdentity{r.host, r.role}]
		wire.Reviewers = append(wire.Reviewers, observerPressureSignedReviewerFiles{
			Host: r.host, Role: string(r.role), CA: file(r.tls.CA, d.ca),
			Certificate: file(r.tls.Certificate, d.certificate), Key: file(r.tls.Key, d.key),
		})
	}
	sort.Slice(wire.Reviewers, func(i, j int) bool { return wire.Reviewers[i].Role < wire.Reviewers[j].Role })
	out, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := freezeObserverPressureSignedBundle(bundle, config)
	if err != nil || sha256.Sum256(out) != digest {
		t.Fatal("test artifact fixture does not match canonical frozen bundle")
	}
	return out
}

func TestObserverPressureArtifactLoaderRetainsExactVerifiedSnapshots(t *testing.T) {
	manifest, bundle, _, expiry := observerPressurePreparedBundleFixture(t)
	config := sha256.Sum256([]byte("exact observer config fixture"))
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{82}, ed25519.SeedSize))
	envelope, trust := signObserverPressureBundleFixture(t, bundle, config, key, expiry)
	topology := observerPressureCanonicalArtifactFixture(t, bundle, config)
	type expected struct {
		path string
		max  int64
		body []byte
	}
	wanted := []expected{
		{observerPressureDeploymentEnvelopePath, maxObserverPressureDeploymentEnvelopeBytes, envelope},
		{observerPressureDeploymentBundlePath, maxObserverPressureDeploymentBundleBytes, topology},
		{observerPressureDeploymentManifestPath, maxObserverPressureManifestBytes, manifest},
	}
	reads := 0
	loaded, err := loadObserverPressureDeploymentArtifacts(bundle, config, trust, func(path string, max int64) ([]byte, error) {
		if reads >= len(wanted) || path != wanted[reads].path || max != wanted[reads].max {
			t.Fatalf("unexpected artifact read: %s, %d", path, max)
		}
		out := wanted[reads].body
		reads++
		return out, nil
	}, time.Now)
	if err != nil || loaded == nil || reads != len(wanted) {
		t.Fatalf("exact artifacts did not produce a dormant input: %v", err)
	}
	manifest[0] ^= 1
	envelope[0] ^= 1
	bundle.hosts[0] = "different"
	trust.publisher[0] ^= 1
	if bytes.Equal(loaded.manifest, manifest) || bytes.Equal(loaded.envelope, envelope) || loaded.bundle.hosts[0] != "east" ||
		bytes.Equal(loaded.trust.publisher, trust.publisher) {
		t.Fatal("loader did not retain detached exact frame")
	}
}

func TestObserverPressureArtifactLoaderRefusesWithoutCompleteEpochAndStopsAtFirstBadArtifact(t *testing.T) {
	for _, test := range []struct {
		name  string
		reads int
	}{
		{"missing topology", 0}, {"withdrawn before envelope", 0},
		{"unreadable envelope", 1}, {"wrong current envelope pin", 1}, {"expired envelope", 1},
		{"withdrawn before topology", 1}, {"noncanonical topology bytes", 2},
		{"oversized topology", 2}, {"withdrawn before manifest", 2}, {"different manifest", 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			manifest, bundle, revoke, expiry := observerPressurePreparedBundleFixture(t)
			config := sha256.Sum256([]byte("exact observer config fixture"))
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{82}, ed25519.SeedSize))
			if test.name == "expired envelope" {
				expiry = time.Now().Add(-time.Second)
			}
			envelope, trust := signObserverPressureBundleFixture(t, bundle, config, key, expiry)
			topology := observerPressureCanonicalArtifactFixture(t, bundle, config)
			if test.name == "wrong current envelope pin" {
				trust.envelopeSHA256[0] ^= 1
			}
			if test.name == "withdrawn before envelope" {
				revoke()
			}
			if test.name == "missing topology" {
				bundle.reservations = observerPressureReservationSnapshot{}
			}
			reads := 0
			loaded, err := loadObserverPressureDeploymentArtifacts(bundle, config, trust, func(path string, _ int64) ([]byte, error) {
				reads++
				switch path {
				case observerPressureDeploymentEnvelopePath:
					switch test.name {
					case "unreadable envelope":
						return nil, errors.New("fixture unavailable")
					case "withdrawn before topology":
						revoke()
					}
					return envelope, nil
				case observerPressureDeploymentBundlePath:
					switch test.name {
					case "noncanonical topology bytes":
						return append(bytes.Clone(topology), '\n'), nil
					case "oversized topology":
						return make([]byte, maxObserverPressureDeploymentBundleBytes+1), nil
					case "withdrawn before manifest":
						revoke()
					}
					return topology, nil
				case observerPressureDeploymentManifestPath:
					return append(bytes.Clone(manifest), '\n'), nil
				default:
					t.Fatalf("unexpected path: %s", path)
					return nil, nil
				}
			}, time.Now)
			if loaded != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) || reads != test.reads {
				t.Fatalf("invalid artifact advanced: reads=%d want=%d, error=%v", reads, test.reads, err)
			}
		})
	}
}

func TestObserverPressureArtifactPolicyRetainedButCurrentLaunchRefused(t *testing.T) {
	raw, bundle, _, expiry := observerPressurePreparedBundleFixture(t)
	var v1 observerPressureManifest
	if err := json.Unmarshal(raw, &v1); err != nil {
		t.Fatal(err)
	}
	v1.Version = 2
	ttl := int64(900)
	manifest, err := json.Marshal(observerPressureHistoryManifestV2{observerPressureManifest: v1, RetentionSeconds: &ttl})
	if err != nil {
		t.Fatal(err)
	}
	bundle.digest = sha256.Sum256(manifest)
	config := sha256.Sum256([]byte("exact fixture observer config"))
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{83}, ed25519.SeedSize))
	envelope, trust := signObserverPressureBundleFixture(t, bundle, config, key, expiry)
	topology := observerPressureCanonicalArtifactFixture(t, bundle, config)
	reads := 0
	reader := func(path string, _ int64) ([]byte, error) {
		reads++
		switch path {
		case observerPressureDeploymentEnvelopePath:
			return envelope, nil
		case observerPressureDeploymentBundlePath:
			return topology, nil
		case observerPressureDeploymentManifestPath:
			return manifest, nil
		default:
			t.Fatalf("artifact loader attempted a credential read: %q", path)
			return nil, errors.New("unexpected read")
		}
	}
	if got, err := loadObserverPressureDeploymentArtifacts(bundle, config, trust, reader, time.Now); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) || reads != 3 {
		t.Fatalf("legacy loader did not refuse version-two policy: %d %v", reads, err)
	}
	reads = 0
	prepared, err := loadObserverPressureDeploymentArtifactsWithRetention(bundle, config, trust, reader, time.Now)
	if err != nil || prepared == nil || prepared.historyRetention != 15*time.Minute || reads != 3 {
		t.Fatalf("policy-aware loader did not return verified duration: %d %v", reads, err)
	}
	// The path is deliberately invalid. Policy refusal is configuration,
	// not a file error, so the current-only composer opened no config file.
	if got, err := preflightSignedObserverPressureLaunch("", prepared); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatalf("current-only composer accepted retain-history policy: %v", err)
	}
	manifest = bytes.Replace(manifest, []byte(`"host_history_retention_seconds":900`), []byte(`"host_history_retention_seconds":901`), 1)
	if got, err := loadObserverPressureDeploymentArtifactsWithRetention(bundle, config, trust, reader, time.Now); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatalf("modified policy bytes bypassed detached approval: %v", err)
	}
}
