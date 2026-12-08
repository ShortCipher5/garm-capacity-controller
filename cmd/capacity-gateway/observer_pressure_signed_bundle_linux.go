//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

type observerPressureSignedKeyFile struct {
	Path   string            `json:"path"`
	SHA256 [sha256.Size]byte `json:"sha256"`
}

type observerPressureSignedSSHFile struct {
	Alias string                        `json:"alias"`
	File  observerPressureSignedKeyFile `json:"file"`
}

type observerPressureSignedReviewerFiles struct {
	Host        string                        `json:"host"`
	Role        string                        `json:"role"`
	CA          observerPressureSignedKeyFile `json:"ca"`
	Certificate observerPressureSignedKeyFile `json:"certificate"`
	Key         observerPressureSignedKeyFile `json:"key"`
}

type observerPressureSignedReservationClaim struct {
	Pin        string                          `json:"pin"`
	ID         string                          `json:"id"`
	Role       observerPressureReservationRole `json:"role"`
	Host       string                          `json:"host"`
	Connection string                          `json:"connection"`
	Alias      string                          `json:"alias"`
}

type observerPressureSignedBundleV2 struct {
	Version              int                                      `json:"version"`
	ManifestSHA256       [sha256.Size]byte                        `json:"manifest_sha256"`
	ObserverConfigSHA256 [sha256.Size]byte                        `json:"observer_config_sha256"`
	Hosts                []string                                 `json:"hosts"`
	Metadata             observerPressureSignedKeyFile            `json:"metadata"`
	SSH                  []observerPressureSignedSSHFile          `json:"ssh"`
	Reviewers            []observerPressureSignedReviewerFiles    `json:"reviewers"`
	ReservedPins         []string                                 `json:"reserved_pins"`
	ReservedAliases      []string                                 `json:"reserved_aliases"`
	Claims               []observerPressureSignedReservationClaim `json:"claims"`
	Advisory             *signedPressureAdvisory                  `json:"advisory,omitempty"`
	SiteRosterSHA256     string                                   `json:"site_roster_sha256,omitempty"`
}

func observerPressureSignedFile(path string, digest [sha256.Size]byte) (observerPressureSignedKeyFile, bool) {
	ok := len(path) <= 4096 && filepath.IsAbs(path) && path == filepath.Clean(path) &&
		utf8.ValidString(path) && !strings.ContainsRune(path, 0) && observerPressurePilotDigestSet(digest)
	return observerPressureSignedKeyFile{Path: path, SHA256: digest}, ok
}

// freezeObserverPressureSignedBundle returns one detached bundle and the
// deterministic SHA-256 the deployment signer must cover. It contains only
// public descriptions and hashes, never private credential bytes. The
// All signed strings must be valid UTF-8 or pass exact ASCII validators;
// encoding/json otherwise replaces invalid bytes, which Linux paths permit.
// observerConfig is the digest of the exact existing observer configuration
// snapshot the future installed caller must actually consume.
func freezeObserverPressureSignedBundle(bundle *observerPressurePilotApprovalBundle, observerConfig [sha256.Size]byte) (*observerPressurePilotApprovalBundle, [sha256.Size]byte, error) {
	zero := [sha256.Size]byte{}
	bad := gatewayrpc.ErrConfiguration
	if bundle == nil || len(bundle.hosts) == 0 || len(bundle.hosts) > maxObserverPressureCohorts ||
		len(bundle.files.sshKeys) != len(bundle.hosts) || len(bundle.fileApproval.sshKeys) != len(bundle.hosts) ||
		len(bundle.files.reviewers) != 2*len(bundle.hosts) || len(bundle.fileApproval.reviewers) != 2*len(bundle.hosts) ||
		observerConfig == zero || bundle.digest == zero || bundle.reservations.claims == nil ||
		bundle.reservations.claimAliases == nil || len(bundle.reservations.claimAliases) > maxObserverPressureReserved ||
		len(bundle.reservations.claims) > maxObserverPressureReserved || len(bundle.reservations.aliases) > maxObserverPressureReserved ||
		len(bundle.reservations.pins) != len(bundle.reservations.claims) {
		return nil, zero, bad
	}
	frozen := *bundle
	frozen.hosts = sortedObserverPressureStrings(bundle.hosts)
	frozen.files.sshKeys = maps.Clone(bundle.files.sshKeys)
	frozen.files.reviewers = slices.Clone(bundle.files.reviewers)
	frozen.fileApproval.sshKeys = maps.Clone(bundle.fileApproval.sshKeys)
	frozen.fileApproval.reviewers = maps.Clone(bundle.fileApproval.reviewers)
	frozen.reservations.pins = sortedObserverPressureStrings(bundle.reservations.pins)
	frozen.reservations.aliases = sortedObserverPressureStrings(bundle.reservations.aliases)
	frozen.reservations.claimAliases = maps.Clone(bundle.reservations.claimAliases)
	frozen.reservations.claims = make(map[string][]observerPressureReservationSlot, len(bundle.reservations.claims))

	for i, host := range frozen.hosts {
		if !observerPressureHostID.MatchString(host) || (i > 0 && frozen.hosts[i-1] == host) {
			return nil, zero, bad
		}
	}
	for i, alias := range frozen.reservations.aliases {
		if alias == "" || len(alias) > 256 || !utf8.ValidString(alias) || (i > 0 && frozen.reservations.aliases[i-1] == alias) {
			return nil, zero, bad
		}
	}
	meta, ok := observerPressureSignedFile(frozen.files.reviewerMetadata, frozen.fileApproval.reviewerMetadata)
	if !ok {
		return nil, zero, bad
	}
	wire := observerPressureSignedBundleV2{
		Version: 2, ManifestSHA256: frozen.digest, ObserverConfigSHA256: observerConfig, Hosts: frozen.hosts,
		Metadata: meta, ReservedPins: frozen.reservations.pins, ReservedAliases: frozen.reservations.aliases,
		SSH:       make([]observerPressureSignedSSHFile, 0, len(frozen.files.sshKeys)),
		Reviewers: make([]observerPressureSignedReviewerFiles, 0, len(frozen.files.reviewers)),
		Claims:    make([]observerPressureSignedReservationClaim, 0, len(frozen.reservations.claims)),
	}
	if frozen.installed != nil {
		if !observerPressurePin(frozen.installed.digest) || frozen.installed.epoch == 0 {
			return nil, zero, bad
		}
		wire.SiteRosterSHA256 = frozen.installed.digest
		if frozen.installed.advisory != nil {
			if !frozen.installed.advisory.valid() {
				return nil, zero, bad
			}
			wire.Advisory = frozen.installed.advisory
		}
	}

	for alias, path := range frozen.files.sshKeys {
		file, ok := observerPressureSignedFile(path, frozen.fileApproval.sshKeys[alias])
		if !ok || !observerPressureID.MatchString(alias) {
			return nil, zero, bad
		}
		wire.SSH = append(wire.SSH, observerPressureSignedSSHFile{Alias: alias, File: file})
	}
	sort.Slice(wire.SSH, func(i, j int) bool { return wire.SSH[i].Alias < wire.SSH[j].Alias })
	reviewers := make(map[observerPressureReviewerTLSIdentity]bool, len(frozen.files.reviewers))
	for _, row := range frozen.files.reviewers {
		id := observerPressureReviewerTLSIdentity{row.host, row.role}
		d := frozen.fileApproval.reviewers[id]
		ca, caOK := observerPressureSignedFile(row.tls.CA, d.ca)
		cert, certOK := observerPressureSignedFile(row.tls.Certificate, d.certificate)
		key, keyOK := observerPressureSignedFile(row.tls.Key, d.key)
		if !caOK || !certOK || !keyOK || reviewers[id] ||
			!observerPressureHostID.MatchString(row.host) || !observerPressureID.MatchString(string(row.role)) {
			return nil, zero, bad
		}
		reviewers[id] = true
		wire.Reviewers = append(wire.Reviewers, observerPressureSignedReviewerFiles{
			Host: row.host, Role: string(row.role), CA: ca, Certificate: cert, Key: key,
		})
	}
	sort.Slice(wire.Reviewers, func(i, j int) bool {
		a, b := wire.Reviewers[i], wire.Reviewers[j]
		return a.Host < b.Host || (a.Host == b.Host && a.Role < b.Role)
	})

	for i, pin := range frozen.reservations.pins {
		claims := bundle.reservations.claims[pin]
		if !observerPressurePin(pin) || len(claims) == 0 || len(claims) > maxObserverPressureReserved-len(wire.Claims) ||
			(i > 0 && frozen.reservations.pins[i-1] == pin) {
			return nil, zero, bad
		}
		frozen.reservations.claims[pin] = slices.Clone(claims)
		for _, c := range claims {
			alias, ok := frozen.reservations.claimAliases[c]
			if !ok || (alias != "" && !slices.Contains(frozen.reservations.aliases, alias)) ||
				!observerPressureID.MatchString(c.id) || c.role < pressureReservedDashboardTLSLocal ||
				c.role > pressureReservedStockIncusClient ||
				(c.host != "" && !observerPressureHostID.MatchString(c.host)) ||
				(c.connection != "" && !observerPressureID.MatchString(c.connection)) {
				return nil, zero, bad
			}
			wire.Claims = append(wire.Claims, observerPressureSignedReservationClaim{
				Pin: pin, ID: c.id, Role: c.role, Host: c.host, Connection: c.connection, Alias: alias,
			})
		}
	}
	if len(wire.Claims) != len(frozen.reservations.claimAliases) {
		return nil, zero, bad
	}
	sort.Slice(wire.Claims, func(i, j int) bool {
		a, b := wire.Claims[i], wire.Claims[j]
		return a.Pin < b.Pin || (a.Pin == b.Pin && a.ID < b.ID)
	})
	encoded, err := json.Marshal(wire)
	if err != nil {
		return nil, zero, bad
	}
	return &frozen, sha256.Sum256(encoded), nil
}

func sortedObserverPressureStrings(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	sort.Strings(out)
	return out
}

// prepareSignedObserverPressurePilot passes exactly the detached bundle it
// hashed to the existing dormant preparation path. No files open before the
// independent authorization is verified. No CLI or deployment source calls it.
func prepareSignedObserverPressurePilot(raw, envelope []byte, observerConfig [sha256.Size]byte, bundle *observerPressurePilotApprovalBundle, trust observerPressureDeploymentTrust) (*authorizedObserverPressureAddon, error) {
	prepared, _, err := prepareSignedObserverPressurePilotWithBundle(raw, envelope, observerConfig, bundle, trust)
	return prepared, err
}

func prepareSignedObserverPressurePilotWithBundle(raw, envelope []byte, observerConfig [sha256.Size]byte, bundle *observerPressurePilotApprovalBundle, trust observerPressureDeploymentTrust) (*authorizedObserverPressureAddon, *observerPressurePilotApprovalBundle, error) {
	bad := gatewayrpc.ErrConfiguration
	if len(raw) == 0 || len(raw) > maxObserverPressureManifestBytes ||
		len(trust.publisher) != ed25519.PublicKeySize || bundle == nil || !observerPressureAuthorityLive(bundle.authority) {
		return nil, nil, bad
	}
	raw = bytes.Clone(raw)
	trust.publisher = bytes.Clone(trust.publisher)
	frozen, digest, err := freezeObserverPressureSignedBundle(bundle, observerConfig)
	if err != nil || sha256.Sum256(raw) != frozen.digest {
		return nil, nil, bad
	}
	signedExpiry, err := verifyObserverPressureDeploymentEnvelope(envelope, digest, trust, time.Now())
	if err != nil {
		return nil, nil, bad
	}
	publisherPin := observerPressureReviewerPin(trust.publisher)
	prepared, err := prepareAuthorizedObserverPressurePilotWithPublisher(raw, frozen, publisherPin)
	if err != nil || prepared == nil {
		return nil, nil, bad
	}
	if signedExpiry.Before(prepared.expiry) {
		prepared.expiry = signedExpiry
	}
	if !prepared.live() {
		return nil, nil, bad
	}
	return prepared, frozen, nil
}
