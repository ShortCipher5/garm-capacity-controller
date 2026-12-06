//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
)

const (
	observerPressureManifestVersion  = 1
	maxObserverPressureManifestBytes = 32 << 10
	maxObserverPressureManifestAge   = 24 * time.Hour
)

// observerPressureManifestApproval is explicit, independently verified
// deployment input. None of these fields may be derived from the manifest
// body or its directory, and the reserved lists must cover the deployment's
// dashboard, inventory and stock roles. No provider for this input is wired.
type observerPressureManifestApproval struct {
	digest          [sha256.Size]byte
	hosts           []string
	reservedSPKIs   []string
	reservedAliases []string
}

type observerPressureManifest struct {
	Version       int                              `json:"version"`
	NotBeforeUnix int64                            `json:"not_before_unix"`
	ExpiresUnix   int64                            `json:"expires_unix"`
	Cohorts       []observerPressureManifestCohort `json:"cohorts"`
}

type observerPressureManifestCohort struct {
	Host               string                     `json:"host"`
	Monitoring         enrolledmonitoring.OptIn   `json:"monitoring"`
	Transport          sshinventory.PressureOptIn `json:"transport"`
	EnrollmentReviewer ed25519.PublicKey          `json:"enrollment_reviewer"`
	ObserverReviewer   ed25519.PublicKey          `json:"observer_reviewer"`
}

// preflightObserverPressureManifest is offline and accepts only exact,
// independently approved manifest bytes and an explicit approved host set.
// The v1 wire form is json.Marshal of observerPressureManifest, without a
// trailing newline. The byte-for-byte canonical check rejects unknown,
// duplicate and case-folded fields, null aliases, and trailing data. It
// cannot prove who approved the digest, independent reviewer custody, or
// live identity/freshness; those remain separate deployment/runtime checks.
func preflightObserverPressureManifest(raw []byte, approval observerPressureManifestApproval, now time.Time) ([]observerPressureCohort, error) {
	cohorts, _, err := validateObserverPressureManifest(raw, approval, now, false)
	return cohorts, err
}

// observerPressureHistoryManifestV2 adds one optional field after the v1
// fields. Omission disables history; null, zero and unrecognized fields are
// not alternate spellings. The retention window is independent of the
// approval lifetime and may not exceed the host dashboard's one-hour window.
type observerPressureHistoryManifestV2 struct {
	observerPressureManifest
	RetentionSeconds *int64 `json:"host_history_retention_seconds,omitempty"`
}

// The policy-aware caller receives the authenticated duration by value. Until
// startup can own the complete lifecycle, existing callers accept only v1.
func preflightObserverPressureManifestWithRetention(raw []byte, approval observerPressureManifestApproval, now time.Time) ([]observerPressureCohort, time.Duration, error) {
	return validateObserverPressureManifest(raw, approval, now, true)
}

func validateObserverPressureManifest(raw []byte, approval observerPressureManifestApproval, now time.Time, allowV2 bool) ([]observerPressureCohort, time.Duration, error) {
	bad := gatewayrpc.ErrConfiguration
	if len(raw) == 0 || len(raw) > maxObserverPressureManifestBytes ||
		approval.digest == ([sha256.Size]byte{}) ||
		len(approval.hosts) == 0 || len(approval.hosts) > maxObserverPressureCohorts ||
		approval.reservedSPKIs == nil || approval.reservedAliases == nil ||
		len(approval.reservedSPKIs) > maxObserverPressureReserved ||
		len(approval.reservedAliases) > maxObserverPressureReserved ||
		now.IsZero() {
		return nil, 0, bad
	}
	// Parse only the same bounded snapshot whose digest we verified.
	raw = bytes.Clone(raw)
	if sha256.Sum256(raw) != approval.digest {
		return nil, 0, bad
	}
	var manifest observerPressureHistoryManifestV2
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, 0, bad
	}
	var retention time.Duration
	switch manifest.Version {
	case observerPressureManifestVersion:
		if manifest.RetentionSeconds != nil {
			return nil, 0, bad
		}
	case 2:
		if !allowV2 {
			return nil, 0, bad
		}
		if secs := manifest.RetentionSeconds; secs != nil {
			if *secs <= 0 || *secs > int64(time.Hour/time.Second) {
				return nil, 0, bad
			}
			retention = time.Duration(*secs) * time.Second
		}
	default:
		return nil, 0, bad
	}
	if manifest.NotBeforeUnix <= 0 || manifest.ExpiresUnix <= manifest.NotBeforeUnix ||
		manifest.ExpiresUnix-manifest.NotBeforeUnix > int64(maxObserverPressureManifestAge/time.Second) ||
		now.Unix() < manifest.NotBeforeUnix || now.Unix() >= manifest.ExpiresUnix ||
		len(manifest.Cohorts) != len(approval.hosts) {
		return nil, 0, bad
	}
	canonical, err := json.Marshal(manifest)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, 0, bad
	}
	approved := make(map[string]bool, len(approval.hosts))
	for _, host := range approval.hosts {
		if !observerPressureHostID.MatchString(host) || approved[host] {
			return nil, 0, bad
		}
		approved[host] = true
	}
	cohorts := make([]observerPressureCohort, 0, len(manifest.Cohorts))
	for _, c := range manifest.Cohorts {
		if !approved[c.Host] {
			return nil, 0, bad
		}
		delete(approved, c.Host)
		cohorts = append(cohorts, observerPressureCohort{
			host: c.Host, monitoring: c.Monitoring, transport: c.Transport,
			enrollmentReviewer: c.EnrollmentReviewer, observerReviewer: c.ObserverReviewer,
		})
	}
	frozen, err := freezeObserverPressureCohorts(cohorts, approval.reservedSPKIs, approval.reservedAliases)
	if err != nil {
		return nil, 0, err
	}
	return frozen, retention, nil
}
