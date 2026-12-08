//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"net/netip"
	"regexp"
	"sort"

	"github.com/ShortCipher5/garm-capacity-controller/internal/ed25519key"
	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
	"golang.org/x/crypto/ssh"
)

const (
	maxObserverPressureCohorts  = 8
	maxObserverPressureReserved = 64
)

var (
	observerPressureHostID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)
	observerPressureID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	observerPressureBootID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// observerPressureCohort relates the two existing reviewed options to the
// approved dashboard host and the two deployment-owned public reviewers.
// No JSON loader, signer, transport, or active projection uses this type yet.
type observerPressureCohort struct {
	host               string
	monitoring         enrolledmonitoring.OptIn
	transport          sshinventory.PressureOptIn
	enrollmentReviewer ed25519.PublicKey
	observerReviewer   ed25519.PublicKey
}

type observerPressureKeyClass uint8

const (
	pressureDaemonKey observerPressureKeyClass = iota + 1
	pressureIncusClientKey
	pressureSSHServerKey
	pressureSSHClientKey
	pressureEnrollmentReviewerKey
	pressureObserverReviewerKey
)

// freezeObserverPressureCohorts is a pure, cross-role startup preflight. The
// caller must supply independently reviewed inputs and deployment key/alias
// reservations. reservedSPKIs excludes reuse by new pressure SSH or reviewer
// identities; the enrolled Incus daemon/client pins may already be reserved
// because they refer to existing Incus roles. Cross-role collisions within
// the proposed cohorts are still refused. This does not establish genuine
// independence, load a private key, verify observations, or authorize polling.
func freezeObserverPressureCohorts(cohorts []observerPressureCohort, reservedSPKIs, reservedAliases []string) ([]observerPressureCohort, error) {
	if len(cohorts) > maxObserverPressureCohorts || len(reservedSPKIs) > maxObserverPressureReserved || len(reservedAliases) > maxObserverPressureReserved {
		return nil, gatewayrpc.ErrConfiguration
	}
	reserved := make(map[string]bool, len(reservedSPKIs))
	for _, pin := range reservedSPKIs {
		if !observerPressurePin(pin) {
			return nil, gatewayrpc.ErrConfiguration
		}
		reserved[pin] = true
	}
	usedAliases := make(map[string]bool, len(reservedAliases)+len(cohorts))
	for _, ref := range reservedAliases {
		if ref == "" || len(ref) > 256 {
			return nil, gatewayrpc.ErrConfiguration
		}
		usedAliases[ref] = true
	}
	usedHosts := make(map[string]bool, len(cohorts))
	usedTargets := make(map[netip.AddrPort]bool, len(cohorts))
	usedKeys := make(map[string]observerPressureKeyClass, len(cohorts)*6)
	claim := func(pin string, class observerPressureKeyClass) bool {
		if !observerPressurePin(pin) || (class >= pressureSSHServerKey && reserved[pin]) {
			return false
		}
		if previous, seen := usedKeys[pin]; seen {
			// Centrally operated reviewers (and reviewed Incus client
			// identities) may serve multiple hosts in the same exact role,
			// but SSH credentials and daemon identities are host-specific.
			return previous == class && (class == pressureEnrollmentReviewerKey ||
				class == pressureObserverReviewerKey || class == pressureIncusClientKey)
		}
		usedKeys[pin] = class
		return true
	}
	frozen := make([]observerPressureCohort, 0, len(cohorts))
	for _, c := range cohorts {
		e, o := c.monitoring.Enrollment, c.monitoring.Observer
		target, pins := c.transport.Target, c.transport.Pins
		addr, err := netip.ParseAddr(target.Address)
		if !c.monitoring.Enabled || !c.transport.Enabled || !observerPressureHostID.MatchString(c.host) ||
			e.HostID != c.host || usedHosts[c.host] || !observerPressureID.MatchString(e.ReviewID) ||
			!observerPressureID.MatchString(e.ConnectionID) || e.ConnectionRevision <= 0 ||
			!observerPressurePin(e.ReviewRevision) || !observerPressurePin(e.OriginSHA256) || !observerPressurePin(e.ScopeSHA256) ||
			o.Role != enrolledmonitoring.PressureObserverRole || o.Mode != enrolledmonitoring.PressureObserverMode ||
			!observerPressureBootID.MatchString(o.BootID) || o.BootID == "00000000-0000-0000-0000-000000000000" ||
			pins.ServerSPKISHA256 != o.ServerSPKISHA256 || pins.ClientSPKISHA256 != o.ClientSPKISHA256 ||
			err != nil || addr.Zone() != "" || addr.Is4In6() || addr.String() != target.Address ||
			!addr.IsGlobalUnicast() || target.Port == 0 || target.User != sshinventory.PressureUser ||
			!observerPressureID.MatchString(target.CredentialRef) || usedAliases[target.CredentialRef] {
			return nil, gatewayrpc.ErrConfiguration
		}
		endpoint := netip.AddrPortFrom(addr, target.Port)
		// Reuse the exact pure pressure-client constructor checks, including
		// SSH key algorithms, minimum RSA size and canonical DER host pin.
		// Discard the result; the resolver cannot read or supply credentials.
		if _, err := sshinventory.NewPressureClient(c.transport, func(context.Context, string) (ssh.Signer, error) {
			return nil, sshinventory.ErrInventory
		}); err != nil {
			return nil, gatewayrpc.ErrConfiguration
		}
		if usedTargets[endpoint] || !claim(e.DaemonSPKISHA256, pressureDaemonKey) ||
			!claim(e.IncusClientSPKISHA256, pressureIncusClientKey) ||
			!claim(o.ServerSPKISHA256, pressureSSHServerKey) || !claim(o.ClientSPKISHA256, pressureSSHClientKey) ||
			!claim(observerPressureReviewerPin(c.enrollmentReviewer), pressureEnrollmentReviewerKey) ||
			!claim(observerPressureReviewerPin(c.observerReviewer), pressureObserverReviewerKey) {
			return nil, gatewayrpc.ErrConfiguration
		}
		usedHosts[c.host], usedTargets[endpoint], usedAliases[target.CredentialRef] = true, true, true
		c.enrollmentReviewer = bytes.Clone(c.enrollmentReviewer)
		c.observerReviewer = bytes.Clone(c.observerReviewer)
		frozen = append(frozen, c)
	}
	sort.Slice(frozen, func(i, j int) bool { return frozen[i].host < frozen[j].host })
	return frozen, nil
}

func observerPressurePin(pin string) bool {
	if len(pin) != sha256.Size*2 {
		return false
	}
	raw, err := hex.DecodeString(pin)
	return err == nil && hex.EncodeToString(raw) == pin && !bytes.Equal(raw, make([]byte, sha256.Size))
}

func observerPressureReviewerPin(key ed25519.PublicKey) string {
	if !ed25519key.ValidPublicKey(key) {
		return ""
	}
	return observerPressureDERPin(key)
}

func observerPressureDERPin(key any) string {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}
