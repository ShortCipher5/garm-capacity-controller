//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerpressureowner"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
)

// observerPressurePilotApprovalBundle is a single immutable deployment
// input. Its future trusted producer must independently approve the exact
// manifest digest, host set, topology, role-file digests and full credential
// reservations in one epoch, and cancel authority on any change. The manifest
// does not authenticate the role files. Neither this type nor preparation
// invents a producer, discovers topology, or confers real deployment approval.
type observerPressurePilotApprovalBundle struct {
	authority    context.Context
	digest       [sha256.Size]byte
	hosts        []string
	reservations observerPressureReservationSnapshot
	files        observerPressurePilotFiles
	fileApproval observerPressurePilotFileApproval
	installed    *installedPressureRoster
}

// authorizedObserverPressureAddon supervises exactly one prepared current-only
// add-on using the existing poller ownership and cancellation path. It is
// deliberately not selected by installed observer startup.
type authorizedObserverPressureAddon struct {
	addon     observerPressureAddon
	authority context.Context
	expiry    time.Time
}

var _ observerPressureAddon = (*authorizedObserverPressureAddon)(nil)

// prepareAuthorizedObserverPressurePilot binds the exact verified manifest
// and role-file snapshots to their approval epoch. Omission stays dormant.
// The caller may not mutate the bundle while preparation is in progress.
func prepareAuthorizedObserverPressurePilot(raw []byte, bundle *observerPressurePilotApprovalBundle) (*authorizedObserverPressureAddon, error) {
	return prepareAuthorizedObserverPressurePilotWithPublisher(raw, bundle, "")
}

func prepareAuthorizedObserverPressurePilotWithPublisher(raw []byte, bundle *observerPressurePilotApprovalBundle, publisherPin string) (*authorizedObserverPressureAddon, error) {
	if bundle == nil && len(raw) == 0 && publisherPin == "" {
		return nil, nil
	}
	bad := gatewayrpc.ErrConfiguration
	if bundle == nil || !observerPressureAuthorityLive(bundle.authority) ||
		len(raw) == 0 || len(raw) > maxObserverPressureManifestBytes ||
		len(bundle.hosts) == 0 || len(bundle.hosts) > maxObserverPressureCohorts ||
		len(bundle.files.sshKeys) != len(bundle.hosts) || len(bundle.fileApproval.sshKeys) != len(bundle.hosts) ||
		len(bundle.files.reviewers) != 2*len(bundle.hosts) || len(bundle.fileApproval.reviewers) != 2*len(bundle.hosts) {
		return nil, bad
	}
	raw = bytes.Clone(raw)
	cohorts, retention, err := bundle.reservations.preflightManifestByPolicy(raw, bundle.digest, bundle.hosts, time.Now(), bundle.installed != nil)
	if err != nil {
		return nil, bad
	}
	// Read the expiry from the same detached bytes already accepted by the
	// strict canonical preflight, not from independent metadata or a path.
	var manifest struct {
		ExpiresUnix int64 `json:"expires_unix"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, bad
	}
	expiry := time.Unix(manifest.ExpiresUnix, 0)
	authority := bundle.authority
	if !observerPressureAuthorityLive(authority) || !time.Now().Before(expiry) {
		return nil, bad
	}
	files, approved := bundle.files, bundle.fileApproval
	files.sshKeys = maps.Clone(files.sshKeys)
	files.reviewers = slices.Clone(files.reviewers)
	approved.sshKeys = maps.Clone(approved.sshKeys)
	approved.reviewers = maps.Clone(approved.reviewers)
	reservedPins, err := reserveObserverPressurePublisher(cohorts, bundle.reservations.pins, publisherPin)
	if err != nil {
		return nil, bad
	}
	var addon *reviewedObserverPressureAddon
	if bundle.installed == nil {
		addon, err = prepareObserverPressurePilotFromFiles(cohorts, reservedPins, bundle.reservations.aliases, &files, &approved)
	} else if !bundle.installed.matches(cohorts) {
		return nil, bad
	} else if retention == 0 {
		addon, err = prepareObserverPressurePilotFromFiles(cohorts, reservedPins, bundle.reservations.aliases, &files, &approved)
	} else {
		host := cohorts[0].host
		lookup := func(ctx context.Context, name string) (enrolledmonitoring.Enrollment, uint64, error) {
			if ctx.Err() != nil || !observerPressureAuthorityLive(authority) || name != host {
				return enrolledmonitoring.Enrollment{}, 0, bad
			}
			return cohorts[0].monitoring.Enrollment, bundle.installed.epoch, nil
		}
		addon, err = prepareObserverPressurePilotFromFilesWithHistory(cohorts, reservedPins, bundle.reservations.aliases, &files, &approved, lookup, map[string]uint64{host: bundle.installed.epoch})
		if err == nil && addon != nil {
			addon.history, err = newObserverPressureHistoryOwner(addon.reviews.sources, authority, expiry, retention)
		}
	}
	if err != nil || addon == nil || !observerPressureAuthorityLive(authority) || !time.Now().Before(expiry) {
		return nil, bad
	}
	return &authorizedObserverPressureAddon{addon: addon, authority: authority, expiry: expiry}, nil
}

// The publisher pin is deliberately deny-only. Legacy Incus-role exemptions
// are not applicable to an independent deployment signer. The existing role
// preparation also compares this pin against SSH, review signing and the
// approved reviewer TLS server/client SPKIs before preparing transports.
func reserveObserverPressurePublisher(cohorts []observerPressureCohort, pins []string, publisherPin string) ([]string, error) {
	if publisherPin == "" {
		return pins, nil
	}
	if !observerPressurePin(publisherPin) || slices.Contains(pins, publisherPin) || len(pins) >= maxObserverPressureReserved {
		return nil, gatewayrpc.ErrConfiguration
	}
	for _, c := range cohorts {
		e := c.monitoring.Enrollment
		if e.DaemonSPKISHA256 == publisherPin || e.IncusClientSPKISHA256 == publisherPin {
			return nil, gatewayrpc.ErrConfiguration
		}
	}
	return append(slices.Clone(pins), publisherPin), nil
}

func observerPressureAuthorityLive(ctx context.Context) bool {
	return ctx != nil && ctx.Done() != nil && ctx.Err() == nil && observerpressureowner.ProofFresh(ctx)
}

func (a *authorizedObserverPressureAddon) live() bool {
	return a != nil && a.addon != nil && observerPressureAuthorityLive(a.authority) && time.Now().Before(a.expiry)
}

func (a *authorizedObserverPressureAddon) attach(handler *observerview.Handler) {
	if a.live() && handler != nil {
		a.addon.attach(handler)
	}
}

func (a *authorizedObserverPressureAddon) run(shutdown context.Context) {
	owner, release, ok := a.ownerContext(shutdown)
	if !ok {
		return
	}
	defer release()
	a.addon.run(owner)
}

func (a *authorizedObserverPressureAddon) ownerContext(shutdown context.Context) (context.Context, func(), bool) {
	if !a.live() || shutdown == nil || shutdown.Err() != nil {
		return nil, nil, false
	}
	// Use the authority as parent, so withdrawal or its earlier deadline
	// immediately cancels poller ownership. Shutdown relays cancellation
	// to this same owner and may supply an earlier deadline of its own.
	deadline := a.expiry
	if earlier, ok := shutdown.Deadline(); ok && earlier.Before(deadline) {
		deadline = earlier
	}
	owner, cancel := context.WithDeadline(a.authority, deadline)
	stop := context.AfterFunc(shutdown, cancel)
	release := func() {
		stop()
		cancel()
	}
	if shutdown.Err() != nil || owner.Err() != nil {
		release()
		return nil, nil, false
	}
	return owner, release, true
}
