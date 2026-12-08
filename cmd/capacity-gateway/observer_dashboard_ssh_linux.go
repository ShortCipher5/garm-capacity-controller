//go:build linux

package main

import (
	"context"
	"maps"
	"sort"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
	"golang.org/x/crypto/ssh"
)

type observerDashboardSSHIdentity struct {
	host            string
	localSigner     observerPressureReservationEvidence
	peerSlot        observerPressureReservationSlot
	expectedPeerPin string // configured exact key, not authenticated peer evidence
}

type observerDashboardSSHSnapshot struct {
	targets  map[string]sshinventory.Config
	keyFiles map[string]string
	clients  map[string]*sshinventory.Client
	roster   []observerDashboardSSHIdentity
}

// prepareObserverDashboardSSH loads each configured, referenced inventory
// alias once using the original protected parser. Optional future startup
// can supply its result to the normal observer constructors. Do not call
// the legacy lazy resolver after enabling a prepared launch. This stage
// has no network calls and does not prove host custody or peer identity.
func prepareObserverDashboardSSH(ctx context.Context, c observerDashboardConfig) (*observerDashboardSSHSnapshot, error) {
	if len(c.WholeHostKeyFiles) > 8 {
		return nil, gatewayrpc.ErrConfiguration
	}
	return prepareObserverDashboardSSHWithResolver(ctx, c, sshinventory.PrivateKeyFiles(c.WholeHostKeyFiles))
}

func prepareObserverDashboardSSHWithResolver(ctx context.Context, c observerDashboardConfig, load sshinventory.KeyResolver) (*observerDashboardSSHSnapshot, error) {
	bad := gatewayrpc.ErrConfiguration
	if ctx == nil || ctx.Err() != nil || load == nil || len(c.WholeHosts) > 8 || len(c.WholeHostKeyFiles) > 8 {
		return nil, bad
	}
	s := &observerDashboardSSHSnapshot{
		targets: maps.Clone(c.WholeHosts), keyFiles: maps.Clone(c.WholeHostKeyFiles),
		clients: make(map[string]*sshinventory.Client, len(c.WholeHosts)),
	}
	hostIDs := make([]string, 0, len(s.targets))
	aliases := map[string]bool{}
	paths := map[string]string{}
	for host, target := range s.targets {
		if !observerPressureHostID.MatchString(host) || target.User != "garm-inventory" || s.keyFiles[target.CredentialRef] == "" {
			return nil, bad
		}
		// Reject malformed configured targets before opening key files; the
		// same constructor validates the exact host key and literal endpoint.
		if _, err := sshinventory.New(target, func(context.Context, string) (ssh.Signer, error) {
			return nil, sshinventory.ErrInventory
		}); err != nil {
			return nil, bad
		}
		alias := target.CredentialRef
		path := s.keyFiles[alias]
		if previous, exists := paths[path]; exists && previous != alias {
			return nil, bad
		}
		paths[path] = alias
		hostIDs = append(hostIDs, host)
		aliases[alias] = true
	}
	// An unused file reference cannot be silently counted as having proven
	// signer evidence. This is stricter in explicit prepared mode only.
	if len(aliases) != len(s.keyFiles) {
		return nil, bad
	}
	sort.Strings(hostIDs)
	signers := make(map[string]ssh.Signer, len(aliases))
	for _, host := range hostIDs {
		if ctx.Err() != nil {
			return nil, bad
		}
		target := s.targets[host]
		ref := target.CredentialRef
		signer, known := signers[ref]
		if !known {
			var err error
			signer, err = load(ctx, ref)
			if err != nil || signer == nil || ctx.Err() != nil {
				return nil, bad
			}
			signers[ref] = signer
		}
		client, ids, err := sshinventory.NewRetainedInventoryClient(target, signer)
		if err != nil {
			return nil, bad
		}
		s.clients[host] = client
		s.roster = append(s.roster, observerDashboardSSHIdentity{host: host,
			localSigner: observerPressureReservationEvidence{
				slot:  observerPressureReservationSlot{id: "inventory-signer-" + host, role: pressureReservedInventorySSHSigner},
				alias: ref, pin: ids.LocalSignerSPKISHA256,
			},
			peerSlot:        observerPressureReservationSlot{id: "inventory-peer-" + host, role: pressureReservedInventorySSHPeer},
			expectedPeerPin: ids.ExpectedHostSPKISHA256,
		})
	}
	if ctx.Err() != nil {
		return nil, bad
	}
	return s, nil
}

func (s *observerDashboardSSHSnapshot) identities() []observerDashboardSSHIdentity {
	if s == nil {
		return nil
	}
	return append([]observerDashboardSSHIdentity(nil), s.roster...)
}

func (s *observerDashboardSSHSnapshot) matches(c observerDashboardConfig) bool {
	if s == nil || !maps.Equal(s.targets, c.WholeHosts) || !maps.Equal(s.keyFiles, c.WholeHostKeyFiles) ||
		len(s.clients) != len(c.WholeHosts) || len(s.roster) != len(c.WholeHosts) {
		return false
	}
	for h := range c.WholeHosts {
		if s.clients[h] == nil {
			return false
		}
	}
	return true
}

func (s *observerDashboardSSHSnapshot) headroomSources(c observerDashboardConfig) (map[string]observerview.HeadroomSource, error) {
	if !s.matches(c) {
		return nil, gatewayrpc.ErrConfiguration
	}
	sources := make(map[string]observerview.HeadroomSource, len(s.clients))
	for id, client := range s.clients {
		sources[id] = client
	}
	return sources, nil
}
