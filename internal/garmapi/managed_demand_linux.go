package garmapi

import (
	"crypto/tls"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
)

// NewManagedDemand reads scoped demand through the private pinned supervisor.
// Identity remains empty until an authenticated response supplies real source
// provenance. This client has neither a stock credential nor a write transport.
func NewManagedDemand(endpoint, serverKeyPin, expectedControllerID string, trust *tls.Config, providers, repositoryIDs []string) (*DemandClient, error) {
	return NewManagedDemandWithServerName(endpoint, serverKeyPin, expectedControllerID, "", trust, providers, repositoryIDs)
}

func NewManagedDemandWithServerName(endpoint, serverKeyPin, expectedControllerID, serverName string, trust *tls.Config, providers, repositoryIDs []string) (*DemandClient, error) {
	source, err := managedsource.NewWithServerName(endpoint, serverKeyPin, expectedControllerID, serverName, trust)
	if err != nil {
		return nil, ErrInventory
	}
	c, err := NewDemand(endpoint, "managed-mtls-not-a-stock-token", trust, providers, repositoryIDs)
	if err != nil {
		return nil, err
	}
	m := c.discovery.management
	m.client.http.Transport = source
	m.managedSource = source
	c.registrationOwner = &runningRegistrationOwner{}
	return c, nil
}

type FleetPoolPin struct{ Pool, Repository, Provider string }

// ManagedFleetView selects a fresh immutable read scope for one allocator
// cycle. The supervisor transport, source identity, cancellation and discovery
// gate belong to the original reader. The view cannot redirect or write.
func (c *DemandClient) ManagedFleetView(providers, repositories []string, pins []FleetPoolPin) (*DemandClient, error) {
	if c == nil || c.discovery == nil || c.discovery.management == nil || len(providers) == 0 || len(providers) > 1000 || len(repositories) == 0 || len(repositories) > 1000 {
		return nil, ErrManagement
	}
	m := c.discovery.management
	if m.managedSource == nil || m.writes || m.client.http.Transport != m.managedSource || c.registrationOwner == nil || c.registrationOwner.closed.Load() {
		return nil, ErrManagement
	}
	client := *m.client
	client.providers = map[string]bool{}
	for _, p := range providers {
		if !boundedSettingText(p, 256) || strings.TrimSpace(p) != p || client.providers[p] {
			return nil, ErrManagement
		}
		client.providers[p] = true
	}
	repos := map[string]bool{}
	for _, r := range repositories {
		if !managementID(r) || repos[r] {
			return nil, ErrManagement
		}
		repos[r] = true
	}
	pools := map[string]FleetPoolPin{}
	for _, pin := range pins {
		if !managementID(pin.Pool) || !repos[pin.Repository] || !client.providers[pin.Provider] || pools[pin.Pool].Pool != "" {
			return nil, ErrManagement
		}
		pools[pin.Pool] = pin
	}
	reader := &ManagementClient{managedSource: m.managedSource, client: &client, base: m.base, pools: map[string]bool{}, repositories: map[string]bool{}, discoveryGate: m.discoveryGate}
	return &DemandClient{fleetPools: pools, discovery: &PoolDiscoveryClient{management: reader}, repositories: repos, registrationOwner: c.registrationOwner}, nil
}
