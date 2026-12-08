//go:build linux

package garmapi

import (
	"context"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
)

// ObserveManagedAssignments includes disabled and foreign-repository pools
// under the enrolled providers. The installed writer must compare all of them
// with its canonical roster before deriving a collector scope.
func (c *DemandClient) ObserveManagedAssignments(ctx context.Context) (gateway.ManagedAssignments, error) {
	return c.observeManagedAssignments(ctx, false)
}

// ObserveCollectorAssignments refuses the general managed writer credential.
func (c *DemandClient) ObserveCollectorAssignments(ctx context.Context) (gateway.ManagedAssignments, error) {
	return c.observeManagedAssignments(ctx, true)
}

func (c *DemandClient) observeManagedAssignments(ctx context.Context, collector bool) (gateway.ManagedAssignments, error) {
	if c == nil || c.registrationOwner == nil || c.registrationOwner.closed.Load() ||
		c.discovery == nil || c.discovery.management.managedSource == nil || ctx == nil || ctx.Err() != nil {
		return gateway.ManagedAssignments{}, ErrManagement
	}
	client := c.discovery.management
	pools, err := client.discoverPools(ctx, strings.TrimSuffix(client.base, "/api/v1")+managedsource.SiteAssignmentsPath)
	source := c.SourceIdentity()
	if err != nil || len(pools.Pools) == 0 || len(pools.Pools) > 128 || source == "" ||
		(collector && !pools.siteCollector) || len(pools.MissingConfiguredPoolIDs) != 0 || ctx.Err() != nil || c.registrationOwner.closed.Load() {
		return gateway.ManagedAssignments{}, ErrManagement
	}
	out := gateway.ManagedAssignments{Source: source, Guard: pools.siteGuard, Epoch: pools.siteEpoch, Pools: make([]gateway.ManagedAssignment, 0, len(pools.Pools))}
	for _, pool := range pools.Pools {
		out.Pools = append(out.Pools, gateway.ManagedAssignment{
			Pool: pool.ID, Provider: pool.ProviderName, OwnerKind: pool.OwnerKind, Owner: pool.OwnerID,
			OwnershipFingerprint: pool.OwnershipFingerprint,
		})
	}
	return out, nil
}
