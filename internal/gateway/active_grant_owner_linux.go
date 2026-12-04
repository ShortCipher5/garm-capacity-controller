//go:build linux

package gateway

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// ObserveActiveGrantOwners uses only the writer-owned activated pool/host
// coordinates. Allocator request fields select an enrolled pair but cannot
// supply an endpoint, an expected incarnation, or an authenticated observation.
func (f *NativeStock) ObserveActiveGrantOwners(ctx context.Context, b admission.BrokerGrantBatch) (map[int64]nativeidentity.OwnerEpochObservation, error) {
	refuse := func() (map[int64]nativeidentity.OwnerEpochObservation, error) {
		return nil, admission.ErrNativeOwnerFence
	}
	if !f.ActiveGuarded() || ctx == nil || ctx.Err() != nil || len(b.Grants) == 0 || len(b.Grants) > 1000 {
		return refuse()
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out := make(map[int64]nativeidentity.OwnerEpochObservation)
	for _, g := range b.Grants {
		if ctx.Err() != nil {
			return refuse()
		}
		route, ok := f.pools[g.Authority.PoolID]
		if !ok || route.authority != g.Authority {
			return refuse()
		}
		host, ok := route.hosts[g.Host]
		if !ok || host.binding <= 0 || host.coordinator == nil {
			return refuse()
		}
		if _, seen := out[host.binding]; seen {
			continue
		}
		obs, err := host.coordinator.ObserveGrantOwnerEpoch(ctx)
		if err != nil || !obs.Valid() {
			return refuse()
		}
		out[host.binding] = obs
	}
	if ctx.Err() != nil {
		return refuse()
	}
	return out, nil
}
