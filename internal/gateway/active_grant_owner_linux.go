//go:build linux

package gateway

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// ObserveActiveGrantEvidence uses only the writer-owned activated pool/host
// coordinates. Allocator request fields select an enrolled pair but cannot
// supply an endpoint, an expected incarnation, or an authenticated observation.
// A newly issued grant requires current installed custody for its selected host.
func (f *NativeStock) ObserveActiveGrantEvidence(ctx context.Context, b admission.BrokerGrantBatch) admission.ActiveBrokerGrantEvidence {
	if !f.ActiveGuarded() || ctx == nil || ctx.Err() != nil || len(b.Grants) == 0 || len(b.Grants) > 1000 {
		return admission.ActiveBrokerGrantEvidence{}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out := admission.ActiveBrokerGrantEvidence{
		Owners: make(map[int64]nativeidentity.OwnerEpochObservation),
		Pools:  make(map[string]stockidentity.Observation),
	}
	for _, g := range b.Grants {
		route, ok := f.pools[g.Authority.PoolID]
		if ctx.Err() != nil || !ok || route.authority != g.Authority {
			return admission.ActiveBrokerGrantEvidence{}
		}
		host, ok := route.hosts[g.Host]
		if !ok || host.binding <= 0 || host.coordinator == nil {
			return admission.ActiveBrokerGrantEvidence{}
		}
		if _, seen := out.Owners[host.binding]; !seen {
			if f.installedCustody && host.coordinator.VerifyInstalledRetirementCustody(ctx) != nil {
				return admission.ActiveBrokerGrantEvidence{}
			}
			obs, err := host.coordinator.ObserveGrantOwnerEpoch(ctx)
			if err != nil || !obs.Valid() {
				return admission.ActiveBrokerGrantEvidence{}
			}
			out.Owners[host.binding] = obs
		}
		if _, seen := out.Pools[g.Authority.PoolID]; !seen {
			obs, _ := stockidentity.Observe(ctx, route.ownership)
			out.Pools[g.Authority.PoolID] = obs
		}
	}
	return out
}
