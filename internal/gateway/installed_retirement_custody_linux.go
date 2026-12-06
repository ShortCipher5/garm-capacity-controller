//go:build linux

package gateway

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
)

const retirementCustodyStartupTimeout = 30 * time.Second

var ErrInstalledRetirementCustody = errors.New("installed Tier 1 owner custody unavailable")

// NewInstalledActiveGuardedNativeStock requires complete current custody
// before returning the bridge used by the installed writer. Later grant
// cycles recheck the selected host. Ledger-only fixtures use the model
// constructor without advertising installed custody.
func NewInstalledActiveGuardedNativeStock(ctx context.Context, store *admission.SQLiteStore, controller string, pools map[string]NativeStockPool) (*NativeStock, error) {
	if ctx == nil {
		return nil, ErrPolicy
	}
	f, err := NewActiveGuardedNativeStock(ctx, store, controller, pools)
	if err != nil {
		return nil, err
	}
	probe, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := f.VerifyInstalledRetirementCustody(probe); err != nil {
		return nil, ErrInstalledRetirementCustody
	}
	f.installedCustody = true
	return f, nil
}

// VerifyInstalledRetirementCustody checks current route enrollment and contacts
// each independently pinned custodian once per host. It does not grant
// lifecycle authority or replace the proof required by a retirement request.
func (f *NativeStock) VerifyInstalledRetirementCustody(ctx context.Context) error {
	if ctx == nil || !f.ActiveGuarded() || len(f.pools) == 0 {
		return ErrPolicy
	}
	ctx, cancel := context.WithTimeout(ctx, retirementCustodyStartupTimeout)
	defer cancel()
	if ctx.Err() != nil || f.checkAuthority(ctx) != nil {
		return ErrUnavailable
	}
	profiles, err := f.store.CurrentBrokerPoolProfiles(ctx)
	if err != nil {
		return ErrUnavailable
	}
	hosts, err := f.retirementCustodyHosts(profiles)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(hosts))
	for host := range hosts {
		keys = append(keys, host)
	}
	sort.Strings(keys)
	for _, host := range keys {
		if ctx.Err() != nil || hosts[host].VerifyInstalledRetirementCustody(ctx) != nil {
			return fmt.Errorf("%w: installed retirement custody proof failed for host %q", ErrUnavailable, host)
		}
	}
	// Do not report readiness against a profile changed while probing custody.
	if ctx.Err() != nil || f.checkAuthority(ctx) != nil {
		return ErrUnavailable
	}
	current, err := f.store.CurrentBrokerPoolProfiles(ctx)
	if err != nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	for id := range f.pools {
		if current[id].Sequence != profiles[id].Sequence {
			return ErrPolicy
		}
	}
	return nil
}

func (f *NativeStock) retirementCustodyHosts(profiles map[string]admission.BrokerPoolProfile) (map[string]*nativecontroller.Coordinator, error) {
	hosts := make(map[string]*nativecontroller.Coordinator)
	domains := make(map[string]admission.BrokerProfileDomain)
	for id, route := range f.pools {
		p, ok := profiles[id]
		if !ok || p.Pool != id || p.Sequence <= 0 || p.Authority != route.authority ||
			p.Authority.Controller != f.controller || route.metadata == nil ||
			p.SourceIdentity != route.metadata.ConfiguredSourceIdentity() ||
			len(route.hosts) == 0 || len(route.hosts) != len(p.Domains) {
			return nil, ErrPolicy
		}
		seen := make(map[string]struct{}, len(p.Domains))
		for _, d := range p.Domains {
			h, ok := route.hosts[d.Host]
			_, duplicate := seen[d.Host]
			if !ok || duplicate || h.coordinator == nil || h.binding != d.Sequence ||
				h.policy.Digest() != d.PolicyDigest || h.policy.DomainID() != d.DomainID {
				return nil, ErrPolicy
			}
			seen[d.Host] = struct{}{}
			if prior, ok := hosts[d.Host]; ok {
				if domains[d.Host] != d || !prior.SameInstalledRetirementCustody(h.coordinator) {
					return nil, ErrPolicy
				}
				continue
			}
			hosts[d.Host], domains[d.Host] = h.coordinator, d
		}
	}
	if len(hosts) == 0 {
		return nil, ErrPolicy
	}
	return hosts, nil
}
