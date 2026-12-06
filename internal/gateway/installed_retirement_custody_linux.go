//go:build linux

package gateway

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
)

const retirementCustodyStartupTimeout = 30 * time.Second

// A fixed bound permits multiple sites without unbounded simultaneous mTLS handshakes.
const retirementCustodyProbeWorkers = 4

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
	if err := probeRetirementCustodyHosts(ctx, keys, func(ctx context.Context, host string) error {
		return hosts[host].VerifyInstalledRetirementCustody(ctx)
	}); err != nil {
		return err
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

// probeRetirementCustodyHosts shares the caller's aggregate deadline, cancels
// outstanding reads on the first failure, and always joins the bounded workers.
func probeRetirementCustodyHosts(ctx context.Context, hosts []string, verify func(context.Context, string) error) error {
	if ctx == nil || ctx.Err() != nil || len(hosts) == 0 || verify == nil {
		return ErrUnavailable
	}
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan string)
	failed := make(chan error, 1)
	var workers sync.WaitGroup
	for range min(retirementCustodyProbeWorkers, len(hosts)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for host := range jobs {
				if workCtx.Err() != nil {
					return
				}
				if verify(workCtx, host) != nil {
					select {
					case failed <- fmt.Errorf("%w: installed retirement custody proof failed for host %q", ErrUnavailable, host):
					default:
					}
					cancel()
					return
				}
			}
		}()
	}
send:
	for _, host := range hosts {
		select {
		case <-workCtx.Done():
			break send
		case jobs <- host:
		}
	}
	close(jobs)
	workers.Wait()
	select {
	case err := <-failed:
		return err
	default:
	}
	if workCtx.Err() != nil {
		return ErrUnavailable
	}
	return nil
}
