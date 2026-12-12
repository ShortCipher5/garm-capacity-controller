//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
	"github.com/google/uuid"
)

// The gateway operator independently approves additions. A writer response,
// browser edit or stock discovery cannot add a provider certificate.
type fleetAdditions struct {
	Lanes []struct {
		Repository string                `json:"repository_id"`
		Scope      gatewayrpc.StockScope `json:"scope"`
	} `json:"lanes"`
}

type gatewayFleet struct {
	config             configuration
	reserved           []string
	gateway, allocator *tier1writer.Client
	source             *garmapi.DemandClient
}

type fleetView struct {
	handler http.Handler
	reader  *garmapi.DemandClient
	lanes   []string
	digest  [32]byte
	allowed map[admission.StockProviderAuthority]bool
}

func canonicalFleetID(id string) bool {
	v, err := uuid.Parse(id)
	return err == nil && v != uuid.Nil && id == v.String()
}

func (f gatewayFleet) load() (*fleetView, error) {
	c := f.config
	w := c.ActiveTier1Writer
	scopes := slices.Clone(c.StockProviderScopes)
	lanes := slices.Clone(w.GuardedDirLanePools)
	repos := slices.Clone(c.AllocatorLoop.RepositoryIDs)
	providers := slices.Clone(c.Garm.Providers)
	var pins []garmapi.FleetPoolPin
	var raw []byte
	if w.AdditionalLanesFile != "" {
		var err error
		raw, err = securefiles.Read(w.AdditionalLanesFile, gatewayrpc.MaximumRequestBytes)
		var extra fleetAdditions
		if err != nil || gatewayrpc.Decode(bytes.NewReader(raw), &extra) != nil || extra.Lanes == nil || len(scopes)+len(extra.Lanes) > 1000 {
			return nil, gatewayrpc.ErrConfiguration
		}
		for _, l := range extra.Lanes {
			s := l.Scope
			if !canonicalFleetID(s.PoolID) || !canonicalFleetID(l.Repository) || s.Controller != c.Controller || slices.ContainsFunc(scopes, func(prev gatewayrpc.StockScope) bool { return prev.PoolID == s.PoolID }) {
				return nil, gatewayrpc.ErrConfiguration
			}
			pins = append(pins, garmapi.FleetPoolPin{Pool: s.PoolID, Repository: l.Repository, Provider: s.ProviderName})
			scopes = append(scopes, s)
			lanes = append(lanes, s.PoolID)
			if !slices.Contains(repos, l.Repository) {
				repos = append(repos, l.Repository)
			}
			if !slices.Contains(providers, s.ProviderName) {
				providers = append(providers, s.ProviderName)
			}
		}
	}
	allowed := map[admission.StockProviderAuthority]bool{}
	authorities := make([]admission.StockProviderAuthority, 0, len(scopes))
	for _, s := range scopes {
		a := admission.StockProviderAuthority{Controller: s.Controller, PoolID: s.PoolID, ProviderName: s.ProviderName, ClientFingerprint: s.ClientFingerprint}
		authorities = append(authorities, a)
		allowed[a] = true
	}
	bridge, err := tier1writer.NewGatewayStockBridge(f.gateway, c.Controller, authorities)
	if err != nil {
		return nil, err
	}
	handler, err := gatewayrpc.NewStandaloneActiveNativeStockHandler(bridge, scopes, f.reserved)
	if err != nil {
		return nil, err
	}
	reader, err := f.source.ManagedFleetView(providers, repos, pins)
	if err != nil {
		return nil, err
	}
	return &fleetView{handler, reader, lanes, sha256.Sum256(raw), allowed}, nil
}

// Recheck the same protected input at dispatch. The writer still checks the
// current generation, policy revision and exact job in its own transaction.
func (f gatewayFleet) resolve() (*garmapi.DemandClient, brokerinput.ActiveGrantIssuer, brokerinput.PreparationGuard, error) {
	view, err := f.load()
	if err != nil {
		return nil, nil, nil, err
	}
	issue := guardedDirAllocator(f.allocator, f.config.ActiveTier1Writer.GuardedDirIntents, view.lanes)
	guard := func(pool string) error {
		raw, err := securefiles.Read(f.config.ActiveTier1Writer.AdditionalLanesFile, gatewayrpc.MaximumRequestBytes)
		if err != nil || sha256.Sum256(raw) != view.digest || pool != "" && !slices.Contains(view.lanes, pool) {
			return tier1writer.ErrFenced
		}
		return nil
	}
	return view.reader, func(ctx context.Context, generation uint64, batch admission.BrokerGrantBatch) (brokerinput.GrantCycleResult, error) {
		if guard("") != nil {
			return brokerinput.GrantCycleResult{}, tier1writer.ErrFenced
		}
		for _, g := range batch.Grants {
			if !view.allowed[g.Authority] {
				return brokerinput.GrantCycleResult{}, tier1writer.ErrFenced
			}
		}
		return issue(ctx, generation, batch)
	}, guard, nil
}

func (f gatewayFleet) handler(base http.Handler) http.Handler {
	if f.config.ActiveTier1Writer.AdditionalLanesFile == "" {
		return base
	}
	// Rebuilding per-request allowlists must not multiply handler concurrency.
	gate := make(chan struct{}, 64)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case gate <- struct{}{}:
			defer func() { <-gate }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		// The operator cannot shadow or revoke startup leaves via the additions
		// file. Their original recovery path survives invalid staged additions.
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			leaf := tier1writer.LeafFingerprint(r.TLS.PeerCertificates[0])
			for _, s := range f.config.StockProviderScopes {
				if s.ClientFingerprint == leaf {
					base.ServeHTTP(w, r)
					return
				}
			}
		}
		view, err := f.load()
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		view.handler.ServeHTTP(w, r)
	})
}
