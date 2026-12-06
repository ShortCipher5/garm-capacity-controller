package main

import (
	"context"
	"crypto/tls"
	"fmt"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
)

type nativeStockHostConfiguration struct {
	DomainBindingSequence int64                `json:"domain_binding_sequence"`
	Policy                nativeapi.PolicySpec `json:"policy"`
	OwnerEndpoint         string               `json:"owner_endpoint"`
	OwnerTLS              securefiles.TLSFiles `json:"owner_tls"`
	OwnerClientLeaf       string               `json:"owner_client_leaf"`
	OwnerServerLeaf       string               `json:"owner_server_leaf"`
	RequireOwnerEpoch     bool                 `json:"require_owner_epoch,omitempty"`
	ExpectedOwnerEpoch    string               `json:"expected_owner_epoch,omitempty"`
	ExpectedOwnerScope    string               `json:"expected_owner_scope,omitempty"`
}
type nativeStockPoolConfiguration struct {
	MetadataURL string                                  `json:"metadata_url"`
	GitHubURL   string                                  `json:"github_url"`
	Hosts       map[string]nativeStockHostConfiguration `json:"hosts"`
}

// validateNativeStockActivation enforces the single explicit, default-off
// guarded activation path with zero fallback to the unguarded native facade.
// An owner-epoch host flag alone never activates guarded mode and cannot
// silently construct an unguarded NewNativeStock facade.
func validateNativeStockActivation(c configuration) error {
	if !c.EnableGuardedNativeStock {
		for _, pool := range c.NativeStock {
			for _, host := range pool.Hosts {
				if host.RequireOwnerEpoch {
					return gatewayrpc.ErrConfiguration
				}
			}
		}
		return nil
	}
	if len(c.NativeStock) == 0 {
		return gatewayrpc.ErrConfiguration
	}
	if c.AllocatorLoop == nil || validateAllocatorLoop(c.AllocatorLoop) != nil || len(c.AllocatorLoop.RepositoryIDs) == 0 {
		return gatewayrpc.ErrConfiguration
	}
	for _, pool := range c.NativeStock {
		if len(pool.Hosts) == 0 {
			return gatewayrpc.ErrConfiguration
		}
	}
	return nil
}

// nativeStockScopes checks only the local one-scope-per-pool configuration.
// Non-native stock routing uses a separate per-client-leaf scope contract.
func nativeStockScopes(c configuration) (map[string]gatewayrpc.StockScope, error) {
	if err := validateNativeStockActivation(c); err != nil {
		return nil, err
	}
	if len(c.NativeStock) == 0 {
		return nil, nil
	}
	if !c.EnableStockProvider && !c.EnableGuardedNativeStock {
		return nil, gatewayrpc.ErrConfiguration
	}
	scopes := map[string]gatewayrpc.StockScope{}
	for _, scope := range c.StockProviderScopes {
		if _, duplicate := scopes[scope.PoolID]; duplicate {
			return nil, gatewayrpc.ErrConfiguration
		}
		scopes[scope.PoolID] = scope
	}
	if len(scopes) != len(c.NativeStock) {
		return nil, gatewayrpc.ErrConfiguration
	}
	for id := range c.NativeStock {
		scope, ok := scopes[id]
		if !ok || scope.Controller != c.Controller {
			return nil, gatewayrpc.ErrConfiguration
		}
	}
	return scopes, nil
}

// buildNativeStock wires real implementations, but no flag or configuration
// substitutes for production authority. Active runtime stores are refused before
// reading owner key files or contacting metadata/native owners. When
// EnableGuardedNativeStock is set, it constructs only gateway.NewGuardedNativeStock
// with explicit owner-epoch enforcement and never falls back to NewNativeStock.
func buildNativeStock(ctx context.Context, store *admission.SQLiteStore, c configuration, token string, trust *tls.Config) (*gateway.NativeStock, func(), error) {
	closeAll := func() {}
	if err := validateNativeStockActivation(c); err != nil {
		return nil, closeAll, err
	}
	if len(c.NativeStock) == 0 {
		return nil, closeAll, nil
	}
	if store != nil && store.RuntimeLineageBound() && c.EnableGuardedNativeStock {
		return nil, closeAll, fmt.Errorf("%w: installed guarded stock requires the separate Tier 1 writer and independently pinned owner write-attempt custody", gatewayrpc.ErrConfiguration)
	}
	if store == nil || store.RuntimeLineageBound() {
		return nil, closeAll, gatewayrpc.ErrConfiguration
	}
	scopes, err := nativeStockScopes(c)
	if err != nil {
		return nil, closeAll, err
	}
	if trust == nil {
		var e error
		trust, e = securefiles.LoadTLS(c.Garm.TLS)
		if e != nil {
			return nil, closeAll, gatewayrpc.ErrConfiguration
		}
	}
	clients := []*stockjit.Client{}
	cleanup := func() {
		for _, client := range clients {
			client.Close()
		}
	}
	pools := map[string]gateway.NativeStockPool{}
	for id, configured := range c.NativeStock {
		scope := scopes[id]
		ownership := stockidentity.Configuration{Endpoint: c.Garm.Endpoint, Token: token, Provider: scope.ProviderName, Pool: id, TLS: trust}
		policy := stockjit.Policy{MetadataURL: configured.MetadataURL, ControllerID: c.Controller, PoolID: id, GitHubURL: configured.GitHubURL}
		var metadata *stockjit.Client
		var e error
		if c.Garm.ManagedProxy {
			if token != "" || c.Garm.TokenFile != "" {
				cleanup()
				return nil, closeAll, gatewayrpc.ErrConfiguration
			}
			ownership.ManagedServerKeyPin = c.Garm.ProxyServerKeyPin
			ownership.ManagedControllerID = c.Controller
			metadata, e = stockjit.NewManaged(ctx, policy, ownership)
		} else {
			metadata, e = stockjit.New(policy, trust)
		}
		if e != nil {
			cleanup()
			return nil, closeAll, gatewayrpc.ErrConfiguration
		}
		clients = append(clients, metadata)
		pool := gateway.NativeStockPool{Metadata: metadata, Ownership: ownership, Hosts: map[string]nativecontroller.Configuration{}}

		for host, config := range configured.Hosts {
			policy, e := nativeapi.NewPolicy(config.Policy)
			if e != nil || !policy.Protected() || policy.Controller() != c.Controller || policy.Host() != host {
				cleanup()
				return nil, closeAll, gatewayrpc.ErrConfiguration
			}
			credentials, e := securefiles.LoadTLS(config.OwnerTLS)
			if e != nil {
				cleanup()
				return nil, closeAll, gatewayrpc.ErrConfiguration
			}
			requireOwnerEpoch := config.RequireOwnerEpoch || c.EnableGuardedNativeStock
			pool.Hosts[host] = nativecontroller.Configuration{
				Store: store, Policy: policy, DomainBindingSequence: config.DomainBindingSequence, RequireOwnerEpoch: requireOwnerEpoch,
				Owner: nativeidentity.Configuration{Endpoint: config.OwnerEndpoint, TLS: credentials, DomainID: policy.DomainID(), PolicyDigest: policy.Digest(),
					OwnerClientLeaf: config.OwnerClientLeaf, OwnerServerLeaf: config.OwnerServerLeaf, ExpectedOwnerEpoch: config.ExpectedOwnerEpoch, ExpectedOwnerScope: config.ExpectedOwnerScope},
			}
		}
		pools[id] = pool
	}
	var facade *gateway.NativeStock
	var e error
	if c.EnableGuardedNativeStock {
		facade, e = gateway.NewGuardedNativeStock(ctx, store, c.Controller, pools)
	} else {
		facade, e = gateway.NewNativeStock(ctx, store, c.Controller, pools)
	}
	if e != nil {
		cleanup()
		return nil, closeAll, gatewayrpc.ErrConfiguration
	}
	return facade, cleanup, nil
}
