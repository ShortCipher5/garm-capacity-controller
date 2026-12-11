//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type writerGuardedDirInventoryConfig map[string]dirinventory.ClientConfig

func startWriterGuardedDirInventory(ctx context.Context, store *admission.SQLiteStore, cfg writerServeConfig) (func(), error) {
	active, _, err := store.LookupTier1Activation(ctx)
	if err != nil {
		return nil, err
	}
	if len(active.Spec.BirthScopes) == 0 && len(cfg.DirLaneProvisioners) == 0 && len(cfg.GuardedDirInventory) == 0 {
		return func() {}, nil
	}
	reconciler := tier1writer.GuardedDirInventoryReconciler{Store: store, Hosts: make(map[string]tier1writer.GuardedDirHostInventory)}
	closeClients := []func(){}
	cleanup := func() {
		for _, closeClient := range closeClients {
			closeClient()
		}
	}
	if cfg.Garm.ManagedProxy {
		providers := map[string]bool{}
		for _, scope := range active.Spec.Scopes {
			providers[scope.Authority.ProviderName] = true
		}
		for _, scope := range active.Spec.BirthScopes {
			providers[scope.Authority.ProviderName] = true
		}
		names := make([]string, 0, len(providers))
		for name := range providers {
			names = append(names, name)
		}
		slices.Sort(names)
		if trust, err := securefiles.LoadTLS(cfg.Garm.TLS); err == nil {
			if source, err := garmapi.NewManagedControllerInventory(cfg.Garm.Endpoint, cfg.Garm.ProxyServerKeyPin, cfg.Controller, trust, names); err == nil {
				reconciler.Stock = configuredGuardedStockInventory(source, active.Spec, cfg.Garm, trust)
				closeClients = append(closeClients, source.Close)
			}
		}
	}
	birthPins := make(map[string]string, len(active.Spec.BirthScopes))
	for _, scope := range active.Spec.BirthScopes {
		birthPins[scope.Scope.Host] = scope.Scope.HostIdentitySHA256
	}
	identities, pins := map[string]bool{}, map[string]bool{}
	for host, config := range cfg.GuardedDirInventory {
		if host != config.Host || !isHex32(config.HostIdentitySHA256) || identities[config.HostIdentitySHA256] || pins[config.ServerSPKI] ||
			birthPins[host] != "" && birthPins[host] != config.HostIdentitySHA256 {
			// Ambiguous host ownership must block the complete snapshot.
			clear(reconciler.Hosts)
			break
		}
		client, err := config.Open()
		if err != nil {
			continue
		}
		identities[config.HostIdentitySHA256], pins[config.ServerSPKI] = true, true
		reconciler.Hosts[host] = client.Inventory
		closeClients = append(closeClients, client.Close)
	}
	stop, err := reconciler.Start(ctx)
	if err != nil {
		cleanup()
		return nil, err
	}
	return func() { stop(); cleanup() }, nil
}

type guardedStockPool struct {
	config               stockidentity.Configuration
	repository, sourceID string
}

type guardedStockInventory struct {
	*garmapi.Client
	pools map[string]guardedStockPool
}

func configuredGuardedStockInventory(client *garmapi.Client, spec admission.Tier1ActivationSpec, cfg writerGarmConfig, trust *tls.Config) guardedStockInventory {
	pools := make(map[string]guardedStockPool, len(spec.Scopes)+len(spec.BirthScopes))
	add := func(authority admission.StockProviderAuthority, repository, source string) {
		pools[authority.PoolID] = guardedStockPool{config: stockidentity.Configuration{Endpoint: cfg.Endpoint, Provider: authority.ProviderName,
			Pool: authority.PoolID, TLS: trust, ManagedServerKeyPin: cfg.ProxyServerKeyPin, ManagedControllerID: spec.ControllerID},
			repository: repository, sourceID: source}
	}
	for _, scope := range spec.Scopes {
		add(scope.Authority, scope.RepositoryID, "")
	}
	for _, scope := range spec.BirthScopes {
		add(scope.Authority, scope.Scope.RepositoryID, scope.SourceIdentity)
	}
	return guardedStockInventory{Client: client, pools: pools}
}

func (c guardedStockInventory) Instances(ctx context.Context) ([]gateway.GarmInstance, error) {
	rows, err := c.Client.Instances(ctx)
	if err != nil {
		return nil, err
	}
	source := c.InventoryIdentity()
	if source == "" || len(c.pools) == 0 {
		return nil, garmapi.ErrInventory
	}
	for _, pool := range c.pools {
		observation, err := stockidentity.Observe(ctx, pool.config)
		if err != nil || !observation.Valid() || observation.Facts().Repository != pool.repository ||
			observation.SourceIdentity() != source || pool.sourceID != "" && pool.sourceID != source {
			return nil, garmapi.ErrInventory
		}
	}
	return rows, nil
}
