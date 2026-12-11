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

func openGuardedDirStockInventory(ctx context.Context, store *admission.SQLiteStore, cfg writerGarmConfig, controller string, bundles []fleetEnrollmentBundle) (tier1writer.GuardedDirStockInventory, func(), error) {
	if !cfg.ManagedProxy {
		return nil, func() {}, nil
	}
	act, _, err := store.LookupTier1Activation(ctx)
	if err != nil {
		return nil, func() {}, err
	}
	providers := map[string]bool{}
	for _, scope := range act.Spec.Scopes {
		if !act.Spec.IsPoolDetached(scope.PoolID) {
			providers[scope.Authority.ProviderName] = true
		}
	}
	for _, scope := range act.Spec.BirthScopes {
		if !act.Spec.IsPoolDetached(scope.Scope.PoolID) {
			providers[scope.Authority.ProviderName] = true
		}
	}
	for _, bundle := range bundles {
		if bundle.parsedRecipe != nil && bundle.parsedRecipe.Request.Authority.ProviderName != "" {
			providers[bundle.parsedRecipe.Request.Authority.ProviderName] = true
		}
	}
	names := make([]string, 0, len(providers))
	for name := range providers {
		names = append(names, name)
	}
	slices.Sort(names)
	trust, err := securefiles.LoadTLS(cfg.TLS)
	if err != nil {
		return nil, func() {}, err
	}
	source, err := garmapi.NewManagedControllerInventory(cfg.Endpoint, cfg.ProxyServerKeyPin, controller, trust, names)
	if err != nil {
		return nil, func() {}, err
	}
	return guardedStockInventory{Client: source, store: store, endpoint: cfg.Endpoint, pin: cfg.ProxyServerKeyPin, trust: trust}, source.Close, nil
}

func startWriterGuardedDirInventory(ctx context.Context, store *admission.SQLiteStore, cfg writerServeConfig) (*tier1writer.GuardedDirInventoryReconciler, func(), error) {
	active, _, err := store.LookupTier1Activation(ctx)
	if err != nil {
		return nil, func() {}, err
	}
	if len(active.Spec.BirthScopes) == 0 && len(cfg.DirLaneProvisioners) == 0 && len(cfg.GuardedDirInventory) == 0 && cfg.FleetDashboard == nil {
		return nil, func() {}, nil
	}
	reconciler := &tier1writer.GuardedDirInventoryReconciler{Store: store, Hosts: make(map[string]tier1writer.GuardedDirHostInventory)}
	closeClients := []func(){}
	cleanup := func() {
		for _, closeClient := range closeClients {
			closeClient()
		}
	}
	if cfg.Garm.ManagedProxy {
		stock, closeStock, err := openGuardedDirStockInventory(ctx, store, cfg.Garm, cfg.Controller, loadFleetEnrollmentBundles(cfg.FleetDashboard))
		if err == nil && stock != nil {
			reconciler.Stock = stock
			closeClients = append(closeClients, closeStock)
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
		return nil, func() {}, err
	}
	return reconciler, func() { stop(); cleanup() }, nil
}

type guardedStockInventory struct {
	*garmapi.Client
	store    *admission.SQLiteStore
	endpoint string
	pin      string
	trust    *tls.Config
}

func (c guardedStockInventory) Instances(ctx context.Context) ([]gateway.GarmInstance, error) {
	rows, err := c.Client.Instances(ctx)
	if err != nil {
		return nil, err
	}
	source := c.InventoryIdentity()
	act, _, err := c.store.LookupTier1Activation(ctx)
	if err != nil || source == "" {
		return nil, garmapi.ErrInventory
	}
	seen := map[string]bool{}
	check := func(authority admission.StockProviderAuthority, repository, sourceID string) error {
		if seen[authority.PoolID] {
			return nil
		}
		seen[authority.PoolID] = true
		observation, err := stockidentity.Observe(ctx, stockidentity.Configuration{
			Endpoint: c.endpoint, Provider: authority.ProviderName, Pool: authority.PoolID,
			TLS: c.trust, ManagedServerKeyPin: c.pin, ManagedControllerID: act.Spec.ControllerID,
		})
		if err != nil || !observation.Valid() || observation.Facts().Repository != repository ||
			observation.SourceIdentity() != source || sourceID != "" && sourceID != source {
			return garmapi.ErrInventory
		}
		return nil
	}
	for _, scope := range act.Spec.Scopes {
		if act.Spec.IsPoolDetached(scope.PoolID) {
			continue
		}
		if err := check(scope.Authority, scope.RepositoryID, ""); err != nil {
			return nil, err
		}
	}
	for _, scope := range act.Spec.BirthScopes {
		if act.Spec.IsPoolDetached(scope.Scope.PoolID) {
			continue
		}
		if err := check(scope.Authority, scope.Scope.RepositoryID, scope.SourceIdentity); err != nil {
			return nil, err
		}
	}
	return rows, nil
}
