//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"slices"
	"sync"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type writerGuardedDirInventoryConfig map[string]dirinventory.ClientConfig

type guardedInventoryActivation interface {
	LookupTier1Activation(context.Context) (admission.Tier1ActivationRecord, admission.Tier1WriterAuthorityState, error)
}

type guardedDirStockSource struct {
	store      guardedInventoryActivation
	cfg        writerGarmConfig
	controller string

	mu     sync.Mutex
	client *garmapi.Client
	trust  *tls.Config
}

// Open one reader after each reconciliation barrier. The provider filter and
// pool checks use the same activation. An enrollment or detachment during the
// read clears the ledger nonce, invalidating this entire observation.
func (s *guardedDirStockSource) open(ctx context.Context) (tier1writer.GuardedDirStockInventory, error) {
	cfg, controller := s.cfg, s.controller
	if !cfg.ManagedProxy {
		return nil, garmapi.ErrInventory
	}
	act, _, err := s.store.LookupTier1Activation(ctx)
	if err != nil {
		return nil, err
	}
	if act.Spec.ControllerID != controller {
		return nil, garmapi.ErrInventory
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
	names := make([]string, 0, len(providers))
	for name := range providers {
		names = append(names, name)
	}
	slices.Sort(names)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client == nil {
		trust, err := securefiles.LoadTLS(cfg.TLS)
		if err != nil {
			return nil, err
		}
		s.client, err = garmapi.NewManagedControllerInventory(cfg.Endpoint, cfg.ProxyServerKeyPin, controller, trust, names)
		if err != nil {
			return nil, err
		}
		s.trust = trust
	}
	source, err := s.client.ManagedInventoryForProviders(names)
	if err != nil {
		return nil, err
	}
	return guardedStockInventory{Client: source, activation: act.Spec, endpoint: cfg.Endpoint, pin: cfg.ProxyServerKeyPin, trust: s.trust}, nil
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
		stock := &guardedDirStockSource{store: store, cfg: cfg.Garm, controller: cfg.Controller}
		reconciler.StockSource = stock.open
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
	activation admission.Tier1ActivationSpec
	endpoint   string
	pin        string
	trust      *tls.Config
}

func (c guardedStockInventory) Instances(ctx context.Context) ([]gateway.GarmInstance, error) {
	defer c.Client.Close()
	rows, err := c.Client.Instances(ctx)
	if err != nil {
		return nil, err
	}
	source := c.InventoryIdentity()
	if source == "" {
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
			TLS: c.trust, ManagedServerKeyPin: c.pin, ManagedControllerID: c.activation.ControllerID,
		})
		if err != nil || !observation.Valid() || observation.Facts().Repository != repository ||
			observation.SourceIdentity() != source || sourceID != "" && sourceID != source {
			return garmapi.ErrInventory
		}
		return nil
	}
	for _, scope := range c.activation.Scopes {
		if c.activation.IsPoolDetached(scope.PoolID) {
			continue
		}
		if err := check(scope.Authority, scope.RepositoryID, ""); err != nil {
			return nil, err
		}
	}
	for _, scope := range c.activation.BirthScopes {
		if c.activation.IsPoolDetached(scope.Scope.PoolID) {
			continue
		}
		if err := check(scope.Authority, scope.Scope.RepositoryID, scope.SourceIdentity); err != nil {
			return nil, err
		}
	}
	return rows, nil
}
