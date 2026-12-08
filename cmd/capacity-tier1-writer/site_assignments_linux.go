//go:build linux

package main

import (
	"context"
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func installSiteAssignments(ctx context.Context, server *tier1writer.Server, cfg writerServeConfig) (func(), error) {
	active, _, err := server.Store().LookupTier1Activation(ctx)
	if err != nil || len(active.Spec.Owners) != 1 || len(active.Spec.Scopes) != len(cfg.Pools) {
		return nil, errConfig
	}
	var providers, repositories []string
	for _, scope := range active.Spec.Scopes {
		providers = append(providers, scope.Authority.ProviderName)
		repositories = append(repositories, scope.RepositoryID)
	}
	slices.Sort(providers)
	slices.Sort(repositories)
	trust, err := securefiles.LoadTLS(cfg.Garm.TLS)
	if err != nil {
		return nil, err
	}
	reader, err := garmapi.NewManagedDemand(cfg.Garm.Endpoint, cfg.Garm.ProxyServerKeyPin, cfg.Controller, trust,
		slices.Compact(providers), slices.Compact(repositories))
	if err != nil {
		return nil, err
	}
	if err := server.InstallSiteAssignmentReader(ctx, reader); err != nil {
		reader.Close()
		return nil, err
	}
	return reader.Close, nil
}
