package main

import (
	"crypto/tls"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// These routes are filed only in the protected standalone observer config.
// Neither a job nor an HTTP request can select a credential, endpoint or pool.
type observerReportedPoolConfig struct {
	Pool         string               `json:"pool"`
	Endpoint     string               `json:"endpoint"`
	ServerKeyPin string               `json:"server_key_pin"`
	ServerName   string               `json:"server_name,omitempty"`
	ClientTLS    securefiles.TLSFiles `json:"client_tls"`
}

func buildObserverReportedPools(configs map[string]observerReportedPoolConfig, reserve func(*tls.Config) bool) (*observerview.ReportedPoolCache, func(), error) {
	return buildObserverReportedPoolsWithTLS(configs, reserve, func(_ string, f securefiles.TLSFiles) (*tls.Config, error) {
		return securefiles.LoadTLS(f)
	})
}

func buildObserverReportedPoolsWithTLS(configs map[string]observerReportedPoolConfig, reserve func(*tls.Config) bool, load func(string, securefiles.TLSFiles) (*tls.Config, error)) (*observerview.ReportedPoolCache, func(), error) {
	var closeClients []func()
	close := func() {
		for _, f := range closeClients {
			f()
		}
	}
	if len(configs) > 8 || (len(configs) != 0 && (reserve == nil || load == nil)) {
		return nil, nil, gatewayrpc.ErrConfiguration
	}
	sources := make(map[string]observerview.ReportedPoolSource, len(configs))
	for id, cfg := range configs {
		trust, err := load(id, cfg.ClientTLS)
		if err != nil || !reserve(trust) {
			close()
			return nil, nil, gatewayrpc.ErrConfiguration
		}
		reader, err := incusapi.NewReportedPoolObserver(cfg.Endpoint, cfg.Pool, cfg.ServerKeyPin, cfg.ServerName, trust)
		if err != nil {
			close()
			return nil, nil, gatewayrpc.ErrConfiguration
		}
		closeClients = append(closeClients, reader.Close)
		sources[id] = reader
	}
	cache, err := observerview.NewReportedPoolCache(sources)
	if err != nil {
		close()
		return nil, nil, gatewayrpc.ErrConfiguration
	}
	return cache, close, nil
}
