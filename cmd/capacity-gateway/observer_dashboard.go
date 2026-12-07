package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
)

type observerDashboardConfig struct {
	IncusReportedPools map[string]observerReportedPoolConfig `json:"incus_reported_pools,omitempty"`
	WholeHosts         map[string]sshinventory.Config        `json:"whole_hosts,omitempty"`
	WholeHostKeyFiles  map[string]string                     `json:"whole_host_key_files,omitempty"`
	Listen             string                                `json:"listen"`
	ServerTLS          securefiles.TLSFiles                  `json:"server_tls"`
	TokenFile          string                                `json:"token_file"`
	Stock              observerStockConfig                   `json:"stock"`
	Metrics            map[string]observerMetricsConfig      `json:"metrics,omitempty"`
}

type observerStockConfig struct {
	Endpoint     string               `json:"endpoint"`
	Controller   string               `json:"controller"`
	ServerKeyPin string               `json:"server_key_pin"`
	ServerName   string               `json:"server_name,omitempty"`
	ClientTLS    securefiles.TLSFiles `json:"client_tls"`
	Providers    []string             `json:"providers"`
	Repositories []string             `json:"repositories"`
}

type observerMetricsConfig struct {
	Endpoint     string               `json:"endpoint"`
	Project      string               `json:"project"`
	ServerKeyPin string               `json:"server_key_pin"`
	ServerName   string               `json:"server_name,omitempty"`
	ClientTLS    securefiles.TLSFiles `json:"client_tls"`
}

// Reject selection of both modes even if interpolation or a repeated flag
// leaves the explicitly selected observer path empty.
func observerModeSelection(flags *flag.FlagSet, path string) (selected, valid bool) {
	mixed := flags.NArg() != 0
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "observer-config" {
			selected = true
		} else {
			mixed = true
		}
	})
	return selected, selected && !mixed && strings.TrimSpace(path) != ""
}

const maxObserverDashboardConfigBytes = 1 << 20

// readObserverDashboardConfigSnapshot owns the bounded bytes from one
// protected read. The ordinary decoder and optional authorization digest
// consume those same exact bytes; parsed configuration is never rehashed.
func readObserverDashboardConfigSnapshot(path string) (observerDashboardConfig, [sha256.Size]byte, error) {
	raw, err := securefiles.Read(path, maxObserverDashboardConfigBytes)
	if err != nil {
		return observerDashboardConfig{}, [sha256.Size]byte{}, err
	}
	var c observerDashboardConfig
	if gatewayrpc.Decode(bytes.NewReader(raw), &c) != nil {
		return observerDashboardConfig{}, [sha256.Size]byte{}, gatewayrpc.ErrConfiguration
	}
	return c, sha256.Sum256(raw), nil
}

func runObserverDashboard(ctx context.Context, configPath string) error {
	c, _, err := readObserverDashboardConfigSnapshot(configPath)
	if err != nil {
		return err
	}
	return serveObserverDashboard(ctx, c, nil)
}

// A pressure addon is an already-prepared deployment-owned lifecycle, not a
// config/HTTP input. The default observer startup supplies no pressure addon.
type observerPressureAddon interface {
	attach(*observerview.Handler)
	run(context.Context)
}

func serveObserverDashboard(ctx context.Context, c observerDashboardConfig, listener net.Listener) error {
	return serveObserverDashboardWithPressure(ctx, c, listener, nil)
}

func serveObserverDashboardWithPressure(ctx context.Context, c observerDashboardConfig, listener net.Listener, pressure observerPressureAddon) error {
	return serveObserverDashboardWithPreparedTLS(ctx, c, listener, pressure, nil)
}

// Only an explicit future prepared startup supplies snapshot. Default
// startup retains the existing file-loading path and order.
func serveObserverDashboardWithPreparedTLS(ctx context.Context, c observerDashboardConfig, listener net.Listener, pressure observerPressureAddon, snapshot *observerDashboardTLSSnapshot) error {
	return serveObserverDashboardWithPreparedCredentials(ctx, c, listener, pressure, snapshot, nil)
}

// observerHeadroomStartupSnapshot is an explicit already loaded resolver
// roster. The ordinary observer supplies no such roster.
type observerHeadroomStartupSnapshot interface {
	headroomSources(observerDashboardConfig) (map[string]observerview.HeadroomSource, error)
}

type observerDashboardTimestampRoute struct {
	role    *observerTimestampTLS
	handler http.Handler
}

func serveObserverDashboardWithPreparedCredentials(ctx context.Context, c observerDashboardConfig, listener net.Listener, pressure observerPressureAddon, snapshot *observerDashboardTLSSnapshot, inventory observerHeadroomStartupSnapshot) error {
	return serveObserverDashboardWithTimestamp(ctx, c, listener, pressure, snapshot, inventory, nil)
}

func serveObserverDashboardWithTimestamp(ctx context.Context, c observerDashboardConfig, listener net.Listener, pressure observerPressureAddon, snapshot *observerDashboardTLSSnapshot, inventory observerHeadroomStartupSnapshot, timestamp *observerDashboardTimestampRoute) error {
	if timestamp != nil && (snapshot == nil || pressure == nil || timestamp.role == nil || timestamp.handler == nil) {
		return gatewayrpc.ErrConfiguration
	}
	preparedStart := snapshot != nil || inventory != nil
	if (preparedStart && (ctx == nil || ctx.Err() != nil || listener != nil)) || (snapshot != nil && !snapshot.matches(c)) {
		return gatewayrpc.ErrConfiguration
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if ip := net.ParseIP(host); err != nil || !ip.IsLoopback() || len(c.Metrics) > 8 {
		return gatewayrpc.ErrConfiguration
	}
	serverTLS, err := loadObserverDashboardTLS(observerDashboardTLSSlot{role: observerTLSDashboard}, c.ServerTLS, snapshot)
	if err != nil {
		return err
	}
	token, err := securefiles.Read(c.TokenFile, 256)
	if err != nil {
		return err
	}
	stockTLS, err := loadObserverDashboardTLS(observerDashboardTLSSlot{role: observerTLSStock}, c.Stock.ClientTLS, snapshot)
	if err != nil {
		return err
	}
	stock, err := garmapi.NewManagedDemandWithServerName(c.Stock.Endpoint, c.Stock.ServerKeyPin, c.Stock.Controller, c.Stock.ServerName, stockTLS, c.Stock.Providers, c.Stock.Repositories)
	if err != nil {
		return err
	}
	defer stock.Close()
	used := map[[32]byte]bool{}
	reserveKey := func(c *tls.Config) bool {
		key, ok := observerDashboardTLSLocalPin(c)
		if !ok || used[key] {
			return false
		}
		used[key] = true
		return true
	}
	if !reserveKey(serverTLS) || !reserveKey(stockTLS) {
		return gatewayrpc.ErrConfiguration
	}
	metrics := map[string]observerview.MetricsSource{}
	for id, cfg := range c.Metrics {
		trust, err := loadObserverDashboardTLS(observerDashboardTLSSlot{role: observerTLSMetrics, id: id}, cfg.ClientTLS, snapshot)
		if err != nil {
			return err
		}
		if !reserveKey(trust) {
			return gatewayrpc.ErrConfiguration
		}
		m, err := incusapi.NewMetricsObserverWithServerName(cfg.Endpoint, cfg.Project, cfg.ServerKeyPin, cfg.ServerName, trust)
		if err != nil {
			return err
		}
		defer m.Close()
		metrics[id] = m
	}
	view, err := observerview.New(strings.TrimSpace(string(token)), stock, metrics)
	if err != nil {
		return err
	}
	sources, err := buildObserverHeadroomSources(c, inventory)
	if err != nil {
		return err
	}
	cache, err := observerview.NewHeadroomCache(sources)
	if err != nil {
		return gatewayrpc.ErrConfiguration
	}
	view.SetHeadroomCache(cache)
	reportedPools, closeReportedPools, err := buildObserverReportedPoolsWithTLS(c.IncusReportedPools, reserveKey, func(id string, files securefiles.TLSFiles) (*tls.Config, error) {
		return loadObserverDashboardTLS(observerDashboardTLSSlot{role: observerTLSReportedPool, id: id}, files, snapshot)
	})
	if err != nil {
		return err
	}
	defer closeReportedPools()
	view.SetReportedPoolCache(reportedPools)
	if preparedStart {
		var release func()
		var lc net.ListenConfig
		listener, release, err = openPreparedObserverListener(ctx, c.Listen, listener, lc.Listen)
		if err != nil {
			return err
		}
		defer release()
	} else {
		if listener == nil {
			listener, err = net.Listen("tcp", c.Listen)
			if err != nil {
				return err
			}
		}
		defer listener.Close()
	}
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() {
		return gatewayrpc.ErrConfiguration
	}
	if pressure != nil {
		pressure.attach(view)
	}
	server := &http.Server{
		Addr: c.Listen, Handler: view, TLSConfig: serverTLS, ReadHeaderTimeout: 4 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 16 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 8 << 10, ErrorLog: log.New(redactedConnectionLog{}, "", 0),
	}
	bindPreparedObserverRequests(server, ctx, preparedStart)
	if guard, ok := pressure.(interface{ live() bool }); preparedStart && ok {
		server.Handler = guardedObserverResponse(view, guard.live)
	}
	if timestamp != nil {
		server.TLSConfig = timestamp.role.config
		server.Handler = timestamp.role.route(server.Handler, timestamp.handler)
	}
	defer server.Close()
	sampleCtx, cancelSample := context.WithCancel(ctx)
	if preparedStart && sampleCtx.Err() != nil {
		cancelSample()
		return gatewayrpc.ErrConfiguration
	}
	var samples sync.WaitGroup
	samples.Go(func() { cache.Run(sampleCtx) })
	samples.Go(func() { reportedPools.Run(sampleCtx) })
	if pressure != nil {
		samples.Go(func() { pressure.run(sampleCtx) })
	}
	defer func() { cancelSample(); samples.Wait() }()
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	shutdownServer := func() error {
		stopCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		err := server.Shutdown(stopCtx)
		// The prepared listener also closes immediately on owner cancellation.
		// Shutdown still drains connections, but can report that earlier close.
		if preparedStart && ctx.Err() != nil && errors.Is(err, net.ErrClosed) {
			return nil
		}
		return err
	}
	select {
	case err := <-done:
		if preparedStart && ctx.Err() != nil && (errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed)) {
			return shutdownServer()
		}
		return err
	case <-ctx.Done():
		if err := shutdownServer(); err != nil {
			return err
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) && !(preparedStart && errors.Is(err, net.ErrClosed)) {
			return err
		}
		return nil
	}
}

// Requests on accepted connections otherwise inherit a background context,
// even when the prepared listener stops accepting on owner withdrawal.
func bindPreparedObserverRequests(server *http.Server, owner context.Context, prepared bool) {
	if prepared {
		server.BaseContext = func(net.Listener) context.Context { return owner }
	}
}

// A signed dashboard response must still have authority at publication,
// not only when the request first entered or when its listener was opened.
func guardedObserverResponse(next http.Handler, live func() bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !live() || r.Context().Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(&observerAuthorityResponse{ResponseWriter: w, live: func() bool {
			return r.Context().Err() == nil && live()
		}}, r)
	})
}

type observerAuthorityResponse struct {
	http.ResponseWriter
	live            func() bool
	started, denied bool
}

func (r *observerAuthorityResponse) WriteHeader(code int) {
	if r.started {
		return
	}
	r.started = true
	if !r.live() {
		r.denied = true
		r.Header().Del("Content-Length")
		code = http.StatusServiceUnavailable
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *observerAuthorityResponse) Write(body []byte) (int, error) {
	if !r.started {
		r.WriteHeader(http.StatusOK)
	}
	if r.denied || !r.live() {
		return 0, context.Canceled
	}
	return r.ResponseWriter.Write(body)
}

func buildObserverHeadroomSources(c observerDashboardConfig, prepared observerHeadroomStartupSnapshot) (map[string]observerview.HeadroomSource, error) {
	if prepared != nil {
		return prepared.headroomSources(c)
	}
	if len(c.WholeHosts) > 8 || len(c.WholeHostKeyFiles) > 8 {
		return nil, gatewayrpc.ErrConfiguration
	}
	resolve := sshinventory.PrivateKeyFiles(c.WholeHostKeyFiles)
	sources := map[string]observerview.HeadroomSource{}
	for id, target := range c.WholeHosts {
		if target.User != "garm-inventory" {
			return nil, gatewayrpc.ErrConfiguration
		}
		if _, ok := c.WholeHostKeyFiles[target.CredentialRef]; !ok {
			return nil, gatewayrpc.ErrConfiguration
		}
		client, err := sshinventory.New(target, resolve)
		if err != nil {
			return nil, gatewayrpc.ErrConfiguration
		}
		sources[id] = client
	}
	return sources, nil
}
