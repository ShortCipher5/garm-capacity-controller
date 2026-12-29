//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

var errInstalledTier1Custody = errors.New("installed Tier 1 scaling disabled: independently pinned owner write-attempt custody is unavailable")

// activeTier1WriterConfiguration configures cmd/capacity-gateway to operate as
// a stateless mTLS 1.3 RPC client of the separately operated
// capacity-tier1-writer service. It is strictly default-off and requires
// --allow-experimental-active-tier1-writer.
type activeTier1WriterConfiguration struct {
	AdditionalLanesFile     string                           `json:"additional_lanes_file,omitempty"`
	GuardedDirLanePools     []string                         `json:"guarded_dir_lane_pools,omitempty"`
	GuardedDirIntents       map[string]string                `json:"guarded_dir_intents,omitempty"`
	PressureAdvisory        *allocatorPressureAdvisoryConfig `json:"tier3_pressure,omitempty"`
	Endpoint                string                           `json:"endpoint"`
	RelayTLSServerName      string                           `json:"relay_tls_server_name,omitempty"`
	ServerLeafFingerprint   string                           `json:"server_leaf_fingerprint"`
	ExpectedLineageID       string                           `json:"expected_lineage_id"`
	ExpectedQualificationID string                           `json:"expected_qualification_id"`
	ExpectedGeneration      uint64                           `json:"expected_generation"`
	GatewayTLS              securefiles.TLSFiles             `json:"gateway_tls"`
	AllocatorTLS            securefiles.TLSFiles             `json:"allocator_tls"`
}

func isLowerHex32(s string) bool {
	if len(s) != 64 {
		return false
	}
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == s
}

func certLeafFingerprint(cfg *tls.Config) string {
	if cfg == nil || len(cfg.Certificates) != 1 || len(cfg.Certificates[0].Certificate) == 0 {
		return ""
	}
	leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		return ""
	}
	return tier1writer.LeafFingerprint(leaf)
}

// validateActiveTier1WriterConfig enforces strict default-off opt-in, role
// separation, and zero local writable store or offline fallback when
// --allow-experimental-active-tier1-writer is requested.
func validateActiveTier1WriterConfig(c configuration, provision bool) error {
	if !c.EnableActiveTier1Writer {
		if c.ActiveTier1Writer != nil {
			return gatewayrpc.ErrConfiguration
		}
		return nil
	}
	w := c.ActiveTier1Writer
	if w == nil || provision || (w.PressureAdvisory != nil) != c.EnableTier3PressureAdvisory {
		return gatewayrpc.ErrConfiguration
	}
	// Never mix active Tier 1 writer mode with local writable ledgers, offline
	// native stock facades, legacy stock provider, or local store subsystems.
	if c.Database != "" || c.IdentityFile != "" ||
		c.EnableStockProvider || c.EnableGuardedNativeStock || len(c.NativeStock) > 0 ||
		c.NativeClaims != nil || c.NativeRetirement != nil || c.EnableNativeRetirement ||
		c.Retirement != nil || c.EnableRetirement ||
		c.JobObserver != nil || c.EnableJobObserver ||
		c.AllocatorAdvisory != nil || c.Admin != nil ||
		c.EnableCIHealth || c.EnableCIHealthHistory || c.EnableCIHealthUsage || c.EnableInstalledProviderJobUsage ||
		c.EnableRemoteRunnerDisk || c.DemandObserverConfigFile != "" {
		return gatewayrpc.ErrConfiguration
	}
	if c.Controller == "" || strings.ContainsRune(c.Controller, 0) || len(c.Pools) == 0 || len(c.StockProviderScopes) == 0 {
		return gatewayrpc.ErrConfiguration
	}
	if c.AllocatorLoop == nil || validateAllocatorLoop(c.AllocatorLoop) != nil || len(c.AllocatorLoop.RepositoryIDs) == 0 {
		return gatewayrpc.ErrConfiguration
	}
	if !c.Garm.ManagedProxy || c.Garm.TokenFile != "" {
		return gatewayrpc.ErrConfiguration
	}
	u, err := url.Parse(w.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || w.clientConfig().ValidateRelayTLSName() != nil {
		return gatewayrpc.ErrConfiguration
	}
	if !isLowerHex32(w.ServerLeafFingerprint) {
		return gatewayrpc.ErrConfiguration
	}
	if !isLowerHex32(w.ExpectedLineageID) || !isLowerHex32(w.ExpectedQualificationID) || w.ExpectedGeneration == 0 {
		return gatewayrpc.ErrConfiguration
	}
	if w.AdditionalLanesFile != "" && (!validDirIntentPath(w.AdditionalLanesFile) || len(w.GuardedDirLanePools) != len(c.StockProviderScopes)) {
		return gatewayrpc.ErrConfiguration
	}
	if validateStockProviderScopes(c) != nil {
		return gatewayrpc.ErrConfiguration
	}
	seenPools := map[string]bool{}
	for _, s := range c.StockProviderScopes {
		if seenPools[s.PoolID] {
			return gatewayrpc.ErrConfiguration
		}
		seenPools[s.PoolID] = true
	}
	dynamic := map[string]bool{}
	for _, pool := range w.GuardedDirLanePools {
		if !seenPools[pool] || dynamic[pool] || w.GuardedDirIntents[pool] != "" {
			return gatewayrpc.ErrConfiguration
		}
		dynamic[pool] = true
	}
	for pool, path := range w.GuardedDirIntents {
		if !seenPools[pool] || !validDirIntentPath(path) {
			return gatewayrpc.ErrConfiguration
		}
	}
	return nil
}

func (w activeTier1WriterConfiguration) clientConfig() tier1writer.ClientConfig {
	return tier1writer.ClientConfig{
		Endpoint:              w.Endpoint,
		RelayTLSServerName:    w.RelayTLSServerName,
		ServerLeafFingerprint: w.ServerLeafFingerprint,
		ExpectedLineageID:     w.ExpectedLineageID,
		ExpectedGeneration:    w.ExpectedGeneration,
	}
}

func loadAndVerifyActiveTier1WriterTLS(c configuration) (serverTLS, gatewayTLS, allocatorTLS *tls.Config, reserved []string, err error) {
	w := c.ActiveTier1Writer
	if w == nil {
		return nil, nil, nil, nil, gatewayrpc.ErrConfiguration
	}
	serverTLS, err = securefiles.LoadTLS(c.ServerTLS)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	gatewayTLS, err = securefiles.LoadTLS(w.GatewayTLS)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	allocatorTLS, err = securefiles.LoadTLS(w.AllocatorTLS)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serverFP := certLeafFingerprint(serverTLS)
	gwFP := certLeafFingerprint(gatewayTLS)
	allocFP := certLeafFingerprint(allocatorTLS)
	if !isLowerHex32(serverFP) || !isLowerHex32(gwFP) || !isLowerHex32(allocFP) {
		return nil, nil, nil, nil, gatewayrpc.ErrConfiguration
	}

	// Enforce strict role separation across writer server leaf, gateway server
	// leaf, gateway-role writer client leaf, allocator-role writer client leaf,
	// and all gateway provider/source/stock client leaves.
	distinct := map[string]bool{
		w.ServerLeafFingerprint: true,
	}
	for _, fp := range []string{serverFP, gwFP, allocFP} {
		if distinct[fp] {
			return nil, nil, nil, nil, gatewayrpc.ErrConfiguration
		}
		distinct[fp] = true
	}
	for _, fp := range append(append([]string{}, c.ProviderFingerprints...), c.SourceFingerprints...) {
		if !isLowerHex32(fp) || distinct[fp] {
			return nil, nil, nil, nil, gatewayrpc.ErrConfiguration
		}
		distinct[fp] = true
	}
	for _, s := range c.StockProviderScopes {
		if distinct[s.ClientFingerprint] {
			return nil, nil, nil, nil, gatewayrpc.ErrConfiguration
		}
		distinct[s.ClientFingerprint] = true
	}

	reserved = make([]string, 0, len(c.ProviderFingerprints)+len(c.SourceFingerprints)+4)
	reserved = append(reserved, c.ProviderFingerprints...)
	reserved = append(reserved, c.SourceFingerprints...)
	reserved = append(reserved, w.ServerLeafFingerprint, serverFP, gwFP, allocFP)
	return serverTLS, gatewayTLS, allocatorTLS, reserved, nil
}

func checkActiveTier1WriterStaticConfig(c configuration, provision bool) error {
	if err := validateActiveTier1WriterConfig(c, provision); err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil || port == "" {
		return gatewayrpc.ErrConfiguration
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return gatewayrpc.ErrConfiguration
	}
	serverTLS, gatewayTLS, allocatorTLS, reserved, err := loadAndVerifyActiveTier1WriterTLS(c)
	if err != nil {
		return err
	}
	if _, err := gatewayrpc.ServerTLS(serverTLS.Certificates[0], serverTLS.RootCAs); err != nil {
		return err
	}
	clientCfg := c.ActiveTier1Writer.clientConfig()
	gwClient, err := tier1writer.NewClient(clientCfg, gatewayTLS)
	if err != nil {
		return err
	}
	defer gwClient.Close()
	allocClient, err := tier1writer.NewClient(clientCfg, allocatorTLS)
	if err != nil {
		return err
	}
	defer allocClient.Close()
	demandSource, err := managedAllocatorSource(c)
	if err != nil {
		return err
	}
	if demandSource == nil {
		return gatewayrpc.ErrConfiguration
	}
	defer demandSource.Close()
	if _, err = (gatewayFleet{c, reserved, gwClient, allocClient, demandSource}).load(); err != nil {
		return err
	}
	if c.ActiveTier1Writer.PressureAdvisory != nil {
		_, closeClient, err := buildActivePressureVeto(*c.ActiveTier1Writer.PressureAdvisory, clientCfg.ExpectedLineageID)
		if err != nil {
			return err
		}
		closeClient()
	}
	return nil
}

// serveActiveTier1Writer starts cmd/capacity-gateway in active Tier 1 writer
// client mode:
//   - Opens NO local SQLite database and constructs NO offline gateway.Facade
//     or gateway.NativeStock.
//   - Verifies writer availability, active generation, controller binding, and
//     qualification ID synchronously before serving (fails closed otherwise).
//   - Mounts /v1/stock/native-original/{create,get,list,delete} strictly on
//     tier1writer.GatewayStockBridge.
//   - Starts brokerinput.ActiveService against the same writer authority.
func serveActiveTier1Writer(ctx context.Context, config configuration, provision, monitoring bool, listener, adminListener net.Listener) error {
	defer listener.Close()
	if adminListener != nil {
		adminListener.Close()
		return gatewayrpc.ErrConfiguration
	}
	if monitoring || validateActiveTier1WriterConfig(config, provision) != nil {
		return gatewayrpc.ErrConfiguration
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsLoopback() {
		return gatewayrpc.ErrConfiguration
	}

	serverCreds, gatewayTLS, allocatorTLS, reserved, err := loadAndVerifyActiveTier1WriterTLS(config)
	if err != nil {
		return err
	}
	wCfg := config.ActiveTier1Writer
	clientCfg := wCfg.clientConfig()
	gwClient, err := tier1writer.NewClient(clientCfg, gatewayTLS)
	if err != nil {
		return err
	}
	defer gwClient.Close()

	allocClient, err := tier1writer.NewClient(clientCfg, allocatorTLS)
	if err != nil {
		return err
	}
	defer allocClient.Close()

	// Fail closed BEFORE serving or starting allocator if the writer authority,
	// generation, lineage, controller binding, or qualification is unavailable.
	checkCtx, cancelCheck := context.WithTimeout(ctx, 15*time.Second)
	defer cancelCheck()
	for _, client := range []*tier1writer.Client{gwClient, allocClient} {
		status, err := client.InstalledStatus(checkCtx)
		if err != nil {
			return err
		}
		if !status.Activated || status.Fenced || status.HandoverPending {
			return tier1writer.ErrUnavailable
		}
		if status.ControllerID != config.Controller || status.QualificationID != wCfg.ExpectedQualificationID {
			return tier1writer.ErrConflict
		}
		ready := status.RetirementCustodyReady
		if len(wCfg.GuardedDirLanePools) > 0 && len(wCfg.GuardedDirLanePools) == len(config.StockProviderScopes) {
			ready = status.LaneReplenishmentReady
		}
		if !ready {
			return errInstalledTier1Custody
		}
	}

	demandSource, err := managedAllocatorSource(config)
	if err != nil {
		return err
	}
	if demandSource == nil {
		return brokerinput.ErrRuntimeAuthority
	}
	defer demandSource.Close()
	fleet := gatewayFleet{config, reserved, gwClient, allocClient, demandSource}
	if _, err := fleet.load(); err != nil {
		return err
	}
	base := fleet
	startup := *wCfg
	startup.AdditionalLanesFile = ""
	base.config.ActiveTier1Writer = &startup
	initial, err := base.load()
	if err != nil {
		return err
	}
	stockHandler := fleet.handler(initial.handler)

	var veto brokerinput.ActivePlacementVeto
	if wCfg.PressureAdvisory != nil {
		var closePressure func()
		veto, closePressure, err = buildActivePressureVeto(*wCfg.PressureAdvisory, wCfg.ExpectedLineageID)
		if err != nil {
			return err
		}
		defer closePressure()
	}
	allocatorSvc, err := brokerinput.NewActiveServiceWithPlacementVeto(
		allocClient,
		demandSource,
		capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 1000},
		time.Duration(config.AllocatorLoop.GrantTTLSeconds)*time.Second,
		time.Duration(config.AllocatorLoop.IntervalSeconds)*time.Second,
		veto,
	)
	if err != nil {
		return err
	}

	if wCfg.AdditionalLanesFile != "" {
		if err := allocatorSvc.AttachFleetResolver(fleet.resolve); err != nil {
			return err
		}
	} else if len(wCfg.GuardedDirIntents) != 0 || len(wCfg.GuardedDirLanePools) != 0 {
		if err := allocatorSvc.AttachGrantIssuer(guardedDirAllocator(allocClient, wCfg.GuardedDirIntents, wCfg.GuardedDirLanePools)); err != nil {
			return err
		}
	}
	tlsConfig, err := gatewayrpc.ServerTLS(serverCreds.Certificates[0], serverCreds.RootCAs)
	if err != nil {
		return err
	}

	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gatewayrpc.IsNativeStockPath(r.URL.Path) {
			stockHandler.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusNotFound)
	})

	server := &http.Server{
		Addr:              config.Listen,
		Handler:           mux,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      12 * time.Minute,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(redactedConnectionLog{}, "", 0),
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	allocDone := make(chan struct{})
	go func() {
		defer close(allocDone)
		_ = allocatorSvc.Run(runCtx)
	}()

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-runCtx.Done()
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer stopCancel()
		if server.Shutdown(stopCtx) != nil {
			_ = server.Close()
		}
	}()

	err = server.ServeTLS(listener, "", "")
	cancel()
	<-shutdownDone
	<-allocDone
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
