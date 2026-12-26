// capacity-gateway is an experimental credential-owning service. It is
// read-only by default; provisioning requires an explicit startup opt-in.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostmetrics"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedlaunch"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type hostConfiguration struct {
	ObservationServerKeyPin string               `json:"observation_server_key_pin,omitempty"`
	Endpoint                string               `json:"endpoint"`
	Project                 string               `json:"project"`
	TLS                     securefiles.TLSFiles `json:"tls"`
}
type garmConfiguration struct {
	ManagedProxy      bool                 `json:"managed_proxy,omitempty"`
	ProxyServerKeyPin string               `json:"proxy_server_key_pin,omitempty"`
	Endpoint          string               `json:"endpoint"`
	TokenFile         string               `json:"token_file"`
	TLS               securefiles.TLSFiles `json:"tls"`
	Providers         []string             `json:"providers"`
	ScaleSets         map[uint64]string    `json:"scalesets"`
}
type configuration struct {
	CommissioningOnly               bool                                     `json:"commissioning_only,omitempty"`
	EnableTier3PressureAdvisory     bool                                     `json:"-"`
	CIHealth                        *ciHealthConfiguration                   `json:"ci_health,omitempty"`
	EnableCIHealth                  bool                                     `json:"-"`
	EnableCIHealthHistory           bool                                     `json:"-"`
	EnableCIHealthUsage             bool                                     `json:"-"`
	EnableInstalledProviderJobUsage bool                                     `json:"-"`
	qualifiedUsageCustody           *qualifiedUsageCustodyInstall            `json:"-"`
	RemoteRunnerDisk                *remoteRunnerDiskConfiguration           `json:"remote_runner_disk,omitempty"`
	EnableRemoteRunnerDisk          bool                                     `json:"-"`
	DemandObserverConfigFile        string                                   `json:"demand_observer_config_file,omitempty"`
	NativeRetirement                *nativeRetirementConfiguration           `json:"native_retirement,omitempty"`
	EnableNativeRetirement          bool                                     `json:"-"`
	Retirement                      *retirementConfiguration                 `json:"retirement,omitempty"`
	EnableRetirement                bool                                     `json:"-"`
	NativeClaims                    *nativeClaimConfiguration                `json:"native_claims,omitempty"`
	JobObserver                     *jobObserverConfiguration                `json:"job_observer,omitempty"`
	EnableJobObserver               bool                                     `json:"-"`
	NativeStock                     map[string]nativeStockPoolConfiguration  `json:"native_stock,omitempty"`
	AllocatorAdvisory               *allocatorAdvisoryConfiguration          `json:"allocator_advisory,omitempty"`
	AllocatorLoop                   *allocatorLoopConfiguration              `json:"allocator_loop,omitempty"`
	StockProviderScopes             []gatewayrpc.StockScope                  `json:"stock_provider_scopes,omitempty"`
	EnableStockProvider             bool                                     `json:"-"`
	EnableGuardedNativeStock        bool                                     `json:"-"`
	ActiveTier1Writer               *activeTier1WriterConfiguration          `json:"active_tier1_writer,omitempty"`
	EnableActiveTier1Writer         bool                                     `json:"-"`
	PreparationPools                map[string]gateway.PreparationPoolPolicy `json:"preparation_pools,omitempty"`
	SourceFingerprints              []string                                 `json:"source_fingerprints,omitempty"`
	BootstrapMode                   string                                   `json:"bootstrap_mode,omitempty"`
	Admin                           *adminConfiguration                      `json:"admin,omitempty"`
	Listen                          string                                   `json:"listen"`
	Controller                      string                                   `json:"controller"`
	Database                        string                                   `json:"database"`
	IdentityFile                    string                                   `json:"identity_file"`
	InitialPolicy                   admission.Config                         `json:"initial_policy"`
	Pools                           map[string]gateway.PoolPolicy            `json:"pools"`
	Hosts                           map[string]hostConfiguration             `json:"hosts"`
	Garm                            garmConfiguration                        `json:"garm"`
	ServerTLS                       securefiles.TLSFiles                     `json:"server_tls"`
	ProviderFingerprints            []string                                 `json:"provider_fingerprints"`
	ProviderInspectionFingerprint   string                                   `json:"provider_inspection_fingerprint,omitempty"`
}

type redactedConnectionLog struct{}

func (redactedConnectionLog) Write(message []byte) (int, error) {
	log.Print("gateway TLS/HTTP connection error")
	return len(message), nil
}

func serve(ctx context.Context, config configuration, provision, monitoring bool) error {
	if err := validateCommissioningMode(config, provision, monitoring); err != nil {
		return err
	}
	if err := validateCIHealthConfiguration(config); err != nil {
		return err
	}
	if err := validateRemoteRunnerDiskConfiguration(config); err != nil {
		return err
	}
	if err := validateNativeStockActivation(config); err != nil {
		return err
	}
	if err := validateActiveTier1WriterConfig(config, provision); err != nil {
		return err
	}
	if config.NativeClaims != nil || config.NativeRetirement != nil {
		return errNativeClaimsRuntime
	} // Refuse before any listener or key read.
	// Initial listener is deliberately local-only even though it also requires
	// verified mTLS and a leaf allowlist. Use a private reverse tunnel if needed;
	// never terminate client verification in an unauthenticated proxy.
	host, _, err := net.SplitHostPort(config.Listen)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() {
		return gatewayrpc.ErrConfiguration
	}
	listener, err := net.Listen("tcp", config.Listen)
	if err != nil {
		return err
	}
	return serveOnListener(ctx, config, provision, monitoring, listener)
}

// A supplied listener is used by the offline integration tests; production calls
// still validate and create an explicit loopback listener above.
func serveOnListener(ctx context.Context, config configuration, provision, monitoring bool, listener net.Listener) error {
	return serveOnListeners(ctx, config, provision, monitoring, listener, nil)
}

func serveOnListeners(ctx context.Context, config configuration, provision, monitoring bool, listener, adminListener net.Listener) error {
	if err := validateCommissioningMode(config, provision, monitoring); err != nil {
		return err
	}
	if err := validateIncusObservationMode(config, provision); err != nil {
		return err
	}
	if config.EnableActiveTier1Writer {
		return serveActiveTier1Writer(ctx, config, provision, monitoring, listener, adminListener)
	}
	if err := validateActiveTier1WriterConfig(config, provision); err != nil {
		listener.Close()
		if adminListener != nil {
			adminListener.Close()
		}
		return err
	}
	defer listener.Close()
	if err := validateCIHealthConfiguration(config); err != nil {
		return err
	}
	if err := validateRemoteRunnerDiskConfiguration(config); err != nil {
		return err
	}
	if err := validateNativeStockActivation(config); err != nil {
		return err
	}
	if err := validateRepositoryIdentityReviewConfig(config); err != nil {
		return err
	}
	if err := validateRepositoryCatalogConfig(config.Admin); err != nil {
		return err
	}
	if config.Admin != nil {
		// Existing runtime fields belong only to this invocation. Never put
		// them or optional read sources into the shared startup configuration.
		startupAdmin := *config.Admin
		config.Admin = &startupAdmin
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsLoopback() {
		return gatewayrpc.ErrConfiguration
	}
	if provision && (config.BootstrapMode != "gateway-owned-default-cloudinit/v1" || len(config.PreparationPools) != len(config.Pools) || len(config.SourceFingerprints) == 0) {
		return gatewayrpc.ErrConfiguration
	}
	var demandConfig *demandobserver.Config
	var ciHealth *ciHealthRuntime
	if config.EnableCIHealthHistory {
		// An explicit stale/ambiguous history review must fail before opening
		// admission state or starting other configured services. No CI poll
		// can start here, and supplied listeners must still be loopback.
		if adminListener != nil {
			defer adminListener.Close()
			addr, ok := adminListener.Addr().(*net.TCPAddr)
			if !ok || !addr.IP.IsLoopback() {
				return gatewayrpc.ErrConfiguration
			}
		}
		dc, err := demandobserver.Load(config.DemandObserverConfigFile)
		if err != nil {
			return err
		}
		demandConfig = &dc
		ciHealth, err = buildCIHealth(config, demandConfig)
		if err != nil {
			return err
		}
		defer ciHealth.close()
		if !config.EnableInstalledProviderJobUsage {
			if err := attachConfiguredCIHistoryWithQualifiedUsage(ctx, config, ciHealth, config.qualifiedUsageCustody); err != nil {
				return err
			}
		} else if ciHealth.source.SourceID() != config.CIHealth.History.SourceID {
			return historySourceReviewMismatch
		}
	}
	store, err := admission.OpenRuntimeSQLite(config.Database, config.IdentityFile)
	if err != nil {
		return err
	}
	defer store.Close()
	claims, err := buildNativeClaims(ctx, config, store)
	if err != nil {
		return err
	}
	retirement, err := buildNativeRetirement(ctx, config, store)
	if err != nil {
		return err
	}
	if config.Admin != nil {
		config.Admin.nativeRetirementRuntime = retirement
	}
	observer, closeObserver, err := buildJobObserver(config, store)
	if err != nil {
		return err
	}
	defer closeObserver()
	if config.Admin != nil {
		config.Admin.jobObserverRuntime = observer
	}
	if config.EnableCIHealthHistory && config.EnableInstalledProviderJobUsage {
		install := config.qualifiedUsageCustody
		if install == nil {
			var closeInstall func()
			install, closeInstall, err = buildInstalledProviderUsageCustody(config, store)
			if err != nil {
				return err
			}
			defer closeInstall()
		}
		if err := attachConfiguredCIHistoryWithQualifiedUsage(ctx, config, ciHealth, install); err != nil {
			return err
		}
	}
	advisory, closeAdvisory, err := configuredAllocatorAdvisory(ctx, config, store)
	if err != nil {
		return err
	}
	defer closeAdvisory()
	if config.Admin != nil {
		config.Admin.allocatorAdvisory = advisory
	}
	allocator, closeAllocator, err := startConfiguredAllocatorLoop(ctx, config, store)
	if err != nil {
		return err
	}
	defer closeAllocator()
	if config.Admin != nil {
		config.Admin.allocatorRuntime = allocator
	}

	var demand *demandobserver.Service
	if config.DemandObserverConfigFile != "" {
		if config.Admin == nil {
			return demandobserver.ErrObserver
		}
		if demandConfig == nil {
			dc, e := demandobserver.Load(config.DemandObserverConfigFile)
			if e != nil {
				return e
			}
			demandConfig = &dc
		}
		demand, err = demandobserver.NewService(*demandConfig)
		if err != nil {
			return err
		}
		config.Admin.demandObserverRuntime = demand
	}
	if !config.EnableCIHealthHistory {
		ciHealth, err = buildCIHealth(config, demandConfig)
		if err != nil {
			return err
		}
		if ciHealth != nil {
			defer ciHealth.close()
		}
	}
	var ciSnapshot *adminview.CIHealthSnapshot
	if ciHealth != nil {
		ciSnapshot = ciHealth.snapshot
	}
	backends := map[string]gateway.Backend{}
	monitors := map[string]hostmetrics.Source{}
	for id, host := range config.Hosts {
		credentials, err := securefiles.LoadTLS(host.TLS)
		if err != nil {
			return err
		}
		client, err := newConfiguredIncusClient(host, credentials)
		if err != nil {
			return err
		}
		defer client.Close()
		backends[id] = client
		monitors[id] = client.BoundProjectMonitor()
	}
	var collector *hostmetrics.Collector
	if monitoring {
		collector, err = hostmetrics.New(monitors, store, hostmetrics.Options{Log: func(event string) { log.Print(event) }})
		if err != nil {
			return err
		}
	}
	garm, token, err := inventoryClient(config, provision)
	if err != nil {
		return err
	}
	defer garm.Close()
	options := []gateway.PreparationSettings{}
	if len(config.PreparationPools) > 0 {
		options = append(options, gateway.PreparationSettings{Endpoint: config.Garm.Endpoint, Providers: config.Garm.Providers, Policies: config.PreparationPools, Source: garm})
	}
	serverCredentials, err := securefiles.LoadTLS(config.ServerTLS)
	if err != nil {
		return err
	}
	var f *gateway.Facade
	var rpcHandler http.Handler = http.NotFoundHandler()
	if !config.CommissioningOnly {
		f, err = gateway.New(ctx, store, config.Controller, config.Pools, backends, options...)
		if err != nil {
			return err
		}
		retirementSource, err := buildRetirementSource(config, store)
		if err != nil {
			return err
		}
		f.SetRetirementSource(retirementSource)
		handler, err := gatewayrpc.NewHandler(f, config.ProviderFingerprints, provision, config.SourceFingerprints)
		if err != nil {
			return err
		}
		handler.Audit = func(event string) { log.Print(event) }
		nativeStock, closeNative, err := buildNativeStock(ctx, store, config, string(bytes.TrimSpace(token)), nil)
		if err != nil {
			return err
		}
		defer closeNative()
		rpcHandler, err = stockProviderHandler(config, handler, nativeStock)
		if err != nil {
			return err
		}
		rpcHandler, err = providerProfileHandler(config, rpcHandler, store, serverCredentials.Certificates[0])
		if err != nil {
			return err
		}
	}
	tlsConfig, err := gatewayrpc.ServerTLS(serverCredentials.Certificates[0], serverCredentials.RootCAs)
	if err != nil {
		return err
	}
	// No secrets, request bodies, URLs, panic values or provider output in logs.
	server := &http.Server{Addr: config.Listen, Handler: rpcHandler, TLSConfig: tlsConfig, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 12 * time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(redactedConnectionLog{}, "", 0)}
	if err := validateGarmManagementRouting(config); err != nil {
		return err
	}
	repositoryIdentity, err := buildRepositoryIdentityReview(config, demandConfig)
	if err != nil {
		return err
	}
	if repositoryIdentity != nil {
		defer repositoryIdentity.Close()
	}
	remoteManager, closeRemote, err := newGarmControl(config.Admin, string(bytes.TrimSpace(token)), config.Database, repositoryIdentity)
	if err != nil {
		return err
	}
	defer closeRemote()
	stageRuntime, closeStage, err := buildTier2StockStageRuntime(config.Admin, store, repositoryIdentity, string(bytes.TrimSpace(token)), config.Database)
	if err != nil {
		return err
	}
	defer closeStage()
	scopeRuntimes, closeScopes, err := buildNativeRepositoryScopes(config, demandConfig, store, string(bytes.TrimSpace(token)))
	if err != nil {
		return err
	}
	defer closeScopes()
	repoOriginRuntime, closeRepoOrigin, err := buildTier2RepoOriginRuntime(config.Admin, repositoryIdentity, string(bytes.TrimSpace(token)), config.Database)
	if err != nil {
		return err
	}
	defer closeRepoOrigin()
	if config.Admin != nil {
		config.Admin.garmRuntime = remoteManager
		config.Admin.nativeScopeRuntimes = scopeRuntimes
		config.Admin.tier2StockStageRuntime = stageRuntime
		config.Admin.tier2RepoOriginRuntime = repoOriginRuntime
	}
	onboardingManager, closeOnboarding, err := newOnboardingControl(config.Admin, store)
	if err != nil {
		return err
	}
	defer closeOnboarding()
	if config.Admin != nil {
		config.Admin.onboardingRuntime = onboardingManager
	}
	remoteDisk, err := buildRemoteRunnerDiskCoordinator(config.EnableRemoteRunnerDisk, config.RemoteRunnerDisk, config.Hosts)
	if err != nil {
		return err
	}
	if remoteDisk != nil && config.RemoteRunnerDisk.Archive != nil {
		stopArchive, err := startDiskArchive(ctx, config.RemoteRunnerDisk, remoteDisk)
		if err != nil {
			remoteDisk.Close()
			return err
		}
		defer stopArchive()
	}
	sources := adminStartupSources{ciHealth: ciSnapshot}
	if config.Admin != nil && config.Admin.EnableRepositoryCatalog {
		sources.repositoryCatalogGatewayTLS = tlsConfig
	}
	if repositoryIdentity != nil {
		sources.repositoryIdentity = repositoryIdentity
	}
	if remoteDisk != nil {
		sources.runnerDisk = remoteDisk
		defer remoteDisk.Close()
	}
	adminServer, closeAdmin, err := newAdminServerWithSources(config.Admin, store, provision, sources)
	if err != nil {
		return err
	}
	defer closeAdmin()
	if config.Admin != nil && (monitoring || config.Admin.HostObservations != nil) {
		var fleet hostmetrics.FleetConfiguration
		if config.Admin.HostObservations != nil {
			fleet = *config.Admin.HostObservations
		}
		stopFleet, err := hostmetrics.StartFleetObservations(ctx, fleet, store, 0, func(event string) { log.Print(event) })
		if err != nil {
			return err
		}
		defer stopFleet()
	}
	if adminServer != nil {
		if adminListener == nil {
			adminListener, err = net.Listen("tcp", adminServer.Addr)
			if err != nil {
				return err
			}
		}
		defer adminListener.Close()
		address, ok := adminListener.Addr().(*net.TCPAddr)
		if !ok || !address.IP.IsLoopback() {
			return gatewayrpc.ErrConfiguration
		}
	} else if adminListener != nil {
		adminListener.Close()
		return gatewayrpc.ErrConfiguration
	}
	runctx, cancel := context.WithCancel(ctx)
	defer cancel()
	interval := time.Second
	// Existing persisted policy wins over initial policy, including freshness.
	snapshot, err := store.Snapshot(ctx)
	if err != nil {
		return err
	}
	interval = snapshot.Config.MaxObservationAge / 3
	if interval < time.Second {
		interval = time.Second
	}
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	diskReady := make(chan struct{})
	var diskReadyOnce sync.Once
	reconcile := func() {
		if f == nil {
			return
		} // A commissioning-only listener has no provisionable backends.
		check, cancel := context.WithTimeout(runctx, time.Minute)
		defer cancel()
		if f.Reconcile(check, garm) != nil {
			log.Print("inventory unavailable; admission remains blocked")
		} else if remoteDisk != nil && check.Err() == nil {
			diskReadyOnce.Do(func() { close(diskReady) })
		}
	}
	reconcile()
	if err := runctx.Err(); err != nil {
		return err
	}
	// Start only after all local handlers/listeners are validated and the
	// initial inventory reconciliation has completed. The service still reads
	// canonical readiness itself; a failed inventory pass cannot authorize it.
	closePolicyCaps, err := startPolicyCapReconciler(runctx, config, store, remoteManager)
	if err != nil {
		return err
	}
	defer closePolicyCaps()
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		timer := time.NewTicker(interval)
		defer timer.Stop()
		for {
			select {
			case <-runctx.Done():
				return
			case <-timer.C:
				reconcile()
			}
		}
	}()
	monitorDone := make(chan struct{})
	if collector != nil {
		go func() {
			defer close(monitorDone)
			collector.Run(runctx)
		}()
	} else {
		close(monitorDone)
	}
	retirementDone := make(chan struct{})
	if retirement != nil {
		go func() { defer close(retirementDone); _ = retirement.Run(runctx) }()
	} else {
		close(retirementDone)
	}
	if observer != nil && ciHealth != nil && ciHealth.hasUsageCollector() {
		if err := observer.SetExactUsageCompletionHook(runctx, ciHealth.submitRemoteCompletedUsage); err != nil {
			return err
		}
		defer observer.CloseUsageBridge()
	}
	observerDone := make(chan struct{})
	if observer != nil {
		go func() { defer close(observerDone); _ = observer.Run(runctx) }()
	} else {
		close(observerDone)
	}
	demandDone := make(chan struct{})
	if demand != nil {
		go func() { defer close(demandDone); _ = demand.Run(runctx) }()
	} else {
		close(demandDone)
	}
	ciHealthDone := make(chan struct{})
	if ciHealth != nil {
		go func() { defer close(ciHealthDone); ciHealth.run(runctx) }()
	} else {
		close(ciHealthDone)
	}
	remoteDiskDone := make(chan struct{})
	if remoteDisk != nil {
		go func() {
			defer close(remoteDiskDone)
			select {
			case <-diskReady:
				_ = remoteDisk.Run(runctx)
			case <-runctx.Done():
			}
		}()
	} else {
		close(remoteDiskDone)
	}
	defer func() {
		cancel()
		if remoteDisk != nil {
			remoteDisk.Close()
		}
		<-remoteDiskDone
		<-ciHealthDone
		<-loopDone
		<-monitorDone
		<-observerDone
		<-retirementDone
		<-demandDone
	}()
	var claimsDone chan error
	if claims != nil {
		claimsDone = make(chan error, 1)
		go func() { e := claims.Run(runctx); claimsDone <- e; cancel() }()
	}
	var adminDone chan error
	if adminServer != nil {
		adminDone = make(chan error, 1)
		go func() {
			err := adminServer.ServeTLS(adminListener, "", "")
			adminDone <- err
			if !errors.Is(err, http.ErrServerClosed) {
				cancel()
			}
		}()
	}
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-runctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
			_ = server.Close()
		}
		if adminServer != nil {
			adminStop, stop := context.WithTimeout(context.Background(), 15*time.Second)
			defer stop()
			if adminServer.Shutdown(adminStop) != nil {
				_ = adminServer.Close()
			}
		}
	}()
	err = server.ServeTLS(listener, "", "")
	cancel()
	<-shutdownDone
	if claimsDone != nil {
		claimErr := <-claimsDone
		if !errors.Is(claimErr, context.Canceled) {
			return claimErr
		}
	}
	if adminDone != nil {
		adminErr := <-adminDone
		if !errors.Is(adminErr, http.ErrServerClosed) {
			return adminErr
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
func main() {
	pressureAdvisory := flag.Bool("allow-tier3-pressure-advisory", false, "enable an authenticated new-placement advisory veto only")
	pressureControl := flag.String("tier3-pressure-control", "", "explicitly supervise one enrolled signed pressure collector")
	pressureChild := flag.Bool("tier3-pressure-child", false, "internal inherited signed collector launch")
	observerConfigPath := flag.String("observer-config", "", "run only the protected GARM and Incus observation dashboard")
	configPath := flag.String("config", "", "private gateway configuration file")
	ciHealth := flag.Bool("allow-ci-health-timing", false, "enable explicitly enrolled read-only GitHub Actions timing observations")
	ciHealthHistory := flag.Bool("allow-ci-health-retained-history", false, "reopen exactly reviewed dedicated CI history for the existing owner dashboard; never initializes or repairs")
	ciHealthUsage := flag.Bool("allow-ci-health-usage-attachments", false, "display separately reviewed retained per-job usage attachments beside the owner CI Health timing view; reopens only, never initializes, collects or repairs; requires retained history opt-in")
	installedProviderJobUsage := flag.Bool("allow-installed-provider-job-usage", false, "enable advisory exact per-job CPU/RAM collection from separately reviewed installed host-domain owners and managed GARM registration; requires CI Health timing, history, usage attachments, exact job observer, and explicit provider_scopes")
	remoteDisk := flag.Bool("allow-remote-runner-disk-telemetry", false, "display separately reviewed remote runner disk readings; never supplies capacity or changes runners")
	repositoryCatalog := flag.Bool("allow-github-repository-catalog", false, "enable separately reviewed read-only GitHub App repository catalog; no registration or activation")
	checkConfig := flag.Bool("check-config", false, "check local configuration only; does not establish runtime or deployment readiness")
	retirement := flag.Bool("allow-experimental-native-retirement", false, "configure canonical STOP/DELETE orchestration; active runtime still refused, no release")
	verifiedRetirement := flag.Bool("allow-experimental-verified-retirement", false, "configure observerless retirement diagnostics for existing held intents; does not record a new intent, change reservations or release capacity")
	jobObserver := flag.Bool("allow-job-observer", false, "enable positive authenticated job/root journal correlation only; no retirement or release")
	stockProvider := flag.Bool("allow-experimental-stock-provider", false, "enable distinct post-JIT stock-provider admission; no original-preparation guarantee or physical release")
	guardedNativeStock := flag.Bool("allow-experimental-guarded-native-stock", false, "enable guarded Tier 1 native stock lifecycle (CREATE/Get/List/Delete) and coupled fixed-pool allocator wiring; fails closed without runtime authority, never falls back to unguarded native stock")
	activeTier1Writer := flag.Bool("allow-experimental-active-tier1-writer", false, "enable stateless Tier 1 active writer RPC mode (gateway stock bridge + active fixed-pool allocator) against a separately operated capacity-tier1-writer service; fails closed without active writer authority, opens no local ledger")
	provision := flag.Bool("allow-experimental-provisioning", false, "allow one-shot creates after successful reconciliation; requires qualified exclusive scopes and fenced old writers")
	management := flag.Bool("allow-experimental-management", false, "allow separately authorized ledger-policy edits; not Garm pool registration or runner drain")
	remoteManagement := flag.Bool("allow-experimental-garm-management", false, "allow separately journalled scoped Garm settings writes; requires qualified gateway routing, exclusive external settings writer, separate upstream token and management opt-in")
	onboardingProbes := flag.Bool("allow-experimental-onboarding-probes", false, "allow audited read-only probes of allowlisted Incus transport profiles; never enrolls or qualifies a backend")
	sshTargetManagement := flag.Bool("allow-ssh-target-management", false, "allow separately authorized durable SSH target registration within deployment scopes; no installation or activation")
	rotation := flag.Bool("allow-inventory-key-rotation", false, "allow separately approved remote inventory key/session revocation and atomic local target replacement")
	nativeRegistration := flag.Bool("allow-native-target-registration", false, "allow scoped new-target configuration, discovery, bundle assembly and separately approved disabled preparation; never activation")
	nativeAssembly := flag.Bool("allow-native-bundle-assembly", false, "allow explicit fixed-recipe local assembly and reviewed preparation registry reload; no SSH or activation")
	nativePlanning := flag.Bool("allow-native-discovery-planning", false, "allow separately approved SSH discovery and saved native resource configuration; no activation")
	nativeAssets := flag.Bool("allow-native-asset-staging", false, "allow separately approved runtime asset transfer for exact existing native preparation targets; never activation")
	nativePreparation := flag.Bool("allow-native-owner-preparation", false, "allow separately approved private configuration transfer and disabled owner preparation; never activation")
	incusSetup := flag.Bool("allow-incus-host-setup", false, "allow separately reviewed Debian 13 Incus package installation and initialization on approved SSH targets")
	firstboot := flag.Bool("allow-isolated-inventory-firstboot", false, "allow separately approved full-admin first-time isolated listener installation; changes host account, service and owned firewall")
	bootstrap := flag.Bool("allow-prepared-host-bootstrap", false, "allow separately authorized installation on deployment-approved prepared hosts; no account creation or sshd changes")
	sshInventory := flag.Bool("allow-read-only-ssh-inventory", false, "allow separately authorized pinned SSH inventory only; no installation or enrollment")
	monitoring := flag.Bool("allow-experimental-monitoring", false, "allow periodic host utilization sampling into the admission usage history; monitoring data never gates admission, fits or retirement")
	stagedGateway := flag.Bool(managedlaunch.WaitFlag, false, "wait without listeners for the managed guarded-dir configuration to be installed")
	flag.Parse()
	if *stagedGateway && !managedlaunch.ExactStagedGatewayArgs(os.Args[1:]) {
		fmt.Fprintln(os.Stderr, "invalid managed staged gateway startup")
		os.Exit(1)
	}
	if *pressureControl != "" || *pressureChild {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			fmt.Fprintln(os.Stderr, "invalid signed pressure startup mode")
			os.Exit(1)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		var err error
		if *pressureChild {
			err = runInstalledPressureChild(ctx)
		} else {
			err = runInstalledPressureController(ctx, *pressureControl)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "signed pressure authority unavailable")
			os.Exit(1)
		}
		return
	}
	if selected, valid := observerModeSelection(flag.CommandLine, *observerConfigPath); selected {
		if !valid {
			fmt.Fprintln(os.Stderr, "observer configuration must run without other modes or flags")
			os.Exit(1)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if runObserverDashboard(ctx, *observerConfigPath) != nil {
			fmt.Fprintln(os.Stderr, "observation dashboard unavailable")
			os.Exit(1)
		}
		return
	}
	var raw []byte
	var err error
	var stagedContext context.Context
	if *stagedGateway {
		var stop context.CancelFunc
		stagedContext, stop = signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		raw, err = managedlaunch.WaitForConfiguration(stagedContext, managedlaunch.ConfigurationPath)
		if errors.Is(err, context.Canceled) {
			return
		}
	} else {
		raw, err = securefiles.Read(*configPath, 1<<20)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gateway configuration unavailable")
		os.Exit(1)
	}
	var config configuration
	if gatewayrpc.Decode(bytes.NewReader(raw), &config) != nil {
		fmt.Fprintln(os.Stderr, "gateway configuration unavailable")
		os.Exit(1)
	}
	if *stagedGateway && (config.Listen != managedlaunch.GatewayListen ||
		config.Garm.Endpoint != managedlaunch.StockSourceEndpoint || config.ActiveTier1Writer == nil) {
		fmt.Fprintln(os.Stderr, "managed staged gateway endpoints are not configured")
		os.Exit(1)
	}
	config.EnableTier3PressureAdvisory = *pressureAdvisory
	if *pressureAdvisory && config.AllocatorAdvisory == nil && (!*activeTier1Writer || config.ActiveTier1Writer == nil) {
		fmt.Fprintln(os.Stderr, "pressure advisory requires an explicit allocator advisory configuration")
		os.Exit(1)
	}
	if *repositoryCatalog {
		if config.Admin == nil {
			fmt.Fprintln(os.Stderr, "repository catalog requires a separate admin listener and explicit configuration")
			os.Exit(1)
		}
		config.Admin.EnableRepositoryCatalog = true
	}
	if *management {
		if config.Admin == nil {
			fmt.Fprintln(os.Stderr, "management requires separate admin listener configuration")
			os.Exit(1)
		}
		config.Admin.EnableExperimentalManagement = true
	}
	if *remoteManagement {
		if !*management || config.Admin == nil {
			fmt.Fprintln(os.Stderr, "Garm management requires separate management authorization and explicit opt-in")
			os.Exit(1)
		}
		config.Admin.EnableExperimentalGarmManagement = true
	}
	if *onboardingProbes {
		if config.Admin == nil {
			fmt.Fprintln(os.Stderr, "onboarding probes require separate admin authorization and explicit opt-in")
			os.Exit(1)
		}
		config.Admin.EnableExperimentalOnboardingProbes = true
	}
	if *sshInventory {
		if config.Admin == nil {
			fmt.Fprintln(os.Stderr, "SSH inventory requires separate admin configuration")
			os.Exit(1)
		}
		config.Admin.EnableSSHInventory = true
	}
	if *sshTargetManagement {
		if config.Admin == nil || !*sshInventory {
			fmt.Fprintln(os.Stderr, "SSH target management requires read-only SSH inventory opt-in")
			os.Exit(1)
		}
		config.Admin.EnableSSHTargetManagement = true
	}
	if *rotation {
		if config.Admin == nil {
			fmt.Fprintln(os.Stderr, "rotation requires admin configuration")
			os.Exit(1)
		}
		config.Admin.EnableRotation = true
	}
	if *nativeRegistration {
		if config.Admin == nil || !*sshInventory || *nativeAssembly || *nativePlanning || *nativePreparation {
			fmt.Fprintln(os.Stderr, "native target registration requires SSH inventory and separate dynamic configuration, without static native workflow flags")
			os.Exit(1)
		}
		config.Admin.EnableNativeRegistration = true
	}
	if *nativeAssembly {
		if config.Admin == nil {
			fmt.Fprintln(os.Stderr, "native assembly requires admin configuration")
			os.Exit(1)
		}
		config.Admin.EnableNativeAssembly = true
	}
	if *nativePlanning {
		if config.Admin == nil || !*sshInventory {
			fmt.Fprintln(os.Stderr, "native planning requires SSH inventory and separate admin configuration")
			os.Exit(1)
		}
		config.Admin.EnableNativePlanning = true
	}
	if *nativePreparation {
		if config.Admin == nil {
			fmt.Fprintln(os.Stderr, "native preparation requires separate admin configuration")
			os.Exit(1)
		}
		config.Admin.EnableNativePreparation = true
	}
	if *nativeAssets {
		if config.Admin == nil || (!*nativePreparation && !*nativeRegistration) {
			fmt.Fprintln(os.Stderr, "native asset staging requires existing native preparation or registration configuration")
			os.Exit(1)
		}
		config.Admin.EnableNativeAssets = true
	}
	if *incusSetup {
		if config.Admin == nil {
			fmt.Fprintln(os.Stderr, "Incus host setup requires private admin configuration")
			os.Exit(2)
		}
		config.Admin.EnableIncusSetup = true
	}
	if *firstboot {
		if config.Admin == nil {
			fmt.Fprintln(os.Stderr, "firstboot requires separate admin configuration")
			os.Exit(1)
		}
		config.Admin.EnableFirstboot = true
	}
	config.EnableStockProvider = *stockProvider
	config.EnableGuardedNativeStock = *guardedNativeStock
	config.EnableActiveTier1Writer = *activeTier1Writer
	config.EnableCIHealth = *ciHealth
	config.EnableCIHealthHistory = *ciHealthHistory
	config.EnableCIHealthUsage = *ciHealthUsage
	config.EnableInstalledProviderJobUsage = *installedProviderJobUsage
	config.EnableRemoteRunnerDisk = *remoteDisk
	config.EnableJobObserver = *jobObserver
	config.EnableNativeRetirement = *retirement
	config.EnableRetirement = *verifiedRetirement
	if *bootstrap {
		if config.Admin == nil {
			fmt.Fprintln(os.Stderr, "bootstrap requires separate admin configuration")
			os.Exit(1)
		}
		config.Admin.EnableBootstrap = true
	}
	if *checkConfig {
		if validateCommissioningMode(config, *provision, *monitoring) != nil || checkStaticConfig(config, *provision) != nil {
			fmt.Fprintln(os.Stderr, "gateway static configuration check failed")
			os.Exit(1)
		}
		fmt.Println("gateway selected static checks passed; full configuration, runtime policy, connectivity, safety and deployment readiness not checked")
		return
	}
	ctx := stagedContext
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer cancel()
	}
	if ctx.Err() != nil {
		return
	}
	if err := serve(ctx, config, *provision, *monitoring); err != nil {
		fmt.Fprintln(os.Stderr, gatewayStartupFailureMessage(err))
		os.Exit(1)
	}
}

// Keep unrelated serve errors private and expose fixed startup refusal messages.
func gatewayStartupFailureMessage(err error) string {
	if errors.Is(err, errInstalledTier1Custody) {
		return errInstalledTier1Custody.Error()
	}
	var historyRefusal historyStartupRefusalKind
	if errors.As(err, &historyRefusal) && historyRefusal.message() != "" {
		return "CI Health history startup refused: " + historyRefusal.message()
	}
	return "gateway unavailable; no automatic recovery or deployment attempted"
}
