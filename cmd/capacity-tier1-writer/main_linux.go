//go:build linux

// capacity-tier1-writer is the separately operated Tier 1 production writer
// service. It owns the sole writable copy of the canonical v33 active Tier 1
// SQLite ledger on its own persistent storage outside both the gateway and
// Incus host restore domains.
//
// Activation is strictly default-off: serving requires an explicit
// --allow-experimental-tier1-writer opt-in against an already migrated and
// explicitly activated canonical v33 ledger. Installed serving also requires
// fresh proof of independently pinned owner write-attempt custody.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

var (
	errOptInRequired        = errors.New("tier1 writer serving is default-off; pass --allow-experimental-tier1-writer explicitly")
	errConfig               = errors.New("invalid tier1 writer configuration")
	errGuardedDirPolicyPins = fmt.Errorf("%w: deployed guarded-dir route requires positive policy_generation and valid nonzero exclusion_policy_sha256", errConfig)
	errGuardedOwnerCustody  = errors.New("installed Tier 1 scaling disabled: independently pinned owner write-attempt custody is unavailable")
	errGuardedOwnerEpoch    = errors.New("installed Tier 1 scaling disabled: the exact enrolled owner incarnation and scope are required")
	errGuardedZFS           = errors.New("installed Tier 1 scaling disabled: the exact owner policy must enroll a ZFS dataset for each guarded pool")
)

type writerGarmConfig struct {
	ManagedProxy      bool                 `json:"managed_proxy"`
	ProxyServerKeyPin string               `json:"proxy_server_key_pin"`
	Endpoint          string               `json:"endpoint"`
	TLS               securefiles.TLSFiles `json:"tls"`
}

type writerHostConfig struct {
	DomainBindingSequence int64                `json:"domain_binding_sequence"`
	Policy                nativeapi.PolicySpec `json:"policy"`
	OwnerEndpoint         string               `json:"owner_endpoint"`
	OwnerTLS              securefiles.TLSFiles `json:"owner_tls"`
	OwnerClientLeaf       string               `json:"owner_client_leaf"`
	OwnerServerLeaf       string               `json:"owner_server_leaf"`
	ExpectedOwnerEpoch    string               `json:"expected_owner_epoch"`
	ExpectedOwnerScope    string               `json:"expected_owner_scope"`
}

type writerPoolConfig struct {
	ProviderName      string                      `json:"provider_name"`
	ClientFingerprint string                      `json:"client_fingerprint"`
	MetadataURL       string                      `json:"metadata_url"`
	GitHubURL         string                      `json:"github_url"`
	Hosts             map[string]writerHostConfig `json:"hosts"`
}

type writerServeConfig struct {
	GatewaySuccessorReviewPublicKey string                      `json:"gateway_successor_review_public_key,omitempty"`
	FleetDashboard                  *writerFleetDashboardConfig `json:"fleet_dashboard,omitempty"`
	fleetDashboardEnabled           bool

	siteAssignments          bool
	jobUsageEnabled          bool
	pressureAdmissionEnabled bool
	guardedDirEnabled        bool
	DirLaneProvisioners      []string                                   `json:"dir_lane_provisioners,omitempty"`
	GuardedDir               []writerGuardedDirConfig                   `json:"guarded_dir,omitempty"`
	GuardedDirInventory      writerGuardedDirInventoryConfig            `json:"guarded_dir_inventory,omitempty"`
	GuardedDirRollout        *tier1writer.GuardedDirRolloutPolicy       `json:"guarded_dir_rollout,omitempty"`
	GuardedDirJobs           *writerJobLifecycleConfig                  `json:"guarded_dir_jobs,omitempty"`
	PressureAdmission        *writerPressureAdmissionConfig             `json:"tier3_pressure,omitempty"`
	JobLifecycle             *writerJobLifecycleConfig                  `json:"job_lifecycle,omitempty"`
	JobUsage                 *writerJobUsageConfig                      `json:"job_usage,omitempty"`
	Listen                   string                                     `json:"listen"`
	Controller               string                                     `json:"controller"`
	Database                 string                                     `json:"database"`
	IdentityFile             string                                     `json:"identity_file"`
	ServerTLS                securefiles.TLSFiles                       `json:"server_tls"`
	Garm                     writerGarmConfig                           `json:"garm"`
	Pools                    map[string]writerPoolConfig                `json:"pools"`
	RetirementReaders        map[string]installedRetirementReaderConfig `json:"retirement_readers,omitempty"`
}

type writerOperatorConfig struct {
	Endpoint              string               `json:"endpoint"`
	ServerLeafFingerprint string               `json:"server_leaf_fingerprint"`
	ExpectedLineageID     string               `json:"expected_lineage_id,omitempty"`
	TLS                   securefiles.TLSFiles `json:"tls"`
}

type redactedLog struct{}

func (redactedLog) Write(p []byte) (int, error) {
	log.Print("tier1 writer TLS/HTTP connection error")
	return len(p), nil
}

func isHex32(s string) bool {
	if len(s) != 64 {
		return false
	}
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == s
}

func randomOperationID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func resolveOperationID(supplied string) (string, error) {
	if supplied == "" {
		return randomOperationID()
	}
	if !isHex32(supplied) {
		return "", errConfig
	}
	return supplied, nil
}

func validateListenAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return errConfig
	}
	ip := net.ParseIP(host)
	if ip == nil || (!ip.IsLoopback() && !ip.IsPrivate()) {
		return errConfig
	}
	return nil
}

func validateServeConfig(cfg writerServeConfig) error {
	if cfg.GatewaySuccessorReviewPublicKey != "" && !isHex32(cfg.GatewaySuccessorReviewPublicKey) {
		return errConfig
	}

	if len(cfg.DirLaneProvisioners) > 0 && (!cfg.guardedDirEnabled || cfg.GuardedDirRollout == nil) {
		return errConfig
	}
	if len(cfg.GuardedDirInventory) > 0 && !cfg.guardedDirEnabled {
		return errConfig
	}
	if cfg.GuardedDirRollout != nil {
		if cfg.GuardedDirRollout.Validate() != nil || len(cfg.GuardedDir) == 0 {
			return errConfig
		}
	}
	if cfg.guardedDirEnabled != (len(cfg.GuardedDir) != 0) || len(cfg.GuardedDir) > 512 {
		return errConfig
	}
	if cfg.GuardedDirJobs != nil && (!cfg.guardedDirEnabled || !cfg.GuardedDirJobs.valid()) {
		return errWriterJobLifecycle
	}
	for _, dir := range cfg.GuardedDir {
		if first := dir.InitialCommissioning; first != nil {
			pin := demandobserver.CIHealthRepositoryPin{GarmID: first.Scope.RepositoryID, GitHubID: first.Scope.RepositoryNumericID}
			if !dir.LaneTemplateOnly || cfg.GuardedDirJobs == nil || !slices.Contains(cfg.GuardedDirJobs.Repositories, pin) {
				return errWriterJobLifecycle
			}
		}
		if !dir.policyPinsReady() {
			return errGuardedDirPolicyPins
		}
		if dir.LaneTemplateOnly && (len(cfg.DirLaneProvisioners) == 0 || dir.RetainedOnly || dir.Provider == nil || dir.Fence == nil || dir.Intake == nil ||
			dir.Route.Allocation.RequestKey != "" || dir.Route.Allocation.ID != "" || dir.Route.FreeFloor == 0 ||
			!isHex32(dir.Route.OwnerKey) || !isHex32(dir.Route.StorageKey) || dir.Route.OwnerKey == dir.Route.StorageKey) {
			return errConfig
		}
		if !dir.LaneTemplateOnly && !dir.Route.ValidDeployed() || dir.Route.Allocation.Controller != cfg.Controller || cfg.Pools[dir.Route.Allocation.GARMPoolID].ProviderName != "" {
			return errConfig
		}
		if cfg.GuardedDirRollout != nil && !dir.RetainedOnly && cfg.GuardedDirRollout.Mode == tier1writer.GuardedDirModeCommissionedLive {
			repoID := dir.RepositoryNumericID
			var wfIDs []int64
			if dir.Provider != nil {
				if repoID == 0 {
					repoID = dir.Provider.RepositoryNumericID
				}
				wfIDs = dir.Provider.AllowedWorkflowIDs
			}
			host := dir.Route.Allocation.Host
			if cfg.GuardedDirRollout.AuthorizeAdmission(host, repoID, wfIDs) != nil &&
				(!dir.LaneTemplateOnly || dir.InitialCommissioning == nil ||
					cfg.GuardedDirRollout.AuthorizeProspectiveBirth(host, repoID, wfIDs) != nil) {
				return errConfig
			}
		}
	}

	if d := cfg.FleetDashboard; d != nil && d.EnrollmentApprovalsFile != "" {
		if cfg.GuardedDirJobs == nil || d.WriteToken == "" || cfg.GuardedDirRollout == nil || !cfg.GuardedDirRollout.CommissionedLiveReady() {
			return errConfig
		}
		if _, err := loadFleetJobApprovals(d); err != nil {
			return err
		}
	}
	if cfg.fleetDashboardEnabled != (cfg.FleetDashboard != nil) || cfg.FleetDashboard != nil && !cfg.FleetDashboard.Listener.valid() {
		return errConfig
	}
	if validateListenAddr(cfg.Listen) != nil || cfg.pressureAdmissionEnabled != (cfg.PressureAdmission != nil) || cfg.jobUsageEnabled != (cfg.JobUsage != nil) || cfg.JobUsage != nil && !cfg.JobUsage.withLifecycle(cfg.JobLifecycle).valid() {
		return errConfig
	}
	if cfg.Controller == "" || strings.ContainsRune(cfg.Controller, 0) || cfg.Database == "" || cfg.IdentityFile == "" {
		return errConfig
	}
	if !cfg.Garm.ManagedProxy || !isHex32(cfg.Garm.ProxyServerKeyPin) || cfg.Garm.Endpoint == "" {
		return errConfig
	}
	if len(cfg.Pools) == 0 && !cfg.guardedDirEnabled {
		return errConfig
	}
	if len(cfg.Pools) == 0 && (cfg.JobLifecycle != nil || cfg.JobUsage != nil) {
		return errWriterJobLifecycle
	}
	for poolID, pool := range cfg.Pools {
		if poolID == "" || pool.ProviderName == "" || !isHex32(pool.ClientFingerprint) || pool.MetadataURL == "" || pool.GitHubURL == "" || len(pool.Hosts) == 0 {
			return errConfig
		}
		for host, hc := range pool.Hosts {
			if host == "" || hc.DomainBindingSequence < 1 || hc.OwnerEndpoint == "" || !isHex32(hc.OwnerClientLeaf) || !isHex32(hc.OwnerServerLeaf) {
				return errConfig
			}
			policy, err := nativeapi.NewPolicy(hc.Policy)
			if err != nil || !policy.Protected() || policy.Controller() != cfg.Controller || policy.Host() != host {
				return errConfig
			}
			if !isHex32(hc.ExpectedOwnerEpoch) || !isHex32(hc.ExpectedOwnerScope) ||
				hc.ExpectedOwnerEpoch == strings.Repeat("0", 64) || hc.ExpectedOwnerScope == strings.Repeat("0", 64) {
				return errGuardedOwnerEpoch
			}
			if hc.Policy.Pools[poolID].ZFSDataset == "" {
				return errGuardedZFS
			}
		}
	}
	return nil
}

func buildActiveNativeStock(ctx context.Context, srv *tier1writer.Server, cfg writerServeConfig, serverTLS *tls.Config) (*gateway.NativeStock, func(), error) {
	noop := func() {}
	store := srv.Store()
	if store == nil || !store.ActiveTier1WriterBound() {
		return nil, noop, errConfig
	}
	act, _, err := store.LookupTier1Activation(ctx)
	if err != nil {
		return nil, noop, err
	}
	if act.Spec.ControllerID != cfg.Controller {
		return nil, noop, admission.ErrTier1WriterAuthority
	}

	activatedScopes := map[string]admission.Tier1ScopePin{}
	for _, sc := range act.Spec.Scopes {
		activatedScopes[sc.PoolID] = sc
	}
	activatedOwners := map[string]admission.Tier1OwnerIdentityPin{}
	for _, ow := range act.Spec.Owners {
		if ow.PoolID == "" {
			activatedOwners[ow.Host] = ow
		}
	}
	zfsHosts := map[string]bool{}
	for _, pool := range cfg.Pools {
		for host := range pool.Hosts {
			zfsHosts[host] = true
		}
	}
	expectedReaders := len(activatedOwners)
	if cfg.guardedDirEnabled {
		expectedReaders = len(zfsHosts)
	}
	if expectedReaders != len(cfg.RetirementReaders) {
		return nil, noop, errGuardedOwnerCustody
	}
	for host := range cfg.RetirementReaders {
		if _, ok := activatedOwners[host]; !ok || cfg.guardedDirEnabled && !zfsHosts[host] {
			return nil, noop, errGuardedOwnerCustody
		}
	}

	garmTrust, err := securefiles.LoadTLS(cfg.Garm.TLS)
	if err != nil {
		return nil, noop, err
	}

	clients := make([]*stockjit.Client, 0, len(cfg.Pools))
	cleanup := func() {
		for _, c := range clients {
			c.Close()
		}
	}

	pools := make(map[string]gateway.NativeStockPool, len(cfg.Pools))
	for poolID, poolCfg := range cfg.Pools {
		scope, ok := activatedScopes[poolID]
		if !ok || act.Spec.GuardsDirPool(poolID) || scope.Authority.Controller != cfg.Controller || scope.Authority.PoolID != poolID ||
			scope.Authority.ProviderName != poolCfg.ProviderName || scope.Authority.ClientFingerprint != poolCfg.ClientFingerprint {
			cleanup()
			return nil, noop, admission.ErrTier1WriterAuthority
		}
		ownership := stockidentity.Configuration{
			Endpoint:            cfg.Garm.Endpoint,
			Provider:            poolCfg.ProviderName,
			Pool:                poolID,
			TLS:                 garmTrust,
			ManagedServerKeyPin: cfg.Garm.ProxyServerKeyPin,
			ManagedControllerID: cfg.Controller,
		}
		jitPolicy := stockjit.Policy{
			MetadataURL:  poolCfg.MetadataURL,
			ControllerID: cfg.Controller,
			PoolID:       poolID,
			GitHubURL:    poolCfg.GitHubURL,
		}
		metadata, err := stockjit.NewManaged(ctx, jitPolicy, ownership)
		if err != nil {
			cleanup()
			return nil, noop, err
		}
		clients = append(clients, metadata)

		hostCfgs := make(map[string]nativecontroller.Configuration, len(poolCfg.Hosts))
		for host, hc := range poolCfg.Hosts {
			ow, ok := activatedOwners[host]
			if !ok || ow.OwnerClientLeaf != hc.OwnerClientLeaf || ow.OwnerServerLeaf != hc.OwnerServerLeaf || ow.DomainBindingSequence != hc.DomainBindingSequence {
				cleanup()
				return nil, noop, admission.ErrTier1WriterAuthority
			}
			policy, err := nativeapi.NewPolicy(hc.Policy)
			if err != nil || !policy.Protected() || policy.Controller() != cfg.Controller || policy.Host() != host || policy.DomainID() != ow.DomainID {
				cleanup()
				return nil, noop, admission.ErrTier1WriterAuthority
			}
			ownerCreds, err := securefiles.LoadTLS(hc.OwnerTLS)
			if err != nil {
				cleanup()
				return nil, noop, err
			}
			retirementCfg := cfg.RetirementReaders[host]
			retirement, err := installedRetirementReader(retirementCfg, hc, ownerCreds, serverTLS, garmTrust)
			if err != nil {
				cleanup()
				return nil, noop, err
			}
			hostCfgs[host] = nativecontroller.Configuration{
				RetirementCustody: retirement,
				RetirementArmed: &nativecontrol.RetirementArmedExpectation{
					Binding: retirementCfg.Binding, OwnerSPKISHA256: retirementCfg.OwnerSPKI,
					CustodianSPKISHA256: retirementCfg.CustodianSPKI, CustodianEndpoint: retirementCfg.Endpoint,
				},
				Store:                 store,
				Policy:                policy,
				DomainBindingSequence: hc.DomainBindingSequence,
				RequireOwnerEpoch:     true,
				Owner: nativeidentity.Configuration{
					Endpoint:           hc.OwnerEndpoint,
					TLS:                ownerCreds,
					DomainID:           policy.DomainID(),
					PolicyDigest:       policy.Digest(),
					OwnerClientLeaf:    hc.OwnerClientLeaf,
					OwnerServerLeaf:    hc.OwnerServerLeaf,
					ExpectedOwnerEpoch: hc.ExpectedOwnerEpoch,
					ExpectedOwnerScope: hc.ExpectedOwnerScope,
				},
			}
		}
		pools[poolID] = gateway.NativeStockPool{
			Metadata:  metadata,
			Ownership: ownership,
			Hosts:     hostCfgs,
		}
	}

	ns, err := gateway.NewInstalledActiveGuardedNativeStock(ctx, store, cfg.Controller, pools)
	if err != nil {
		cleanup()
		if errors.Is(err, gateway.ErrInstalledRetirementCustody) {
			return nil, noop, errGuardedOwnerCustody
		}
		return nil, noop, err
	}
	return ns, cleanup, nil
}

func serveWriterWithListener(ctx context.Context, cfg writerServeConfig, listener net.Listener) error {
	defer listener.Close()
	if err := validateServeConfig(cfg); err != nil {
		return err
	}
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || (!addr.IP.IsLoopback() && !addr.IP.IsPrivate()) {
		return errConfig
	}
	if err := validateInstalledRetirementReaderConfig(cfg); err != nil {
		return err
	}
	var lifecycle writerJobLifecycleConfig
	if len(cfg.Pools) > 0 {
		var err error
		lifecycle, err = configuredWriterJobLifecycle(cfg)
		if err != nil {
			return err
		}
	}
	serverTLS, err := securefiles.LoadTLS(cfg.ServerTLS)
	if err != nil {
		return err
	}
	reviewKey, e := hex.DecodeString(cfg.GatewaySuccessorReviewPublicKey)
	if e != nil || len(reviewKey) != 0 && (len(reviewKey) != 32 || hex.EncodeToString(reviewKey) != cfg.GatewaySuccessorReviewPublicKey) {
		return errConfig
	}
	srv, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{
		GatewaySuccessorReviewPublicKey: reviewKey,
		DirLaneProvisioners:             cfg.DirLaneProvisioners,
		Database:                        cfg.Database,
		IdentityFile:                    cfg.IdentityFile,
		ServerTLS:                       serverTLS,
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	if len(cfg.Pools) == 0 {
		active, _, err := srv.Store().LookupTier1Activation(ctx)
		if err != nil {
			return err
		}
		for _, scope := range active.Spec.Scopes {
			if !active.Spec.IsPoolDetached(scope.PoolID) && !active.Spec.GuardsDirPool(scope.PoolID) {
				return errWriterJobLifecycle
			}
		}
	}

	var guardedDirSource *demandobserver.FleetJobSources
	if cfg.GuardedDirJobs != nil {
		demand, loadErr := demandobserver.Load(cfg.GuardedDirJobs.GitHubConfig)
		if loadErr != nil {
			return errWriterJobLifecycle
		}
		guardedDirSource, err = demandobserver.NewFleetJobSources(demand, demandobserver.CIHealthInput{Enabled: true, Repositories: cfg.GuardedDirJobs.Repositories})
		if err != nil {
			return err
		}
		defer guardedDirSource.Close()
	}
	var dirReconciler *tier1writer.GuardedDirInventoryReconciler
	if cfg.guardedDirEnabled {
		if err := installGuardedDirWriter(ctx, srv, cfg.GuardedDir, cfg.GuardedDirRollout, cfg.Garm, cfg.Controller, len(cfg.DirLaneProvisioners) > 0, guardedDirSource); err != nil {
			return err
		}
		reconciler, stopInventory, err := startWriterGuardedDirInventory(ctx, srv.Store(), cfg)
		if err != nil {
			return err
		}
		dirReconciler = reconciler
		defer stopInventory()
	}
	if cfg.GuardedDirJobs != nil {
		stopJobs, err := startWriterGuardedDirJobs(ctx, srv, cfg, guardedDirSource)
		if err != nil {
			return err
		}
		defer stopJobs()
	}
	if len(cfg.Pools) > 0 {
		ns, cleanupStock, err := buildActiveNativeStock(ctx, srv, cfg, serverTLS)
		if err != nil {
			return err
		}
		defer cleanupStock()
		if err := srv.AttachActiveNativeStock(ns); err != nil {
			return err
		}
	}
	if cfg.siteAssignments {
		closeAssignments, err := installSiteAssignments(ctx, srv, cfg)
		if err != nil {
			return err
		}
		defer closeAssignments()
	}

	if cfg.pressureAdmissionEnabled {
		closePressure, err := installWriterPressureAdmission(srv, *cfg.PressureAdmission)
		if err != nil {
			return err
		}
		defer closePressure()
	}

	var usageForFleet *writerJobUsage
	if cfg.jobUsageEnabled {
		jobUsage, err := openWriterJobUsage(ctx, srv, cfg, lifecycle)
		if err != nil {
			return err
		}
		defer jobUsage.Close()
		usageForFleet = jobUsage
		stopView, err := startWriterJobUsageDashboard(jobUsage, cfg.JobUsage.Dashboard)
		if err != nil {
			return err
		}
		defer stopView()
	} else if len(cfg.Pools) > 0 {
		stopLifecycle, err := startWriterJobLifecycle(ctx, srv, cfg, lifecycle)
		if err != nil {
			return err
		}
		defer stopLifecycle()
	}

	if cfg.FleetDashboard != nil {
		stopFleet, err := startWriterFleetDashboard(ctx, srv, cfg, usageForFleet, dirReconciler, guardedDirSource)
		if err != nil {
			return err
		}
		defer stopFleet()
	}

	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv,
		TLSConfig:         srv.TLSConfig(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      12 * time.Minute,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(redactedLog{}, "", 0),
	}

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		stopCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if httpServer.Shutdown(stopCtx) != nil {
			_ = httpServer.Close()
		}
	}()

	err = httpServer.ServeTLS(listener, "", "")
	<-shutdownDone
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func loadOperatorClient(path string) (*tier1writer.Client, error) {
	raw, err := securefiles.Read(path, 1<<20)
	if err != nil {
		return nil, err
	}
	var cfg writerOperatorConfig
	if err := gatewayrpc.Decode(bytes.NewReader(raw), &cfg); err != nil {
		return nil, errConfig
	}
	tlsCfg, err := securefiles.LoadTLS(cfg.TLS)
	if err != nil {
		return nil, err
	}
	return tier1writer.NewClient(tier1writer.ClientConfig{
		Endpoint:              cfg.Endpoint,
		ServerLeafFingerprint: cfg.ServerLeafFingerprint,
		ExpectedLineageID:     cfg.ExpectedLineageID,
	}, tlsCfg)
}

func printJSON(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: capacity-tier1-writer <serve|review-successor|status|observe-cap-denial|pause|resume|fence|prepare-handover|commit-handover> [flags]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("capacity-tier1-writer "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)

	switch sub {
	case "review-successor":
		return reviewSuccessor(fs, args[1:], stdout)
	case "serve":
		cfgPath := fs.String("config", "", "private writer service configuration file")
		allow := fs.Bool("allow-experimental-tier1-writer", false, "explicitly opt in to serving the canonical active v33 Tier 1 writer")
		checkOnly := fs.Bool("check-config", false, "validate writer configuration without opening the ledger or starting the listener")
		guardedDir := fs.Bool("allow-experimental-guarded-dir-writer", false, "enable exact enrolled dir writer routes")
		pressureAdmission := fs.Bool("allow-tier3-pressure-admission", false, "require fresh installed pressure clearance for new stock placements")
		fleetDashboard := fs.Bool("allow-fleet-dashboard", false, "serve the read-only fleet console on its configured loopback TLS listener")
		jobUsage := fs.Bool("allow-tier3-job-usage", false, "enable writer-owned exact job usage and authenticated retained history")
		siteAssignments := fs.Bool("allow-tier3-site-assignments", false, "serve read-only verified assignments for one enrolled managed site")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *cfgPath == "" {
			if !*allow {
				return errOptInRequired
			}
			return errConfig
		}
		raw, err := securefiles.Read(*cfgPath, 2<<20)
		if err != nil {
			if !*allow {
				return errOptInRequired
			}
			return err
		}
		var cfg writerServeConfig
		if err := gatewayrpc.Decode(bytes.NewReader(raw), &cfg); err != nil {
			if !*allow {
				return errOptInRequired
			}
			return errConfig
		}
		commissionedLive := cfg.GuardedDirRollout != nil && cfg.GuardedDirRollout.CommissionedLiveReady() && len(cfg.GuardedDir) > 0
		if !*allow && !commissionedLive {
			return errOptInRequired
		}
		cfg.siteAssignments = *siteAssignments
		cfg.guardedDirEnabled = *guardedDir || commissionedLive
		cfg.fleetDashboardEnabled = *fleetDashboard
		cfg.jobUsageEnabled = *jobUsage
		cfg.pressureAdmissionEnabled = *pressureAdmission
		if err := validateServeConfig(cfg); err != nil {
			return err
		}
		if *checkOnly {
			if cfg.GuardedDirJobs != nil {
				source, err := openWriterLifecycleSource(*cfg.GuardedDirJobs)
				if err != nil {
					return err
				}
				source.Close()
			}
			return nil
		}
		listener, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			return err
		}
		return serveWriterWithListener(ctx, cfg, listener)

	case "observe-cap-denial":
		return runObserveCapDenial(ctx, fs, args[1:], stdout)

	case "status":
		pilot := fs.Bool("pilot-observation", false, "emit timestamped status for isolated pilot review")
		cfgPath := fs.String("config", "", "private operator client configuration file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *cfgPath == "" {
			return errConfig
		}
		client, err := loadOperatorClient(*cfgPath)
		if err != nil {
			return err
		}
		defer client.Close()
		observed := time.Now().UTC()
		st, err := client.InstalledStatus(ctx)
		if err != nil {
			return err
		}
		if *pilot {
			return printJSON(stdout, admission.PilotWriterObservation{ObservedAt: observed, Status: st.Tier1ActiveStatusReport})
		}
		return printJSON(stdout, struct {
			admission.Tier1ActiveStatusReport
			RetirementCustodyReady bool `json:"retirement_custody_ready"`
		}{st.Tier1ActiveStatusReport, st.RetirementCustodyReady})

	case "acquire-gateway-successor-exclusion", "release-gateway-successor-exclusion":
		cfgPath := fs.String("config", "", "private operator client configuration file")
		request := fs.String("request", "", "private typed JSON request")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *cfgPath == "" || *request == "" {
			return errConfig
		}
		raw, err := securefiles.Read(*request, 1<<20)
		if err != nil {
			return err
		}
		client, err := loadOperatorClient(*cfgPath)
		if err != nil {
			return err
		}
		defer client.Close()
		if sub == "acquire-gateway-successor-exclusion" {
			var req admission.GatewaySuccessorExclusionRequest
			if gatewayrpc.Decode(bytes.NewReader(raw), &req) != nil {
				return errConfig
			}
			out, err := client.AcquireGatewaySuccessorExclusion(ctx, req)
			if err != nil {
				return err
			}
			return printJSON(stdout, out)
		}
		var req tier1writer.GatewaySuccessorExclusionReleaseRequest
		if gatewayrpc.Decode(bytes.NewReader(raw), &req) != nil {
			return errConfig
		}
		out, err := client.ReleaseGatewaySuccessorExclusion(ctx, req)
		if err != nil {
			return err
		}
		return printJSON(stdout, out)

	case "pause", "resume":
		cfgPath := fs.String("config", "", "private operator client configuration file")
		opIDFlag := fs.String("operation-id", "", "optional 64-hex idempotency operation ID")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *cfgPath == "" {
			return errConfig
		}
		opID, err := resolveOperationID(*opIDFlag)
		if err != nil {
			return err
		}
		client, err := loadOperatorClient(*cfgPath)
		if err != nil {
			return err
		}
		defer client.Close()
		st, err := client.Status(ctx)
		if err != nil {
			return err
		}
		resp, err := client.SetGrantsPaused(ctx, opID, st.Generation, sub == "pause")
		if err != nil {
			return err
		}
		return printJSON(stdout, resp)

	case "fence":
		cfgPath := fs.String("config", "", "private operator client configuration file")
		reason := fs.String("reason", "", "non-empty reason for permanently fencing this writer authority")
		opIDFlag := fs.String("operation-id", "", "optional 64-hex idempotency operation ID")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *cfgPath == "" || strings.TrimSpace(*reason) == "" {
			return errConfig
		}
		opID, err := resolveOperationID(*opIDFlag)
		if err != nil {
			return err
		}
		client, err := loadOperatorClient(*cfgPath)
		if err != nil {
			return err
		}
		defer client.Close()
		st, err := client.Status(ctx)
		if err != nil {
			return err
		}
		resp, err := client.FenceAuthority(ctx, opID, st.Generation, strings.TrimSpace(*reason))
		if err != nil {
			return err
		}
		return printJSON(stdout, resp)

	case "prepare-handover":
		cfgPath := fs.String("config", "", "private operator client configuration file")
		requestID := fs.String("request-id", "", "64-hex handover request ID")
		toAuthority := fs.String("to-authority", "", "64-hex target writer server leaf fingerprint")
		opIDFlag := fs.String("operation-id", "", "optional 64-hex idempotency operation ID")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *cfgPath == "" || !isHex32(*requestID) || !isHex32(*toAuthority) {
			return errConfig
		}
		opID, err := resolveOperationID(*opIDFlag)
		if err != nil {
			return err
		}
		client, err := loadOperatorClient(*cfgPath)
		if err != nil {
			return err
		}
		defer client.Close()
		st, err := client.Status(ctx)
		if err != nil {
			return err
		}
		resp, err := client.PrepareHandover(ctx, opID, st.Generation, *requestID, *toAuthority)
		if err != nil {
			return err
		}
		return printJSON(stdout, resp)

	case "commit-handover":
		cfgPath := fs.String("config", "", "private operator client configuration file")
		requestID := fs.String("request-id", "", "64-hex handover request ID")
		nextGen := fs.Uint64("next-generation", 0, "expected next monotonic writer generation")
		toAuthority := fs.String("to-authority", "", "64-hex target writer server leaf fingerprint")
		opIDFlag := fs.String("operation-id", "", "optional 64-hex idempotency operation ID")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *cfgPath == "" || !isHex32(*requestID) || !isHex32(*toAuthority) || *nextGen < 2 {
			return errConfig
		}
		opID, err := resolveOperationID(*opIDFlag)
		if err != nil {
			return err
		}
		client, err := loadOperatorClient(*cfgPath)
		if err != nil {
			return err
		}
		defer client.Close()
		st, err := client.Status(ctx)
		if err != nil {
			return err
		}
		resp, err := client.CommitHandover(ctx, opID, st.Generation, *requestID, *nextGen, *toAuthority)
		if err != nil {
			return err
		}
		return printJSON(stdout, resp)

	default:
		return fmt.Errorf("unknown subcommand %q", sub)
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
