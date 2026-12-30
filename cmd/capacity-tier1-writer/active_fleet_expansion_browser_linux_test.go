//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func startExpansionTLSServer(t *testing.T, pki *cliTestPKI, name string, handler http.Handler) (string, string) {
	t.Helper()
	_, srvTLS, _ := pki.mintFiles(t, name, false)
	leaf, err := x509.ParseCertificate(srvTLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	ts := httptest.NewUnstartedServer(handler)
	ts.TLS = srvTLS.Clone()
	ts.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	ts.TLS.ClientCAs = pki.roots
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts.URL, hex.EncodeToString(sum[:])
}

func startExpansionCommissionServer(t *testing.T, pki *cliTestPKI, name string, scope dircommission.Scope, observerLeaf string, native tls.Certificate, boot string) (string, string) {
	t.Helper()
	_, srvTLS, _ := pki.mintFiles(t, name, false)
	leaf, err := x509.ParseCertificate(srvTLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	handler, err := dircommission.Handler(scope, observerLeaf, hex.EncodeToString(sum[:]), native, func(context.Context) (string, error) { return boot, nil })
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(handler)
	ts.TLS = srvTLS.Clone()
	ts.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	ts.TLS.ClientCAs = pki.roots
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts.URL, hex.EncodeToString(sum[:])
}

func TestActiveFleetExpansionBrowser(t *testing.T) {
	assetPath := os.Getenv("GARM_EXPANSION_BROWSER_ASSETS")
	if assetPath == "" {
		t.Skip("set GARM_EXPANSION_BROWSER_ASSETS to the built console assets")
	}
	t.Run("existing-group", func(t *testing.T) { runActiveFleetExpansion(t, assetPath, false) })
	t.Run("new-group", func(t *testing.T) { runActiveFleetExpansion(t, assetPath, true) })
}

func TestActiveFleetExpansionJobRestart(t *testing.T) {
	runActiveFleetExpansion(t, "", false)
}

func runActiveFleetExpansion(t *testing.T, assetPath string, createGroup bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()

	pki := newCLITestPKI(t)
	_, writerTLS, writerFP := pki.mintFiles(t, "writer-expansion", false)
	_, _, gatewayFP := pki.mintFiles(t, "gateway-expansion", true)
	_, _, allocatorFP := pki.mintFiles(t, "allocator-expansion", true)
	operatorFiles, _, operatorFP := pki.mintFiles(t, "operator-expansion", true)
	dashFiles, _, _ := pki.mintFiles(t, "dashboard-expansion", false)
	stockClientFiles, stockClientTLS, _ := pki.mintFiles(t, "stock-reader-expansion", true)

	controllerID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	poolA, repoA := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	poolB, repoB := "66666666-6666-4666-8666-666666666666", "77777777-7777-4777-8777-777777777777"
	poolC, repoC := "aaaaaaa0-aaaa-4aaa-8aaa-aaaaaaaaaaac", "bbbbbbb0-bbbb-4bbb-8bbb-bbbbbbbbbbbc"
	groupID := "88888888-8888-4888-8888-888888888888"
	sourceHeader := strings.Repeat("1", 64)

	stockURL, stockPin := startExpansionTLSServer(t, pki, "stock-garm-expansion", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(managedsource.SourceHeader, sourceHeader)
		w.Header().Set(managedsource.ControllerHeader, controllerID)
		if r.URL.Path == "/api/v1/instances" {
			_, _ = w.Write([]byte("[]"))
			return
		}
		poolID := strings.TrimPrefix(r.URL.Path, "/api/v1/pools/")
		repoID := map[string]string{poolA: repoA, poolB: repoB, poolC: repoC}[poolID]
		if repoID == "" {
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": poolID, "repo_id": repoID, "provider_name": "stock", "generation": 1, "enabled": true,
			"max_runners": 2, "min_idle_runners": 0, "flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
			"tags": []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}},
		})
	}))

	type hostFixture struct {
		host, pool, repo  string
		numeric, workflow int64
		boot, identity    string
		policy            nativeapi.Policy
		policySpec        nativeapi.PolicySpec
		scope             dircommission.Scope
		authority         admission.StockProviderAuthority
		execution         admission.ExecutionImage
		sourceIdentity    string
		commissionURL     string
		commissionSPKI    string
		observerFiles     securefiles.TLSFiles
		inventoryCfg      dirinventory.ClientConfig
		leaseFiles        securefiles.TLSFiles
		laneReaderFiles   securefiles.TLSFiles
		ownerFiles        securefiles.TLSFiles
	}
	hosts := map[string]hostFixture{}
	for _, item := range []struct {
		host, pool, repo string
		numeric, wf      int64
		seed             byte
	}{{"host-a", poolA, repoA, 30, 40, 'd'}, {"host-b", poolB, repoB, 31, 41, 'e'}, {"host-c", poolC, repoC, 32, 42, 'f'}} {
		domain := strings.Repeat(string(item.seed), 64)
		spec := makeCLIProtectedPolicySpec(controllerID, item.host, domain, item.pool)
		spec.Version = nativeapi.GuardedDirPolicyVersion
		spec.ServerVersion = nativeidentity.DirIncusVersion
		spec.EgressDigest = strings.Repeat("8", 64)
		ps := spec.Pools[item.pool]
		ps.ZFSDataset = ""
		img := *ps.ProtectedImage
		img.RunnerRelease = protectedboot.PinnedRunnerRelease
		ps.ProtectedImage = &img
		spec.Pools = map[string]nativeapi.Pool{item.pool: ps}
		policy, err := nativeapi.NewGuardedDirPolicy(spec)
		if err != nil {
			t.Fatal(err)
		}
		nativeFiles, _, _ := pki.mintFiles(t, "native-"+item.host, false)
		pair, err := tls.LoadX509KeyPair(nativeFiles.Certificate, nativeFiles.Key)
		if err != nil {
			t.Fatal(err)
		}
		pair.Certificate = pair.Certificate[:1]
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		nativeKey := nativeidentity.Fingerprint(leaf.RawSubjectPublicKeyInfo)
		_, _, birthFP := pki.mintFiles(t, "birth-"+item.host, true)
		_, _, ownerFP := pki.mintFiles(t, "owner-client-"+item.host, true)
		_, _, ownerSrvFP := pki.mintFiles(t, "owner-server-"+item.host, true)
		stockFP := tier1writer.DeterministicOperationID("stock", item.host)
		observerFiles, _, observerFP := pki.mintFiles(t, "commission-observer-"+item.host, true)
		readerFiles, _, readerFP := pki.mintFiles(t, "inventory-reader-"+item.host, true)
		leaseFiles, _, _ := pki.mintFiles(t, "lease-"+item.host, true)
		laneReaderFiles, _, _ := pki.mintFiles(t, "lane-reader-"+item.host, true)
		ownerFiles, _, _ := pki.mintFiles(t, "owner-tls-"+item.host, true)

		h := hostFixture{
			host: item.host, pool: item.pool, repo: item.repo, numeric: item.numeric, workflow: item.wf,
			boot: repoB, identity: nativeidentity.Fingerprint([]byte(item.host)), policy: policy, policySpec: spec,
			authority:       admission.StockProviderAuthority{Controller: controllerID, PoolID: item.pool, ProviderName: "stock", ClientFingerprint: stockFP},
			execution:       admission.ExecutionImage{Controller: controllerID, Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("f", 64), Profiles: []string{"runner"}, Type: "container", Arch: "amd64"},
			observerFiles:   observerFiles,
			leaseFiles:      leaseFiles,
			laneReaderFiles: laneReaderFiles,
			ownerFiles:      ownerFiles,
		}
		h.scope = dircommission.Scope{
			BirthClientLeaf: birthFP, Controller: controllerID, Host: item.host, GroupID: groupID,
			RepositoryID: item.repo, RepositoryNumericID: item.numeric, PoolID: item.pool,
			DomainID: policy.DomainID(), PolicyDigest: policy.Digest(),
			OwnerIncarnation: tier1writer.DeterministicOperationID("epoch", item.host), OwnerScopeSHA256: tier1writer.DeterministicOperationID("owner-scope", item.host),
			NativeServerKey: nativeKey, OwnerClientLeaf: ownerFP, OwnerServerLeaf: ownerSrvFP,
			RequestKey: tier1writer.DeterministicOperationID("first-birth", item.host), HostIdentitySHA256: h.identity, OnboardingSHA256: strings.Repeat("1", 64),
		}
		if createGroup && item.pool == poolC {
			h.scope.GroupID = "99999999-9999-4999-8999-999999999999"
		}
		h.commissionURL, h.commissionSPKI = startExpansionCommissionServer(t, pki, "commission-"+item.host, h.scope, observerFP, pair, h.boot)
		invHandler, err := dirinventory.Handler(readerFP, func(context.Context) (dirinventory.Observation, error) {
			return dirinventory.Observation{Host: item.host, HostIdentitySHA256: h.identity, BootID: h.boot, Generations: []dirinventory.Generation{}, ObservedAt: time.Now().UTC()}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		invURL, invSPKI := startExpansionTLSServer(t, pki, "inventory-"+item.host, invHandler)
		h.inventoryCfg = dirinventory.ClientConfig{Endpoint: invURL, ServerSPKI: invSPKI, TLS: readerFiles, Host: item.host, HostIdentitySHA256: h.identity}
		stockCfg := stockidentity.Configuration{Endpoint: stockURL, Provider: "stock", Pool: item.pool, TLS: stockClientTLS, ManagedServerKeyPin: stockPin, ManagedControllerID: controllerID}
		obs, err := stockidentity.Observe(ctx, stockCfg)
		if err != nil {
			t.Fatal(err)
		}
		h.sourceIdentity = obs.SourceIdentity()
		hosts[item.host] = h
	}

	budget := admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	db, id := filepath.Join(dir, "active.db"), filepath.Join(dir, "active.id")
	if err := admission.InitializeSQLite(db, id, admission.Config{
		MaxObservationAge: time.Hour, Global: budget,
		Hosts: map[string]admission.Host{
			"host-a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()},
			"host-b": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()},
		},
		Pools: map[string]admission.Pool{
			poolA: {Budget: budget, Hosts: []string{"host-a"}},
			poolB: {Budget: budget, Hosts: []string{"host-b"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	rawID, err := os.ReadFile(id)
	if err != nil {
		t.Fatal(err)
	}
	lineageID := strings.TrimSuffix(string(rawID), "\n")
	store, err := admission.OpenRuntimeSQLite(db, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	var births []admission.Tier1BirthScope
	for _, host := range []string{"host-a", "host-b"} {
		h := hosts[host]
		commHandlerTrust, err := securefiles.LoadTLS(h.observerFiles)
		if err != nil {
			t.Fatal(err)
		}
		hostObs, err := dircommission.Observe(ctx, h.commissionURL, h.commissionSPKI, commHandlerTrust, h.scope)
		if err != nil {
			t.Fatal(err)
		}
		stockCfg := stockidentity.Configuration{Endpoint: stockURL, Provider: "stock", Pool: h.pool, TLS: stockClientTLS, ManagedServerKeyPin: stockPin, ManagedControllerID: controllerID}
		stockObs, err := stockidentity.Observe(ctx, stockCfg)
		if err != nil {
			t.Fatal(err)
		}
		birth, err := store.PrepareDirBirthScope(ctx, hostObs, stockObs, admission.BrokerPoolProfileRequest{
			SourceIdentity: h.sourceIdentity, SizeProfile: "small", Authority: h.authority, Execution: h.execution,
		}, h.policy, h.scope.BirthClientLeaf)
		if err != nil {
			t.Fatal(err)
		}
		births = append(births, birth)
	}
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{
		{Host: "host-a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true},
		{Host: "host-b", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{
		Repositories: []admission.BrokerRepositoryPolicy{
			{ID: repoA, Weight: 1, MaxRunners: 1, Pools: []admission.BrokerPoolPolicy{{ID: poolA, MaxRunners: 1}}},
			{ID: repoB, Weight: 1, MaxRunners: 1, Pools: []admission.BrokerPoolPolicy{{ID: poolB, MaxRunners: 1}}},
		},
		Groups: []admission.ServerGroup{{
			ID: groupID, Name: "Shared fleet", Hosts: []string{"host-a", "host-b"}, Repositories: []string{repoA, repoB}, Pools: []string{},
			Limit: admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 2},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := admission.MigrateActiveTier1SQLite(ctx, db, id); err != nil {
		t.Fatal(err)
	}
	if _, err := admission.ActivateTier1ActiveLedger(ctx, db, id, admission.Tier1ActivationSpec{
		Version: admission.Tier1ActiveActivationVersion, LineageID: lineageID, WriterAuthorityID: writerFP, ControllerID: controllerID,
		GatewayClientLeaf: gatewayFP, AllocatorClientLeaf: allocatorFP, OperatorClientLeaf: operatorFP,
		BirthScopes: births, QualificationID: strings.Repeat("9", 64),
	}); err != nil {
		t.Fatal(err)
	}

	srv, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{Database: db, IdentityFile: id, ServerTLS: writerTLS})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	stockInv, err := garmapi.NewManagedControllerInventory(stockURL, stockPin, controllerID, stockClientTLS, []string{"stock"})
	if err != nil {
		t.Fatal(err)
	}
	defer stockInv.Close()
	reconciler := &tier1writer.GuardedDirInventoryReconciler{Store: srv.Store(), Stock: stockInv, Hosts: map[string]tier1writer.GuardedDirHostInventory{}}
	for _, host := range []string{"host-a", "host-b"} {
		client, err := hosts[host].inventoryCfg.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		reconciler.Hosts[host] = client.Inventory
	}
	if err := reconciler.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	reconcileCtx, stopReconcile := context.WithCancel(ctx)
	reconcileDone := make(chan struct{})
	go func() {
		defer close(reconcileDone)
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-reconcileCtx.Done():
				return
			case <-ticker.C:
				if snap, err := srv.Store().ReadSnapshot(reconcileCtx); err == nil && !snap.Ready {
					_ = reconciler.Refresh(reconcileCtx)
				}
			}
		}
	}()
	defer func() { stopReconcile(); <-reconcileDone }()

	hC := hosts["host-c"]
	enrollDir := filepath.Join(dir, "enrollments")
	if err := os.Mkdir(enrollDir, 0700); err != nil {
		t.Fatal(err)
	}
	fenceFiles, _, _ := pki.mintFiles(t, "fence-host-c", true)
	bundle := map[string]any{
		"id":        "host-c-pool-c",
		"inventory": hC.inventoryCfg,
		"profile_recipe": map[string]any{
			"id": "host-c-pool-c", "endpoint": stockURL, "managed_server_key_pin": stockPin, "managed_controller_id": controllerID,
			"ca_file": stockClientFiles.CA, "client_certificate_file": stockClientFiles.Certificate, "client_key_file": stockClientFiles.Key,
			"request":       admission.BrokerPoolProfileRequest{SourceIdentity: hC.sourceIdentity, Authority: hC.authority, Execution: hC.execution},
			"allowed_sizes": map[string]admission.Resources{"small": {CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}},
			"first_birth": map[string]any{
				"host":   dircommission.ReaderConfig{Endpoint: hC.commissionURL, ServerSPKI: hC.commissionSPKI, TLS: hC.observerFiles, Scope: hC.scope},
				"policy": hC.policySpec,
			},
		},
		"lane_template": writerGuardedDirConfig{
			LaneTemplateOnly: true,
			Route: admission.GuardedDirRoute{
				OwnerKey: strings.Repeat("a", 64), StorageKey: strings.Repeat("b", 64), FreeFloor: 1 << 20,
				PolicyGeneration: 3, ExclusionPolicySHA256: strings.Repeat("3", 64),
				Allocation: nativeidentity.DirAllocation{Controller: controllerID, GroupID: hC.scope.GroupID, Host: "host-c", GARMPoolID: poolC, RepositoryID: repoC},
			},
			Endpoint: "https://127.0.0.1:9449", ServerSPKI: strings.Repeat("4", 64),
			LeaseTLS: hC.leaseFiles, ReaderTLS: hC.laneReaderFiles, OwnerEndpoint: "https://127.0.0.1:9450", OwnerTLS: hC.ownerFiles,
			Fence:                &writerGuardedDirFenceConfig{Endpoint: "https://127.0.0.1:9451", ServerSPKI: strings.Repeat("5", 64), TLS: fenceFiles},
			InitialCommissioning: &dircommission.ReaderConfig{Endpoint: hC.commissionURL, ServerSPKI: hC.commissionSPKI, TLS: hC.observerFiles, Scope: hC.scope},
			Provider: &writerGuardedDirProviderConfig{
				Policy: hC.policySpec, MetadataURL: stockURL + "/api/v1/metadata", GitHubURL: "https://github.example/example/repo-c",
				RepositoryNumericID: 32, AllowedWorkflowIDs: []int64{42},
			},
		},
	}
	rawBundle, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(enrollDir, "host-c.json"), rawBundle, 0600); err != nil {
		t.Fatal(err)
	}

	read, write := strings.Repeat("a", 64), strings.Repeat("b", 64)
	credDir := t.TempDir()
	readFile, writeFile := filepath.Join(credDir, "read.token"), filepath.Join(credDir, "write.token")
	if err := os.WriteFile(readFile, []byte(read), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(writeFile, []byte(write), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()

	cfg := writerServeConfig{
		Controller: controllerID,
		Garm:       writerGarmConfig{ManagedProxy: true, ProxyServerKeyPin: stockPin, Endpoint: stockURL, TLS: stockClientFiles},
		GuardedDirRollout: &tier1writer.GuardedDirRolloutPolicy{
			Mode: tier1writer.GuardedDirModeCommissionedLive, AllowedRepositoryIDs: []int64{30, 31, 32}, AllowedWorkflowIDs: []int64{40, 41, 42},
			AdmittedHosts: map[string]tier1writer.GuardedDirHostAdmission{
				"host-c": {Host: "host-c", HostMode: "dedicated_host", OnboardingConfigSHA256: strings.Repeat("1", 64), Eligible: true, Commissioned: true},
			},
		},
		FleetDashboard: &writerFleetDashboardConfig{
			Listener:      writerJobUsageDashboardConfig{Listen: address, Token: readFile, Assets: assetPath, TLS: dashFiles},
			WriteToken:    writeFile,
			EnrollmentDir: enrollDir,
		},
	}
	githubAPI := httptest.NewTLSServer(http.NotFoundHandler())
	defer githubAPI.Close()
	githubCA := filepath.Join(credDir, "github-ca.pem")
	githubToken := filepath.Join(credDir, "github.token")
	var pemBuf strings.Builder
	_ = pem.Encode(&pemBuf, &pem.Block{Type: "CERTIFICATE", Bytes: githubAPI.Certificate().Raw})
	if err := os.WriteFile(githubCA, []byte(pemBuf.String()), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(githubToken, []byte("fixture-token"), 0600); err != nil {
		t.Fatal(err)
	}
	ghCfg := demandobserver.Config{
		Enabled: true, IntervalSeconds: 60, MaxBackoffSeconds: 60, InitialFrom: time.Now().UTC().Add(-time.Hour),
		CheckpointPath: "unused", GitHubEndpoint: githubAPI.URL, GitHubAuthority: "github.example", GitHubCAFile: githubCA, GitHubTokenFile: githubToken,
	}
	// Neither the startup source nor its rollout knows the new host/repository.
	cfg.FleetDashboard.EnrollmentApprovalsFile = filepath.Join(credDir, "approvals.json")
	approval := fleetJobApproval{PoolID: poolC, Repository: demandobserver.CIHealthRepositoryPin{GarmID: repoC, GitHubID: 32}, GitHubURL: "https://github.example/example/repo-c", Rollout: *cfg.GuardedDirRollout}
	approval.Rollout.AllowedRepositoryIDs = []int64{32}
	approval.Rollout.AllowedWorkflowIDs = []int64{42}
	data, err := json.Marshal([]fleetJobApproval{approval})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.FleetDashboard.EnrollmentApprovalsFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg.GuardedDirRollout.AllowedRepositoryIDs = []int64{30, 31}
	cfg.GuardedDirRollout.AllowedWorkflowIDs = []int64{40, 41}
	cfg.GuardedDirRollout.AdmittedHosts = map[string]tier1writer.GuardedDirHostAdmission{"host-a": {Host: "host-a", HostMode: "dedicated_host", OnboardingConfigSHA256: strings.Repeat("1", 64), Eligible: true, Commissioned: true}}
	var ghInput demandobserver.CIHealthInput
	ghInput.Enabled = true
	for _, item := range []struct {
		repo, owner, name string
		id                int64
	}{{repoA, "example", "repo-a", 30}, {repoB, "example", "repo-b", 31}} {
		ghCfg.Repositories = append(ghCfg.Repositories, demandrepair.Repository{GarmID: item.repo, Host: "github.example", Owner: item.owner, Name: item.name})
		ghInput.Repositories = append(ghInput.Repositories, demandobserver.CIHealthRepositoryPin{GarmID: item.repo, GitHubID: item.id})
	}
	jobsSource, err := demandobserver.NewFleetJobSources(ghCfg, ghInput)
	if err != nil {
		t.Fatal(err)
	}
	defer jobsSource.Close()

	if assetPath == "" {
		stopReconcile()
		<-reconcileDone
		m := newFleetEnrollmentManager(srv, cfg, reconciler, jobsSource, nil)
		defer m.Close()
		if err := m.Load(ctx); err != nil {
			t.Fatal(err)
		}
		bundleFile := filepath.Join(enrollDir, "host-c.json")
		writeBundle := func(raw []byte) {
			t.Helper()
			if err := os.WriteFile(bundleFile, raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, ok := m.currentRecipe(ctx, "host-c-pool-c", repoA); ok {
			t.Fatal("accepted inventory witness for another boot")
		}
		for _, changed := range []any{nil, func() dirinventory.ClientConfig {
			c := hC.inventoryCfg
			c.HostIdentitySHA256 = strings.Repeat("a", 64)
			return c
		}(), func() dirinventory.ClientConfig { c := hC.inventoryCfg; c.Endpoint = "https://127.0.0.1:1"; return c }()} {
			if changed == nil {
				delete(bundle, "inventory")
			} else {
				bundle["inventory"] = changed
			}
			raw, err := json.Marshal(bundle)
			if err != nil {
				t.Fatal(err)
			}
			writeBundle(raw)
			if err := m.Load(ctx); err == nil {
				t.Fatal("accepted absent or changed reader")
			}
			if _, ok := m.currentRecipe(ctx, "host-c-pool-c", hC.boot); ok {
				t.Fatal("review accepted absent or changed inventory reader")
			}
		}
		bundle["inventory"] = hC.inventoryCfg
		writeBundle(rawBundle)
		if err := m.Load(ctx); err != nil {
			t.Fatal(err)
		}
		recipe, ok := m.currentRecipe(ctx, "host-c-pool-c", hC.boot)
		if !ok || jobsSource.Reader(repoC) != nil || len(jobsSource.HistoryReader().Repositories()) != 2 {
			t.Fatal("preview should not install a reader")
		}
		hostObs, err := recipe.FirstBirth.Host.Observe(ctx)
		if err != nil {
			t.Fatal(err)
		}
		stockObs, err := stockidentity.Observe(ctx, recipe.Transport)
		if err != nil {
			t.Fatal(err)
		}
		req := recipe.Request
		req.SizeProfile = "small"
		req.ExpectedResources = recipe.AllowedSizes["small"]
		birth := admission.NewProspectiveBirthScope(lineageID, hostObs, stockObs, req, req.ExpectedResources)
		in := admission.ActiveScopeEnrollment{Host: hC.host, PoolID: poolC, GroupID: groupID, RepositoryID: repoC, HostBudget: budget, PoolBudget: budget, RepositoryWeight: 1, Birth: &birth, Reason: "extend commissioned fleet"}
		review, err := srv.Store().ReviewActiveScopeEnrollment(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		in.Review = review.Review
		_, auth, err := srv.Store().LookupTier1Activation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		env := admission.Tier1WriterEnvelope{Generation: auth.Generation, OperationID: strings.Repeat("8", 64), Role: admission.Tier1RoleOperator, CallerFingerprint: operatorFP}
		if _, _, _, err := srv.Store().EnrollActiveScope(ctx, env, in, hostObs, stockObs, hC.policy); err != nil {
			t.Fatal(err)
		}
		if err := m.Load(ctx); err != nil {
			t.Fatal(err)
		}
		reader := jobsSource.Reader(repoC)
		if reader == nil || !exactJobReader(jobsSource.HistoryReader(), bundle["lane_template"].(writerGuardedDirConfig)) || m.templates[poolC].config.Provider == nil {
			t.Fatal("missing committed template or reader")
		}
		if err := os.WriteFile(cfg.FleetDashboard.EnrollmentApprovalsFile, []byte("[]"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, ok := m.currentRecipe(ctx, "host-c-pool-c", hC.boot); ok {
			t.Fatal("removed approval enabled new enrollment")
		}
		if err := m.Load(ctx); err == nil || !srv.SuspendedDirPools()[poolC] {
			t.Fatal("withdrawal left new admissions active")
		}
		if jobsSource.Reader(repoC) != reader || !reader.LifetimeActive() {
			t.Fatal("running reader lost")
		}
		if err := os.WriteFile(cfg.FleetDashboard.EnrollmentApprovalsFile, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := m.Load(ctx); err != nil || srv.SuspendedDirPools()[poolC] {
			t.Fatal("exact approval did not restore eligibility", err)
		}
		if err := os.Remove(bundleFile); err != nil {
			t.Fatal(err)
		}
		if err := m.Load(ctx); err != errStagedLaneSuspended || !srv.SuspendedDirPools()[poolC] {
			t.Fatal("missing bundle remained eligible", err)
		}
		writeBundle(rawBundle)
		if err := m.Load(ctx); err != nil || srv.SuspendedDirPools()[poolC] {
			t.Fatal("restored bundle did not recover", err)
		}
		if jobsSource.Reader(repoC) != reader {
			t.Fatal("restoration replaced original reader")
		}
		m.Close()
		jobsSource.Close()
		if err := srv.Close(); err != nil {
			t.Fatal(err)
		}
		restored, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{Database: db, IdentityFile: id, ServerTLS: writerTLS})
		if err != nil {
			t.Fatal(err)
		}
		defer restored.Close()
		jobs, err := demandobserver.NewFleetJobSources(ghCfg, ghInput)
		if err != nil {
			t.Fatal(err)
		}
		defer jobs.Close()
		next := newFleetEnrollmentManager(restored, cfg, &tier1writer.GuardedDirInventoryReconciler{Store: restored.Store(), Hosts: map[string]tier1writer.GuardedDirHostInventory{}}, jobs, nil)
		defer next.Close()
		if err := next.Load(ctx); err != nil {
			t.Fatal(err)
		}
		if !exactJobReader(jobs.HistoryReader(), bundle["lane_template"].(writerGuardedDirConfig)) || next.templates[poolC].config.Provider == nil || !exactJobReader(jobs.Reader(repoC), bundle["lane_template"].(writerGuardedDirConfig)) {
			t.Fatal("restart lost dynamic jobs or template")
		}
		return
	}
	stop, err := startWriterFleetDashboard(ctx, srv, cfg, nil, reconciler, jobsSource)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	rawCert, err := os.ReadFile(dashFiles.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(rawCert)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	manifest, err := json.Marshal(map[string]string{
		"origin": "https://" + address, "spki": base64.StdEncoding.EncodeToString(spki[:]), "ca": pki.caPath,
		"cert": operatorFiles.Certificate, "key": operatorFiles.Key, "read": read, "write": write,
		"bundle": filepath.Join(enrollDir, "host-c.json"), "pool_c": poolC, "repo_c": repoC, "group_id": hC.scope.GroupID, "original_group": groupID,
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(t.TempDir(), "expansion-browser.json")
	if err := os.WriteFile(manifestPath, manifest, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "node", "../../web/e2e/active-fleet-expansion.mjs", manifestPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("active fleet expansion browser failed: %v\n%s", err, out)
	}
	act, _, err := srv.Store().LookupTier1Activation(ctx)
	if err != nil || !act.Spec.IsPoolDetached(poolC) {
		t.Fatalf("browser did not detach third pool: %+v %v", act.Spec.Detached, err)
	}
	remaining, err := srv.Store().BrokerPolicy(ctx)
	if err != nil || len(remaining.Groups) != 1 || remaining.Groups[0].ID != groupID || len(remaining.Groups[0].Hosts) != 2 {
		t.Fatalf("unexpected groups after browser detach: %+v %v", remaining.Groups, err)
	}
	snap, err := srv.Store().ReadSnapshot(ctx)
	if err != nil || len(snap.Config.Hosts) != 2 || len(snap.Config.Pools) != 2 {
		t.Fatalf("unexpected final fleet after browser detach: %+v %v", snap.Config, err)
	}
}
