package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmprotocol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	common "github.com/cloudbase/garm-provider-common/params"
)

type testCredentials struct {
	root          *x509.CertPool
	server        tls.Certificate
	provider      tls.Certificate
	other         tls.Certificate
	serverFiles   securefiles.TLSFiles
	providerFiles securefiles.TLSFiles
	otherFiles    securefiles.TLSFiles
}

func incusIdentityRoot(keys testCredentials, name string) map[string]any {
	hash := sha256.Sum256(keys.server.Certificate[0])
	return map[string]any{"api_version": "1.0", "auth": "trusted", "api_extensions": []string{"instance_create_start"}, "environment": map[string]any{"server_clustered": false, "server_name": name, "server_version": "6.0.4", "certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: keys.server.Certificate[0]})), "certificate_fingerprint": fmt.Sprintf("%x", hash)}}
}

func credentials(t *testing.T) testCredentials {
	return credentialsWithServerDNS(t, "")
}

func credentialsWithServerDNS(t *testing.T, serverDNS string) testCredentials {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "disposable-lifecycle-ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	caPath := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	pair := func(serial int64, client bool) (tls.Certificate, securefiles.TLSFiles) {
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "disposable-leaf"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if client {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		} else if serverDNS != "" {
			leaf.DNSNames = []string{serverDNS}
			leaf.IPAddresses = nil
		}
		encoded, err := x509.CreateCertificate(rand.Reader, leaf, parsed, &private.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		privateDER, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		name := big.NewInt(serial).String()
		certPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: encoded}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
		files := securefiles.TLSFiles{CA: caPath, Certificate: write(name+".pem", certPEM), Key: write(name+".key", keyPEM)}
		return tls.Certificate{Certificate: [][]byte{encoded, der}, PrivateKey: private}, files
	}
	server, serverFiles := pair(2, false)
	provider, providerFiles := pair(3, true)
	other, otherFiles := pair(4, true)
	return testCredentials{roots, server, provider, other, serverFiles, providerFiles, otherFiles}
}
func mutualServer(t *testing.T, keys testCredentials, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{keys.server}, ClientCAs: keys.root, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}
func syncJSON(w http.ResponseWriter, metadata any) {
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "sync", "status_code": 200, "metadata": metadata})
}

func TestServiceActualTLSStartupReconcileReadOnlyAndShutdown(t *testing.T) {
	for _, scenario := range []struct {
		name                                     string
		provision, remoteDisk, workflowResources bool
	}{
		{"default-read-only", false, false, false},
		{"explicit-local-fixture-opt-in", true, false, false},
		{"read-only-reviewed-remote-disk-opt-in", false, true, false},
		{"read-only-reviewed-workflow-resource-startup", false, false, true},
		{"installed-signed-workflow-resource-startup", false, false, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			signedOwner := scenario.name == "installed-signed-workflow-resource-startup"
			if signedOwner {
				if os.Getenv("GCC_WORKFLOW_SOURCE_UID_TEST") != "1" {
					t.Skip("two disposable non-gateway UIDs required; separate hosted qualification")
				}
				if os.Geteuid() != 0 {
					t.Fatal("requested source UID qualification requires disposable root test driver")
				}
			}
			provision := scenario.provision
			readOnlyStop := !provision && !scenario.remoteDisk && !scenario.workflowResources
			const heldRunner = "runner-held-for-stop"
			keys := credentials(t)
			var garmFailure atomic.Bool
			var creates atomic.Int32
			var failedReads atomic.Int32
			var diskCalls *atomic.Int32
			var diskConfig *remoteRunnerDiskConfiguration
			if scenario.remoteDisk {
				garmFailure.Store(true)
				d, _, calls := remoteRunnerDiskConfigurationFixtureHandler(t, func(w http.ResponseWriter, r *http.Request) {
					if garmFailure.Load() {
						t.Error("remote disk read began before a successful reconciliation")
					}
					serveRemoteRunnerDiskFixture(t, diskConfig.Routes[0], w, r)
				})
				d.Routes[0].HostID = "a"
				diskCalls, diskConfig = calls, &d
			}
			incus := mutualServer(t, keys, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("project") != "runners" {
					t.Error("wrong physical scope")
				}
				if r.Method != "GET" {
					creates.Add(1)
					w.WriteHeader(503)
					return
				}
				switch r.URL.Path {
				case "/1.0":
					syncJSON(w, incusIdentityRoot(keys, "lifecycle-incus"))
				case "/1.0/instances":
					syncJSON(w, []any{})
				case "/1.0/operations":
					syncJSON(w, map[string]any{})
				default:
					http.NotFound(w, r)
				}
			}))
			garm := mutualServer(t, keys, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || (r.URL.Path != "/api/v1/instances" && r.URL.Path != "/api/v1/pools/pool-a") || r.Header.Get("Authorization") != "Bearer disposable-lifecycle-token" {
					t.Error("wrong Garm route/auth")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if garmFailure.Load() {
					failedReads.Add(1)
					w.WriteHeader(503)
					_, _ = w.Write([]byte("private-fault-must-not-log"))
					return
				}
				if r.URL.Path == "/api/v1/pools/pool-a" {
					_ = json.NewEncoder(w).Encode(sourcePoolMetadataFixture("pool-a"))
					return
				}
				if readOnlyStop {
					// Import one synthetic existing charge via the existing
					// read path, with no admission or physical create.
					_ = json.NewEncoder(w).Encode([]map[string]any{{
						"name": heldRunner, "provider_id": heldRunner, "provider_name": "capacity",
						"pool_id": "pool-a", "status": "pending_create",
					}})
					return
				}
				_, _ = w.Write([]byte(`[]`))
			}))
			directory := t.TempDir()
			token := filepath.Join(directory, "garm.token")
			if err := os.WriteFile(token, []byte("disposable-lifecycle-token"), 0600); err != nil {
				t.Fatal(err)
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := listener.Addr().String()
			hash := sha256.Sum256(keys.provider.Certificate[0])
			budget := admission.Resources{CPU: 2000, RAM: 4096, Runners: 2}
			config := configuration{Listen: address, Controller: "controller-test", Database: filepath.Join(directory, "ledger.db"), InitialPolicy: admission.Config{Global: budget, Hosts: map[string]admission.Host{"a": {Budget: budget, Mode: "enabled", ObservedAt: time.Now()}}, Pools: map[string]admission.Pool{"pool-a": {Budget: budget, Hosts: []string{"a"}}}, MaxObservationAge: 3 * time.Second}, Pools: map[string]gateway.PoolPolicy{"pool-a": {Host: "a", CPU: 1000, RAM: 1024, Flavor: "small", Image: "linux", Fingerprint: strings.Repeat("a", 64), Profiles: []string{"base"}, Type: "container", Arch: common.Amd64}}, Hosts: map[string]hostConfiguration{"a": {Endpoint: incus.URL, Project: "runners", TLS: keys.otherFiles}}, Garm: garmConfiguration{Endpoint: garm.URL, TokenFile: token, TLS: keys.otherFiles, Providers: []string{"capacity"}}, ServerTLS: keys.serverFiles, ProviderFingerprints: []string{hex.EncodeToString(hash[:])}}

			if provision {
				sourceHash := sha256.Sum256(keys.other.Certificate[0])
				sourceFingerprint := hex.EncodeToString(sourceHash[:])
				generation := uint64(0)
				jit := true
				config.SourceFingerprints = []string{sourceFingerprint}
				config.BootstrapMode = "gateway-owned-default-cloudinit/v1"
				config.PreparationPools = map[string]gateway.PreparationPoolPolicy{"pool-a": {ProviderName: "capacity", EntityType: "repository", EntityID: "22222222-2222-4222-8222-222222222222", ForgeEndpointName: "github-fixture", Generation: &generation, JITEnabled: &jit, SourceFingerprints: []string{sourceFingerprint}}}
			}

			adminListener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			adminAddress := adminListener.Addr().String()
			adminToken := strings.Repeat("c", 64)
			adminTokenPath := filepath.Join(directory, "admin.token")
			if err := os.WriteFile(adminTokenPath, []byte(adminToken), 0600); err != nil {
				t.Fatal(err)
			}
			assets := filepath.Join(directory, "ui")
			if err := os.Mkdir(assets, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(assets, "index.html"), []byte("<!doctype html><title>Read-only app shell</title>"), 0600); err != nil {
				t.Fatal(err)
			}
			config.Admin = &adminConfiguration{Listen: adminAddress, TLS: keys.serverFiles, TokenFile: adminTokenPath, Assets: assets}
			config.RemoteRunnerDisk = diskConfig
			var startup gatewayStartupSources
			ownerSeen := make(chan cihealthsource.HistoryExpectation, 1)
			if scenario.workflowResources {
				f := newCIHistoryFixtureForRepo(t, "66666666-6666-4666-8666-666666666666")
				f.mode.Store(11)
				config.CIHealth, config.DemandObserverConfigFile = reviewedWorkflowSourceFixture(t, f, directory)
				if signedOwner {
					config.CIHealth.WorkflowEvidence = enrolledFixtureSources(t, f)
				} else {
					startup.workflowResources = fixtureResourceReader(func(ctx context.Context, _ time.Time, targets []cihealthsource.HistoryExpectation) (context.Context, cihealth.WorkflowResourceSelection, error) {
						if len(targets) != 1 {
							t.Error("serving source received an unreviewed workflow")
						} else {
							select {
							case ownerSeen <- targets[0]:
							default:
							}
						}
						// The real service can call this owner, but the fixture
						// offers no usage. The route must not substitute defaults.
						return nil, cihealth.WorkflowResourceSelection{}, errCIHealthConfiguration
					})
				}
			}
			// Exercise the real private JSON configuration path, not only typed setup.
			rawConfig, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(directory, "gateway.local.json")
			if err := os.WriteFile(configPath, rawConfig, 0600); err != nil {
				t.Fatal(err)
			}
			privateConfig, err := securefiles.Read(configPath, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			var decoded configuration
			if err := gatewayrpc.Decode(bytes.NewReader(privateConfig), &decoded); err != nil {
				t.Fatalf("canonical full gateway configuration rejected: %v", err)
			}
			config = decoded
			config.EnableRemoteRunnerDisk = scenario.remoteDisk
			config.EnableCIHealth = scenario.workflowResources
			config.EnableCIHealthHistory = scenario.workflowResources
			config.EnableCIWorkflowResources = scenario.workflowResources
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			initializeRuntimeFixture(t, &config)
			go func() {
				if startup.workflowResources == nil {
					done <- serveOnListeners(ctx, config, provision, false, listener, adminListener)
				} else {
					done <- serveOnListenersWithStartupSources(ctx, config, provision, false, listener, adminListener, startup)
				}
			}()
			defer cancel()
			clientTLS := &tls.Config{RootCAs: keys.root, Certificates: []tls.Certificate{keys.provider}, MinVersion: tls.VersionTLS13}
			client, err := gatewayrpc.NewClient("https://"+address, clientTLS)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			deadline := time.Now().Add(5 * time.Second)
			for {
				check, stop := context.WithTimeout(context.Background(), 200*time.Millisecond)
				_, err = client.List(check, "pool-a")
				stop()
				if err == nil {
					break
				}
				if time.Now().After(deadline) {
					cancel()
					t.Fatalf("actual service startup failed %v", err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			adminClient := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: keys.root, MinVersion: tls.VersionTLS13}}}
			defer adminClient.CloseIdleConnections()
			if signedOwner {
				awaitSignedDashboard(t, adminClient, adminAddress, adminToken)
			} else if scenario.workflowResources {
				select {
				case target := <-ownerSeen:
					if target.Scope.WorkflowID != 622 || target.Scope.RepositoryID != 621 || target.Cursor.Revision != 1 {
						t.Fatal("source didn't receive the exact committed workflow generation", target)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("real serving path never reached the supplied owner after a positive cycle")
				}
				request, err := http.NewRequest("GET", "https://"+adminAddress+"/admin/api/v1/ci-health/sizing", nil)
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Authorization", "Bearer "+adminToken)
				response, err := adminClient.Do(request)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := io.ReadAll(response.Body)
				response.Body.Close()
				if err != nil || response.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"state":"unavailable"`) ||
					strings.Contains(string(raw), "cpu_average") || strings.Contains(string(raw), "no_qualified_workflow_resource_source") {
					t.Fatal("attached source without records did not fail closed", response.StatusCode, string(raw), err)
				}
			}
			if scenario.remoteDisk {
				getDisk := func() bool {
					request, _ := http.NewRequest("GET", "https://"+adminAddress+"/admin/api/v1/overview", nil)
					request.Header.Set("Authorization", "Bearer "+adminToken)
					response, err := adminClient.Do(request)
					if err != nil {
						t.Fatal(err)
					}
					defer response.Body.Close()
					var view adminview.Overview
					if response.StatusCode != 200 || json.NewDecoder(response.Body).Decode(&view) != nil {
						t.Fatal("invalid authenticated overview")
					}
					for _, host := range view.Hosts {
						for _, disk := range host.RunnerDiskHealth {
							if host.ID != "a" || disk.StoragePool != "fixture-pool" || disk.State != "current" ||
								disk.TotalBytes != "8192" || disk.AvailableBytes != "0" || disk.TotalInodes != "15" || disk.AvailableInodes != "0" {
								t.Fatalf("unexpected reviewed disk scope or counts: %+v", disk)
							}
							return true
						}
					}
					return false
				}
				deadline := time.Now().Add(5 * time.Second)
				for failedReads.Load() < 2 && time.Now().Before(deadline) {
					time.Sleep(20 * time.Millisecond)
				}
				if failedReads.Load() < 2 || diskCalls.Load() != 0 || getDisk() {
					t.Fatal("a failed reconciliation started or published disk telemetry")
				}
				garmFailure.Store(false)
				deadline = time.Now().Add(5 * time.Second)
				for !getDisk() {
					if time.Now().After(deadline) {
						t.Fatal("reviewed read did not reach the existing Servers overview")
					}
					time.Sleep(20 * time.Millisecond)
				}
				if diskCalls.Load() != 1 {
					t.Fatal("unexpected immediate read retry")
				}
			}
			for _, authorized := range []bool{false, true} {
				request, _ := http.NewRequest("GET", "https://"+adminAddress+"/admin/api/v1/overview", nil)
				if authorized {
					request.Header.Set("Authorization", "Bearer "+adminToken)
				}
				response, err := adminClient.Do(request)
				if err != nil {
					t.Fatal(err)
				}
				if !authorized {
					response.Body.Close()
					if response.StatusCode != 401 {
						t.Fatal("admin view lacked independent bearer authentication")
					}
					continue
				}
				var view adminview.Overview
				err = json.NewDecoder(response.Body).Decode(&view)
				response.Body.Close()
				if response.StatusCode != 200 || err != nil || view.Provisioning != provision || view.Mode != "experimental-ledger" {
					t.Fatalf("actual admin view %+v %v status%d", view, err, response.StatusCode)
				}
			}
			mutation, _ := http.NewRequest("POST", "https://"+adminAddress+"/v1/create", strings.NewReader(`{}`))
			mutation.Header.Set("Authorization", "Bearer "+adminToken)
			response, err := adminClient.Do(mutation)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode < 400 {
				t.Fatal("read-only admin token reached create route")
			}
			request := garmprotocol.Request{Protocol: garmprotocol.Version, Name: "runner-1", PoolID: "pool-a"}
			exit, _, err := client.Admit(context.Background(), request)
			if provision {
				if err != nil || exit != 0 {
					t.Fatalf("explicit opt-in admission %d %v", exit, err)
				}
			} else if err == nil {
				t.Fatal("default server permitted reserve")
			}
			// A different CA-trusted leaf is not authorized as the Garm provider client.
			other, err := gatewayrpc.NewClient("https://"+address, &tls.Config{RootCAs: keys.root, Certificates: []tls.Certificate{keys.other}, MinVersion: tls.VersionTLS13})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := other.List(context.Background(), "pool-a"); err == nil {
				t.Fatal("unlisted trusted leaf accepted")
			}
			other.Close()
			// A trusted server CA alone does not authenticate the client at all.
			noCertificate := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: keys.root, MinVersion: tls.VersionTLS13}}}
			if response, err := noCertificate.Get("https://" + address + "/v1/list"); err == nil {
				response.Body.Close()
				t.Fatal("client certificate not required")
			}
			noCertificate.CloseIdleConnections()
			if provision {
				garmFailure.Store(true)
				state, err := admission.OpenSQLite(config.Database, admission.Config{})
				if err != nil {
					t.Fatal(err)
				}
				deadline = time.Now().Add(5 * time.Second)
				for {
					snapshot, err := state.Snapshot(context.Background())
					if err != nil {
						t.Fatal(err)
					}
					if !snapshot.Ready && snapshot.Epoch > 1 {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("failed authoritative reconciliation left readiness open")
					}
					time.Sleep(20 * time.Millisecond)
				}
				state.Close()
				request.Name = "runner-2"
				exit, _, err = client.Admit(context.Background(), request)
				if err != nil || exit != 75 {
					t.Fatalf("failed inventory did not defer %d %v", exit, err)
				}
			}
			if creates.Load() != 0 {
				t.Fatal("admission/read paths dispatched a physical create")
			}
			readCharge := func() admission.InventoryResource {
				t.Helper()
				state, err := admission.OpenRuntimeSQLite(config.Database, config.IdentityFile)
				if err != nil {
					t.Fatal(err)
				}
				defer state.Close()
				snapshot, err := state.ReadSnapshot(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if len(snapshot.Inventory) != 1 || len(snapshot.Reservations) != 0 {
					t.Fatalf("unexpected synthetic stop accounting: inventory=%+v reservations=%+v", snapshot.Inventory, snapshot.Reservations)
				}
				resource := snapshot.Inventory[0]
				want := admission.Resources{CPU: 1000, RAM: 1024, Runners: 1}
				if resource.ID != heldRunner || resource.Host != "a" || resource.Pool != "pool-a" || resource.Resources != want ||
					snapshot.Allocated.Global != want || snapshot.Allocated.Hosts["a"] != want || snapshot.Allocated.Pools["pool-a"] != want {
					t.Fatalf("synthetic held charge missing: inventory=%+v charged=%+v", resource, snapshot.Allocated)
				}
				return resource
			}
			var beforeStop admission.InventoryResource
			if readOnlyStop {
				beforeStop = readCharge()
				// A verified TLS connection that has not finished its first HTTP header is
				// StateNew. net/http deliberately grants it a >5s quiescence window during
				// graceful Shutdown; do not impose a shorter test deadline than the server.
				pending, err := tls.Dial("tcp", address, clientTLS)
				if err != nil {
					t.Fatal(err)
				}
				defer pending.Close()
				if _, err := pending.Write([]byte("POST /v1/list HTTP/1.1\r\nHost: localhost\r\n")); err != nil {
					t.Fatal(err)
				}
			}
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("shutdown %v", err)
				}
			// Both listeners each have a configured 15s graceful window. This
			// bound includes those windows and scheduling margin, not an infinite wait.
			case <-time.After(35 * time.Second):
				t.Fatal("service did not stop")
			}
			adminConnection, adminErr := net.DialTimeout("tcp", adminAddress, 100*time.Millisecond)
			if adminErr == nil {
				adminConnection.Close()
				t.Fatal("admin listener remained open after shutdown")
			}
			connection, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
			if err == nil {
				connection.Close()
				t.Fatal("listener remained open after shutdown")
			}
			if creates.Load() != 0 {
				t.Fatal("gateway shutdown sent a mutating Incus request")
			}
			if readOnlyStop {
				if afterStop := readCharge(); afterStop != beforeStop {
					t.Fatalf("gateway shutdown changed the retained resource: before=%+v after=%+v", beforeStop, afterStop)
				}
			}
		})
	}
}

// An actual Garm response shape, not a caller-supplied source eligibility flag.
func sourcePoolMetadataFixture(id string) map[string]any {
	return map[string]any{"id": id, "provider_name": "capacity", "generation": 0, "repo_id": "22222222-2222-4222-8222-222222222222", "endpoint": map[string]any{"name": "github-fixture"}, "image": "linux", "flavor": "small", "os_type": "linux", "os_arch": "amd64", "enable_shell": false, "enabled": true}
}
