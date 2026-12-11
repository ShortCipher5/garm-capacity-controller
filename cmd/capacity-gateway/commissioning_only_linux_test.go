package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
)

func TestCommissioningGatewayStartsWithoutProviderRoutesOnly(t *testing.T) {
	c := configuration{CommissioningOnly: true, Admin: stockStageFixtureConfig()}
	c.Admin.Tier2StockStage.ManualHandoff = &garmmanagement.StockRepositoryHandoffPin{}
	if err := validateCommissioningMode(c, false, false); err != nil {
		t.Fatal(err)
	}
	if validateCommissioningMode(c, true, false) == nil || validateCommissioningMode(c, false, true) == nil {
		t.Fatal("commissioning mixed with fleet runtime")
	}
	withPool := c
	withPool.Pools = map[string]gateway.PoolPolicy{"other": {}}
	if validateCommissioningMode(withPool, false, false) == nil {
		t.Fatal("provisionable pool accepted")
	}
	c.Admin.Tier2StockStage.ManualHandoff = nil
	if validateCommissioningMode(c, false, false) == nil {
		t.Fatal("stock stage missing original native registration")
	}
}

func TestCommissioningGatewayColdStartAndReopen(t *testing.T) {
	dir := t.TempDir()
	keys := credentials(t)
	leaf, err := x509.ParseCertificate(keys.server.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	upstream := mutualServer(t, keys, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("cold gateway contacted unrelated inventory", r.URL.Path)
		http.NotFound(w, r)
	}))
	tokenFile := func(name, value string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	read := strings.Repeat("a", 64)
	budget := admission.Resources{CPU: 1000, RAM: 1024, Disk: 2048, Runners: 1}
	cfg := configuration{CommissioningOnly: true, Controller: "fixture", Database: filepath.Join(dir, "ledger.db"), ServerTLS: keys.serverFiles,
		InitialPolicy: admission.Config{Global: budget, Hosts: map[string]admission.Host{}, Pools: map[string]admission.Pool{}, MaxObservationAge: time.Minute},
		Garm:          garmConfiguration{Endpoint: upstream.URL, Providers: []string{"capacity"}, TokenFile: tokenFile("inventory", "fixture-inventory"), TLS: keys.otherFiles},
		Admin: &adminConfiguration{TLS: keys.serverFiles, TokenFile: tokenFile("reader", read), ManagementTokenFile: tokenFile("manager", strings.Repeat("b", 64)), EnableExperimentalManagement: true, EnableExperimentalOnboardingProbes: true,
			IncusOnboarding: &onboardingConfiguration{GuidedEnrollment: true, Targets: map[string]onboardingProfileConfiguration{"first-site": {Endpoint: upstream.URL, Project: "runners", StoragePool: "fixture-pool", ServerKeySHA256: fmt.Sprintf("%x", sha256.Sum256(leaf.RawSubjectPublicKeyInfo)), TLS: keys.otherFiles}}}},
	}
	initializeRuntimeFixture(t, &cfg)
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: keys.root, Certificates: []tls.Certificate{keys.provider}, MinVersion: tls.VersionTLS13}}}
	defer client.CloseIdleConnections()
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	for run := 0; run < 2; run++ {
		provider, admin := listen(), listen()
		cfg.Listen, cfg.Admin.Listen = provider.Addr().String(), admin.Addr().String()
		if err := checkStaticConfig(cfg, false); err != nil {
			t.Fatal("cold preflight", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- serveOnListeners(ctx, cfg, false, false, provider, admin) }()
		url := "https://" + cfg.Admin.Listen + "/admin/api/v1/overview"
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+read)
		var view adminview.Overview
		for {
			res, err := client.Do(req)
			if err == nil {
				decode := json.NewDecoder(res.Body).Decode(&view)
				res.Body.Close()
				if res.StatusCode != http.StatusOK || decode != nil {
					t.Fatalf("read cold overview %d %v", res.StatusCode, decode)
				}
				break
			}
			select {
			case err := <-done:
				t.Fatalf("cold gateway startup: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(10 * time.Millisecond):
			}
		}
		if view.Provisioning || view.Ready || !view.ManagementEnabled || len(view.Pools) != 0 || len(view.Hosts) != run || (run == 1 && (view.Hosts[0].ID != "first-host" || view.Hosts[0].Mode != "disabled")) {
			t.Fatalf("run %d unexpected commissioning overview %+v", run, view)
		}
		res, err := client.Post("https://"+cfg.Listen+"/v1/list", "application/json", strings.NewReader(`{"pool_id":"unregistered"}`))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Fatal("provider command served", res.StatusCode)
		}
		cancel()
		if err = <-done; err != nil {
			t.Fatal(err)
		}
		if run == 0 {
			store, err := admission.OpenRuntimeSQLite(cfg.Database, cfg.IdentityFile)
			if err != nil {
				t.Fatal(err)
			}
			err = store.EnrollHost(t.Context(), "first-host", budget, "disabled")
			store.Close()
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}
