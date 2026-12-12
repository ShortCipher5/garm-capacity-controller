//go:build linux

package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestActiveFleetProtectedGatewayRefresh(t *testing.T) {
	const controller = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const poolA = "11111111-1111-4111-8111-111111111111"
	const poolB = "22222222-2222-4222-8222-222222222222"
	const repoA = "33333333-3333-4333-8333-333333333333"
	const repoB = "44444444-4444-4444-8444-444444444444"
	pki := newActiveGWTestPKI(t)
	_, client, _ := pki.mint(t, "client", true)
	_, server, _ := pki.mint(t, "server", false)
	var swapped atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(managedsource.SourceHeader, strings.Repeat("1", 64))
		w.Header().Set(managedsource.ControllerHeader, controller)
		switch r.URL.Path {
		case "/api/v1/pools":
			owner := repoB
			if swapped.Load() {
				owner = repoA
			}
			_ = json.NewEncoder(w).Encode([]any{map[string]any{
				"id": poolB, "repo_id": owner, "provider_name": "second", "generation": 1, "enabled": true,
				"max_runners": 1, "min_idle_runners": 0, "tags": []map[string]string{{"name": "self-hosted"}},
				"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
			}})
		case "/api/v1/jobs", "/api/v1/instances":
			_ = json.NewEncoder(w).Encode([]any{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.TLS = &tls.Config{Certificates: server.Certificates, ClientCAs: pki.roots.Clone(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	pin := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	path := filepath.Join(t.TempDir(), "lanes.json")
	base := gatewayrpc.StockScope{Controller: controller, PoolID: poolA, ProviderName: "first", ClientFingerprint: strings.Repeat("a", 64)}
	second := gatewayrpc.StockScope{Controller: controller, PoolID: poolB, ProviderName: "second", ClientFingerprint: strings.Repeat("b", 64)}
	cfg := configuration{Controller: controller, Garm: garmConfiguration{Providers: []string{"first"}}, StockProviderScopes: []gatewayrpc.StockScope{base}, ActiveTier1Writer: &activeTier1WriterConfiguration{GuardedDirLanePools: []string{poolA}, AdditionalLanesFile: path}, AllocatorLoop: &allocatorLoopConfiguration{RepositoryIDs: []string{repoA}}}
	source, err := garmapi.NewManagedDemand(srv.URL, hex.EncodeToString(pin[:]), controller, client, cfg.Garm.Providers, cfg.AllocatorLoop.RepositoryIDs)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	f := gatewayFleet{cfg, []string{strings.Repeat("c", 64)}, &tier1writer.Client{}, &tier1writer.Client{}, source}
	write := func(scopes ...gatewayrpc.StockScope) {
		rows := []any{}
		for _, s := range scopes {
			rows = append(rows, map[string]any{"scope": s, "repository_id": repoB})
		}
		body, _ := json.Marshal(map[string]any{"lanes": rows})
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	initial, err := f.load()
	if err != nil {
		t.Fatal(err)
	}
	write(second)
	view, issue, guard, err := f.resolve()
	if err != nil {
		t.Fatal(err)
	}
	if guard(poolB) != nil || guard("other") == nil {
		t.Fatal("preparation route not pinned")
	}
	obs, err := view.Observe(t.Context())
	if err != nil || len(obs.Pools) != 1 || obs.Pools[0].ID != poolB || source.SourceIdentity() == "" || source.SourceIdentity() != view.SourceIdentity() {
		t.Fatalf("expanded scope: %+v %v", obs, err)
	}
	prior, err := initial.reader.Observe(t.Context())
	if err != nil || len(prior.Pools) != 0 {
		t.Fatalf("startup filter mutated: %+v %v", prior, err)
	}
	swapped.Store(true)
	if _, err = view.Observe(t.Context()); err == nil {
		t.Fatal("repository substitution accepted")
	}
	write()
	if !errors.Is(guard(poolB), tier1writer.ErrFenced) {
		t.Fatal("stale preparation allowed")
	}
	if _, err = issue(t.Context(), 1, admission.BrokerGrantBatch{}); !errors.Is(err, tier1writer.ErrFenced) {
		t.Fatal("stale grant dispatcher", err)
	}
	for _, change := range []func(*gatewayrpc.StockScope){
		func(s *gatewayrpc.StockScope) { s.PoolID = poolA },
		func(s *gatewayrpc.StockScope) { s.ClientFingerprint = base.ClientFingerprint },
		func(s *gatewayrpc.StockScope) { s.ClientFingerprint = f.reserved[0] },
		func(s *gatewayrpc.StockScope) { s.Controller = repoB },
	} {
		row := second
		change(&row)
		write(row)
		if _, err = f.load(); err == nil {
			t.Fatal("invalid scope accepted")
		}
	}
	write(second, second)
	if _, err = f.load(); err == nil {
		t.Fatal("duplicate accepted")
	}
	write(second)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = f.load(); err == nil {
		t.Fatal("public file accepted")
	}
}
