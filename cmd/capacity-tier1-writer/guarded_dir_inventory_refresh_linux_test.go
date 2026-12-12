//go:build linux

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type inventoryActivationFixture struct {
	spec admission.Tier1ActivationSpec
}

func (f *inventoryActivationFixture) LookupTier1Activation(context.Context) (admission.Tier1ActivationRecord, admission.Tier1WriterAuthorityState, error) {
	return admission.Tier1ActivationRecord{Spec: f.spec}, admission.Tier1WriterAuthorityState{}, nil
}

func TestGuardedStockProviderRefreshKeepsSourceIdentity(t *testing.T) {
	const controller = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const poolA = "11111111-1111-4111-8111-111111111111"
	const poolB = "22222222-2222-4222-8222-222222222222"
	const repo = "33333333-3333-4333-8333-333333333333"
	pki := newCLITestPKI(t)
	client, _, _ := pki.mintFiles(t, "refresh-reader", true)
	var changed atomic.Bool
	endpoint, pin := startExpansionTLSServer(t, pki, "refresh-stock", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source := strings.Repeat("1", 64)
		if changed.Load() {
			source = strings.Repeat("2", 64)
		}
		w.Header().Set(managedsource.SourceHeader, source)
		w.Header().Set(managedsource.ControllerHeader, controller)
		if r.URL.Path == "/api/v1/instances" {
			_ = json.NewEncoder(w).Encode([]map[string]string{
				{"pool_id": poolA, "provider_name": "first", "name": "original", "status": "running"},
				{"pool_id": poolB, "provider_name": "second", "name": "added", "status": "running"},
			})
			return
		}
		pool := strings.TrimPrefix(r.URL.Path, "/api/v1/pools/")
		provider := map[string]string{poolA: "first", poolB: "second"}[pool]
		if provider == "" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": pool, "repo_id": repo, "provider_name": provider, "generation": 1, "enabled": true,
			"max_runners": 2, "min_idle_runners": 0, "flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
			"tags": []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}},
		})
	}))
	act := &inventoryActivationFixture{spec: admission.Tier1ActivationSpec{ControllerID: controller, Scopes: []admission.Tier1ScopePin{
		{PoolID: poolA, RepositoryID: repo, Authority: admission.StockProviderAuthority{Controller: controller, PoolID: poolA, ProviderName: "first"}},
	}}}
	source := guardedDirStockSource{store: act, controller: controller, cfg: writerGarmConfig{ManagedProxy: true, Endpoint: endpoint, ProxyServerKeyPin: pin, TLS: client}}
	open := func() tier1writer.GuardedDirStockInventory {
		t.Helper()
		reader, err := source.open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return reader
	}
	check := func(reader tier1writer.GuardedDirStockInventory, count int) {
		t.Helper()
		rows, err := reader.Instances(t.Context())
		if err != nil || len(rows) != count || rows[0].PoolID != poolA || count == 2 && rows[1].PoolID != poolB {
			t.Fatalf("want %d providers, got %+v, %v", count, rows, err)
		}
	}
	initial := open()
	check(initial, 1)
	before := open()
	act.spec.BirthScopes = []admission.Tier1BirthScope{{
		Scope: dircommission.Scope{PoolID: poolB, RepositoryID: repo}, SourceIdentity: initial.InventoryIdentity(),
		Authority: admission.StockProviderAuthority{Controller: controller, PoolID: poolB, ProviderName: "second"},
	}}
	expanded := open()
	check(before, 1)
	check(expanded, 2)
	act.spec.BirthScopes = nil
	check(open(), 1)

	changed.Store(true)
	if _, err := open().Instances(t.Context()); err == nil {
		t.Fatal("provider refresh accepted a replacement stock source")
	}
	changed.Store(false)
	if _, err := open().Instances(t.Context()); err == nil {
		t.Fatal("provider refresh cleared source revocation")
	}
}
