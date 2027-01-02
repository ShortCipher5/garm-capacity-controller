package stockidentity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"net/http"
	"strings"
	"testing"
)

func TestDormantExplicitStockProjection(t *testing.T) {
	base := `{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","repo_id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","provider_name":"stock","flavor":"small","image":"stock","os_type":"linux","os_arch":"amd64",%s}`
	fields := `"enabled":false,"max_runners":1,"min_idle_runners":0`
	raw := func(s string) []byte { return []byte(strings.Replace(base, "%s", s, 1)) }
	if !disabledOneSlot(raw(fields)) {
		t.Fatal("valid explicit read refused")
	}
	for _, bad := range []string{
		`"max_runners":1,"min_idle_runners":0`, `"enabled":false,"min_idle_runners":0`, `"enabled":false,"max_runners":1`,
		`"enabled":null,"max_runners":1,"min_idle_runners":0`, `"enabled":true,"max_runners":1,"min_idle_runners":0`,
		`"enabled":false,"max_runners":2,"min_idle_runners":0`, `"enabled":false,"max_runners":1,"min_idle_runners":1`,
		`"enabled":false,"max_runners":1.0,"min_idle_runners":0`, fields + `,"Enabled":true`, fields + `,"enabled":false`,
	} {
		if disabledOneSlot(raw(bad)) {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := NormalizeDormantStock022(raw(`"max_runners":1`)); err != nil {
		t.Fatal("real stock omitempty shape refused", err)
	}
	for _, bad := range []string{`"enabled":true,"max_runners":1`, `"min_idle_runners":1,"max_runners":1`,
		`"enabled":null,"max_runners":1`, `"min_idle_runners":null,"max_runners":1`, `"max_runners":2`, `"enabled":false`} {
		if _, err := NormalizeDormantStock022(raw(bad)); err == nil {
			t.Errorf("unsafe stock state accepted %s", bad)
		}
	}
}

func TestDormantRecoveryRequiresPinnedGenerationAndNonce(t *testing.T) {
	mux := http.NewServeMux()
	srv, tls, _ := testsupport.NativeTLS(t, mux)
	generation := strings.Repeat("a", 64)
	controller := "11111111-1111-4111-8111-111111111119"
	provider := "stock"
	source := strings.Repeat("c", 64)
	wire := managedsource.DormantStock022{ExecutableSHA256: strings.Repeat("b", 64)}
	for i := 1; i <= 2; i++ {
		pool := fmt.Sprintf("%08d-1111-4111-8111-111111111111", i)
		repo := fmt.Sprintf("%08d-1111-4111-8111-111111111111", i+10)
		wire.Scope.Pools = append(wire.Scope.Pools, pool)
		wire.Scope.Repositories = append(wire.Scope.Repositories, repo)
		raw := []byte(fmt.Sprintf(`{"id":%q,"repo_id":%q,"provider_name":%q,"flavor":"small","image":"stock","os_type":"linux","os_arch":"amd64","enabled":false,"max_runners":1,"min_idle_runners":0}`, pool, repo, provider))
		n, e := NormalizeDormantStock022(raw)
		if e != nil {
			t.Fatal(e)
		}
		wire.Pools = append(wire.Pools, n)
	}
	wire.Scope.Providers = []string{provider}
	mode := "good"
	mux.HandleFunc(managedsource.DormantInventoryPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(managedsource.SourceHeader, source)
		w.Header().Set(managedsource.ControllerHeader, controller)
		if mode != "missing" {
			nonce := r.Header.Get(managedsource.DormantRecoveryNonceHeader)
			gen := r.Header.Get(managedsource.DormantGenerationHeader)
			if mode == "replayed" {
				nonce = strings.Repeat("d", 64)
			}
			if mode == "wrong generation" {
				gen = strings.Repeat("e", 64)
			}
			w.Header().Set(managedsource.DormantRecoveryNonceHeader, nonce)
			w.Header().Set(managedsource.DormantGenerationHeader, gen)
		}
		_ = json.NewEncoder(w).Encode(wire)
	})
	c := Configuration{Endpoint: srv.URL, ManagedServerKeyPin: fmt.Sprintf("%x", sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)), ManagedControllerID: controller, Provider: provider, Pool: wire.Scope.Pools[0], TLS: tls}
	one, e := ObserveEmptyManagedInventoryRecovery(context.Background(), c, generation)
	if e != nil || one.RecoveryGeneration() != generation || one.RecoveryNonce() == "" {
		t.Fatal("valid exact generation", e)
	}
	two, e := ObserveEmptyManagedInventoryRecovery(context.Background(), c, generation)
	if e != nil || one.RecoveryNonce() == two.RecoveryNonce() {
		t.Fatal("reused nonce", e)
	}
	for _, bad := range []string{"missing", "replayed", "wrong generation"} {
		mode = bad
		if _, e := ObserveEmptyManagedInventoryRecovery(context.Background(), c, generation); e == nil {
			t.Fatal("wrong generation evidence accepted", bad)
		}
	}
	mode = "missing"
	if _, e := ObserveEmptyManagedInventory(context.Background(), c); e != nil {
		t.Fatal("ordinary legacy stock read changed", e)
	}
}
