//go:build linux

package tier1writer

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
)

// Each supplemental stock pool gets its own positively observed registration.
// No entry can satisfy a different pool's metadata or instance lookup.
type stockFixtureRegistration struct {
	pool, name, repoURL string
	agent               int64
}

type stockFixtureRegistrations struct {
	mu     sync.Mutex
	active map[string]stockFixtureRegistration
}

func (r *stockFixtureRegistrations) publish(reg stockFixtureRegistration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active == nil {
		r.active = make(map[string]stockFixtureRegistration)
	}
	r.active[reg.pool+"/"+reg.name] = reg
}

func (r *stockFixtureRegistrations) retire(pool, name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.active, pool+"/"+name)
}

func (r *stockFixtureRegistrations) instances() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	rows := make([]map[string]any, 0, len(r.active))
	for key, reg := range r.active {
		sum := sha256.Sum256([]byte(key))
		sum[6] = (sum[6] & 0x0f) | 0x40
		sum[8] = (sum[8] & 0x3f) | 0x80
		id := fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
		rows = append(rows, map[string]any{"id": id, "name": reg.name, "pool_id": reg.pool, "provider_name": "stock", "agent_id": reg.agent, "status": "creating", "runner_status": "pending"})
	}
	slices.SortFunc(rows, func(a, b map[string]any) int { return strings.Compare(a["id"].(string), b["id"].(string)) })
	return rows
}

func (r *stockFixtureRegistrations) serveMetadata(w http.ResponseWriter, req *http.Request) bool {
	path, matched := strings.CutPrefix(req.URL.Path, "/v1/managed/metadata/")
	if !matched || req.Method != http.MethodPost {
		return false
	}
	parts := strings.Split(path, "/")
	if len(parts) != 3 {
		return false
	}
	r.mu.Lock()
	reg, found := r.active[parts[0]+"/"+parts[1]]
	r.mu.Unlock()
	if !found {
		return false
	}
	var body struct {
		InstanceToken string `json:"instance_token"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, req.Body, 17<<10)).Decode(&body) != nil || body.InstanceToken != "fixture-token" {
		w.WriteHeader(http.StatusForbidden)
		return true
	}
	var value map[string]any
	switch parts[2] {
	case "runner":
		value = map[string]any{"agentId": reg.agent, "agentName": reg.name, "gitHubUrl": reg.repoURL, "ephemeral": true, "workFolder": "_work", "disableUpdate": true}
	case "credentials":
		value = map[string]any{"scheme": "OAuth", "secret": "credential-fixture"}
	case "credentials_rsaparams":
		value = map[string]any{"D": "private-rsa-fixture"}
	default:
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
	return true
}

// Connect the pool's actual stock TLS credential to the same gateway bridge
// used by the production external provider.
func (x *UnattendedFixture) stockClientForRoute(h *UnattendedHost) *gatewayrpc.Client {
	t := x.t
	act, _, err := x.Server.Store().LookupTier1Activation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var authorities []admission.StockProviderAuthority
	var scopes []gatewayrpc.StockScope
	for _, route := range act.Spec.Scopes {
		authorities = append(authorities, route.Authority)
		scopes = append(scopes, gatewayrpc.StockScope(route.Authority))
	}
	bridge, err := NewGatewayStockBridge(x.Gateway, x.Controller, authorities)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := gatewayrpc.NewStandaloneActiveNativeStockHandler(bridge, scopes, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS, err = gatewayrpc.ServerTLS(x.f.writer1TLS.Certificates[0], x.f.pki.roots)
	if err != nil {
		t.Fatal(err)
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	c, err := gatewayrpc.NewClient(server.URL, h.stockTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}
