//go:build linux && amd64

// Package installed exercises the real stock daemon and provider executable with
// a disposable loopback forge and fake Incus. It never accepts a service URL.
package installed

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

const stockSHA = "88999c32ae07b2be450cdd467c8925721951da1c1d51813f932c663c6e4a37d9"

type object = map[string]any

func check(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func secret(t *testing.T) string {
	t.Helper()
	var b [24]byte
	_, e := rand.Read(b[:])
	check(t, e)
	return hex.EncodeToString(b[:])
}

type localAPI struct {
	http          *http.Client
	origin, token string
}

func (a localAPI) call(t *testing.T, method, path string, body, out any) {
	t.Helper()
	var content []byte
	var e error
	if body != nil {
		content, e = json.Marshal(body)
		check(t, e)
	}
	req, e := http.NewRequestWithContext(t.Context(), method, a.origin+"/api/v1/"+path, bytes.NewReader(content))
	check(t, e)
	req.Header.Set("Content-Type", "application/json")
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	r, e := a.http.Do(req)
	check(t, e)
	defer r.Body.Close()
	if r.StatusCode < 200 || r.StatusCode >= 300 {
		t.Fatalf("%s %s returned %d (body redacted)", method, path, r.StatusCode)
	}
	if out != nil {
		check(t, json.NewDecoder(r.Body).Decode(out))
	}
}
func pemfile(t *testing.T, name, kind string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	check(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600))
	return path
}
func files(t *testing.T, c *tls.Config) securefiles.TLSFiles {
	t.Helper()
	pair := c.Certificates[0]
	key, e := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	check(t, e)
	return securefiles.TLSFiles{CA: pemfile(t, "ca", "CERTIFICATE", pair.Certificate[1]), Certificate: pemfile(t, "leaf", "CERTIFICATE", pair.Certificate[0]), Key: pemfile(t, "key", "PRIVATE KEY", key)}
}
func fp(c *tls.Config) string {
	return fmt.Sprintf("%x", sha256.Sum256(c.Certificates[0].Certificate[0]))
}

type initialInventory struct{}

func (initialInventory) Instances(context.Context) ([]gateway.GarmInstance, error) {
	return []gateway.GarmInstance{}, nil
}

type row struct {
	ID, Name, Status string
	AgentID          int64  `json:"agent_id"`
	ProviderID       string `json:"provider_id"`
}

func onlyRow(t *testing.T, a localAPI, id string) row {
	t.Helper()
	var rows []row
	a.call(t, "GET", "pools/"+id+"/instances", nil, &rows)
	if len(rows) > 1 {
		t.Fatal("stock created extra pool rows")
	}
	if len(rows) == 0 {
		return row{}
	}
	return rows[0]
}

type scenario int

const (
	sharedSlot scenario = iota
	lostCreateACK
	scheduledRetry
	ordinaryDelete
	forcedDelete
)

func TestStockPairAtOneSlot(t *testing.T)                  { stockPoolFixture(t, sharedSlot) }
func TestStockPairLostSuccessAndStockRestart(t *testing.T) { stockPoolFixture(t, lostCreateACK) }
func TestStockScheduledRetryAfterGrant(t *testing.T)       { stockPoolFixture(t, scheduledRetry) }

func TestStockDeleteKeepsNativeCharge(t *testing.T) {
	t.Run("ordinary retries the same row", func(t *testing.T) { stockPoolFixture(t, ordinaryDelete) })
	t.Run("force drops only the GARM row", func(t *testing.T) { stockPoolFixture(t, forcedDelete) })
}

func stockPoolFixture(t *testing.T, mode scenario) {
	t.Helper()
	loseACK, native := mode == lostCreateACK, mode >= scheduledRetry
	binary := os.Getenv("GARM_STOCK_022_BINARY")
	if binary == "" {
		t.Skip("opt-in: supply official stock v0.2.2 binary; see README")
	}
	binary, e := filepath.Abs(binary)
	check(t, e)
	f, e := os.Open(binary)
	check(t, e)
	h := sha256.New()
	_, e = io.Copy(h, f)
	check(t, e)
	check(t, f.Close())
	if fmt.Sprintf("%x", h.Sum(nil)) != stockSHA {
		t.Fatal("unrecognized stock executable")
	}
	wd := t.TempDir()
	p := filepath.Join(wd, "capacity-provider")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", p, "../../cmd/capacity-provider")
	if out, e := build.CombinedOutput(); e != nil {
		t.Fatalf("build provider: %v: %s", e, out)
	}
	var jitRoot, jitEnterprise, jitServed, otherForgePOST, forgeRemoved atomic.Int64
	if native {
		defer func() {
			t.Logf("local forge: JIT root=%d, JIT GHES /api/v3=%d, JIT successful=%d, other POSTs=%d, registrations removed=%d", jitRoot.Load(), jitEnterprise.Load(), jitServed.Load(), otherForgePOST.Load(), forgeRemoved.Load())
		}()
	}
	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v any
		switch {
		case native && r.Method == http.MethodPost && (r.URL.Path == "/repos/local/alpha/actions/runners/generate-jitconfig" || r.URL.Path == "/api/v3/repos/local/alpha/actions/runners/generate-jitconfig"):
			if strings.HasPrefix(r.URL.Path, "/api/v3/") {
				jitEnterprise.Add(1)
			} else {
				jitRoot.Add(1)
			}
			v = syntheticJIT(t, r)
			if v == nil {
				http.Error(w, "invalid fixture request", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			if json.NewEncoder(w).Encode(v) == nil {
				jitServed.Add(1)
			}
			return
		case native && mode != scheduledRetry && r.Method == http.MethodDelete &&
			(r.URL.Path == "/api/v3/repos/local/alpha/actions/runners/123" || r.URL.Path == "/repos/local/alpha/actions/runners/123"):
			forgeRemoved.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		case r.Method != "GET":
			if r.Method == http.MethodPost {
				otherForgePOST.Add(1)
			}
			http.NotFound(w, r)
			return
		case strings.HasSuffix(r.URL.Path, "/rate_limit"):
			rate := object{"limit": 5000, "remaining": 4999, "reset": time.Now().Add(time.Hour).Unix()}
			v = object{"resources": object{"core": rate}, "rate": rate}
		case strings.HasSuffix(r.URL.Path, "/runners/downloads"):
			v = []object{{"os": "linux", "architecture": "x64", "download_url": "https://fixture.invalid/unused", "filename": "actions-runner-linux-x64-2.338.2.tar.gz"}}
		case strings.HasSuffix(r.URL.Path, "/actions/runners"):
			v = object{"total_count": 0, "runners": []any{}}
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}))
	t.Cleanup(forge.Close)
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	check(t, e)
	addr := l.Addr().(*net.TCPAddr)
	check(t, l.Close())
	cfg := fmt.Sprintf(`[default]
enable_webhook_management=false
[logging]
log_level="info"
log_format="text"
[jwt_auth]
secret=%q
time_to_live="24h"
[apiserver]
bind="127.0.0.1"
port=%d
[database]
backend="sqlite3"
passphrase=%q
[database.sqlite3]
db_file=%q
busy_timeout_seconds=5
`, secret(t), addr.Port, secret(t)[:32], filepath.Join(wd, "garm.db"))
	stockOrigin := "http://" + addr.String()
	var stockTLS *tls.Config
	if native {
		// Export the TLS fixture identity to the actual stock process. The
		// API client trusts only that certificate and validates loopback IP.
		certFixture := httptest.NewTLSServer(http.NotFoundHandler())
		defer certFixture.Close()
		pair := certFixture.TLS.Certificates[0]
		key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
		check(t, err)
		leaf := pemfile(t, "garm.pem", "CERTIFICATE", pair.Certificate[0])
		private := pemfile(t, "garm.key", "PRIVATE KEY", key)
		roots := x509.NewCertPool()
		roots.AddCert(certFixture.Certificate())
		stockTLS = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		stockOrigin = "https://" + addr.String()
		cfg = strings.Replace(cfg, "[apiserver]", "[apiserver]\nuse_tls=true", 1)
		cfg += fmt.Sprintf("[apiserver.tls]\ncertificate=%q\nkey=%q\n", leaf, private)
	}
	providers := []string{"alpha", "beta"}
	if native {
		providers = providers[:1]
	}
	providerConfigs := []string{}
	for _, name := range providers {
		config := filepath.Join(wd, name+".json")
		check(t, os.WriteFile(config, []byte("{}"), 0600))
		providerConfigs = append(providerConfigs, config)
		cfg += fmt.Sprintf(`[[provider]]
name=%q
provider_type="external"
disable_jit_config=%t
[provider.external]
provider_executable=%q
config_file=%q
interface_version="v0.1.1"
exec_timeout_seconds=12
`, name, !native, p, config)
	}
	conf := filepath.Join(wd, "garm.toml")
	check(t, os.WriteFile(conf, []byte(cfg), 0600))
	var server *exec.Cmd
	stopStock := func() {
		if server != nil && server.Process != nil {
			_ = server.Process.Kill()
			_ = server.Wait()
			server = nil
		}
	}
	defer stopStock()
	startStock := func() {
		t.Helper()
		server = exec.Command(binary, "--config", conf)
		server.Dir = wd
		server.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + wd, "NO_PROXY=127.0.0.1,localhost", "HTTP_PROXY=http://127.0.0.1:9", "HTTPS_PROXY=http://127.0.0.1:9"}
		check(t, server.Start())
		start := time.Now()
		for {
			conn, e := net.DialTimeout("tcp4", addr.String(), time.Second)
			if e == nil {
				_ = conn.Close()
				return
			}
			if time.Since(start) > 8*time.Second {
				t.Fatal("stock did not listen")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	startStock()

	a := localAPI{http: &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: stockTLS}, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, origin: stockOrigin}
	defer a.http.CloseIdleConnections()
	pass := secret(t)
	a.call(t, "POST", "first-run", object{"email": "probe@example.invalid", "username": "probe", "full_name": "Loopback Test", "password": pass}, nil)
	var auth struct{ Token string }
	a.call(t, "POST", "auth/login", object{"username": "probe", "password": pass}, &auth)
	a.token = auth.Token
	callbackOrigin := "https://stock.invalid"
	if native {
		callbackOrigin = stockOrigin
	}
	a.call(t, "PUT", "controller", object{"metadata_url": callbackOrigin + "/api/v1/metadata", "callback_url": callbackOrigin + "/api/v1/callbacks", "agent_url": callbackOrigin + "/agent", "webhook_url": callbackOrigin + "/webhooks", "enable_agent_tools_sync": false}, nil)
	var ctl struct {
		ID string `json:"controller_id"`
	}
	a.call(t, "GET", "controller", nil, &ctl)
	if ctl.ID == "" {
		t.Fatal("missing controller identity")
	}
	a.call(t, "POST", "github/endpoints", object{"name": "loop", "base_url": "https://forge.invalid", "api_base_url": forge.URL + "/", "upload_base_url": forge.URL + "/"}, nil)
	a.call(t, "POST", "github/credentials", object{"name": "fake", "endpoint": "loop", "auth_type": "pat", "pat": object{"oauth2_token": "local-test-only"}}, nil)
	var pools, repositories []string
	budget := admission.Resources{CPU: 1000, RAM: 1024, Runners: 1}
	policy := gateway.PoolPolicy{Host: "host", CPU: 1000, RAM: 1024, Flavor: "small", Image: "linux", Fingerprint: strings.Repeat("a", 64), Profiles: []string{"base"}, Type: "container", Arch: "amd64"}
	if native {
		budget.Disk = 4096
		policy.SizeProfile = "small"
	}
	confPools := map[string]admission.Pool{}
	policies := map[string]gateway.PoolPolicy{}
	for _, name := range providers {
		var repo, pool struct{ ID string }
		a.call(t, "POST", "repositories", object{"owner": "local", "name": name, "credentials_name": "fake", "forge_type": "github", "webhook_secret": "local-only", "pool_balancer_type": "roundrobin"}, &repo)
		a.call(t, "POST", "repositories/"+repo.ID+"/pools", object{"provider_name": name, "max_runners": 1, "min_idle_runners": 0, "image": policy.Image, "flavor": policy.Flavor, "os_type": "linux", "os_arch": "amd64", "tags": []string{name}, "enabled": false, "runner_bootstrap_timeout": 5}, &pool)
		pools = append(pools, pool.ID)
		repositories = append(repositories, repo.ID)
		confPools[pool.ID] = admission.Pool{Budget: budget, Hosts: []string{"host"}}
		policies[pool.ID] = policy
	}
	ctx := t.Context()
	ledger := filepath.Join(wd, "ledger.db")
	store, e := admission.OpenSQLite(ledger, admission.Config{Global: budget, Hosts: map[string]admission.Host{"host": {Budget: budget, Mode: "enabled", ObservedAt: time.Now()}}, Pools: confPools, MaxObservationAge: 5 * time.Minute})
	check(t, e)
	t.Cleanup(func() { _ = store.Close() })
	if native {
		check(t, store.ProfileUpsert(ctx, "small", budget.CPU, budget.RAM, budget.Disk))
		runStockLifecycle(t, mode, a, store, ledger, ctl.ID, pools[0], repositories[0], providers[0], providerConfigs[0], budget, policy, stockTLS)
		if mode != scheduledRetry && forgeRemoved.Load() != 1 {
			t.Fatal("GARM did not remove exactly one synthetic forge registration")
		}
		return
	}
	physical := testsupport.NewFakeIncus(t, "stock-pair")
	t.Cleanup(physical.Client.Close)
	facade, e := gateway.New(ctx, store, ctl.ID, policies, map[string]gateway.Backend{"host": physical.Client})
	check(t, e)
	for _, id := range pools {
		if onlyRow(t, a, id) != (row{}) {
			t.Fatal("not an empty disposable stack")
		}
	}
	check(t, facade.Reconcile(ctx, initialInventory{}))
	var authorities []admission.StockProviderAuthority
	var ingress, cleanup [2]atomic.Int64
	var discarded atomic.Bool
	for i, id := range pools {
		var active atomic.Pointer[http.Handler]
		service, ordinary, creator := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := active.Load()
			if h == nil {
				http.Error(w, "starting", 503)
				return
			}
			(*h).ServeHTTP(w, r)
		}))
		base, e := gatewayrpc.NewHandler(facade, []string{fp(ordinary)}, true)
		check(t, e)
		scope := gatewayrpc.StockScope{Controller: ctl.ID, PoolID: id, ProviderName: providers[i], ClientFingerprint: fp(creator)}
		stock, e := gatewayrpc.NewStockHandler(base, []gatewayrpc.StockScope{scope})
		check(t, e)
		var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/stock/create" {
				ingress[i].Add(1)
				if loseACK && i == 0 && !discarded.Load() {
					// No bytes are sent before the real handler has finished. Drop the
					// connection rather than returning an artificial application error.
					probe := httptest.NewRecorder()
					stock.ServeHTTP(probe, r)
					if probe.Code != http.StatusOK {
						http.Error(w, "create refused", probe.Code)
						return
					}
					discarded.Store(true)
					panic(http.ErrAbortHandler)
				}
				stock.ServeHTTP(w, r)
			} else {
				if r.URL.Path == "/v1/delete" {
					cleanup[i].Add(1)
				}
				base.ServeHTTP(w, r)
			}
		})
		active.Store(&handler)
		authorities = append(authorities, admission.StockProviderAuthority(scope))
		raw, e := json.Marshal(object{"controller": ctl.ID, "gateway": service.URL, "create_origin": "stock-provider-v1", "tls": files(t, ordinary), "stock_tls": files(t, creator)})
		check(t, e)
		check(t, os.WriteFile(providerConfigs[i], raw, 0600))
	}
	state, e := store.ReadBrokerGrantState(ctx)
	check(t, e)
	bind, e := store.LookupHostBinding(ctx, "host")
	check(t, e)
	grant := func(i int, seq int64) admission.BrokerGrantBatch {
		return admission.BrokerGrantBatch{ID: fmt.Sprintf("%064x", i+1), ExpectedSequence: seq, PolicyRevision: state.Policy.Revision, Grants: []admission.BrokerGrantSpec{{Authority: authorities[i], Host: "host", HostBindingSequence: bind.Sequence, Resources: budget, Execution: admission.ExecutionImage{Controller: ctl.ID, Flavor: "small", Image: "linux", Fingerprint: policy.Fingerprint, Profiles: policy.Profiles, Type: policy.Type, Arch: "amd64"}, ExpiresAt: time.Now().Add(time.Hour)}}}
	}
	_, e = store.IssueBrokerGrants(ctx, grant(0, state.Sequence))
	check(t, e)
	for _, id := range pools {
		a.call(t, "PUT", "pools/"+id, object{"enabled": true, "min_idle_runners": 1}, nil)
	}
	var ar, br row
	wantFirst := "running"
	if loseACK {
		wantFirst = "error"
	}
	start := time.Now()
	for time.Since(start) < 75*time.Second {
		ar = onlyRow(t, a, pools[0])
		br = onlyRow(t, a, pools[1])
		if ar.Status == wantFirst && br.Status == "error" && ingress[0].Load() > 0 && ingress[1].Load() > 0 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if ar.ID == "" || ar.Name == br.Name || ar.Status != wantFirst || br.ID == "" || br.Status != "error" || ingress[0].Load() == 0 || ingress[1].Load() == 0 {
		t.Fatalf("stock pool states %q/%q; create RPCs %d/%d, physical creates %d", ar.Status, br.Status, ingress[0].Load(), ingress[1].Load(), physical.CreatePosts.Load())
	}
	if loseACK {
		if !discarded.Load() {
			t.Fatal("did not lose a successful reply")
		}
		stopStock()
		a.http.CloseIdleConnections()
		beforeA, beforeB := cleanup[0].Load(), cleanup[1].Load()
		startStock()
		deadline := time.Now().Add(35 * time.Second)
		for cleanup[0].Load() <= beforeA || cleanup[1].Load() <= beforeB {
			if time.Now().After(deadline) {
				t.Fatalf("stock did not retry both cleanups after restart: %d/%d -> %d/%d", beforeA, beforeB, cleanup[0].Load(), cleanup[1].Load())
			}
			time.Sleep(100 * time.Millisecond)
		}
		if x, y := onlyRow(t, a, pools[0]), onlyRow(t, a, pools[1]); x.ID != ar.ID || x.Name != ar.Name || y.ID != br.ID || y.Name != br.Name || x.Status != "error" || y.Status != "error" {
			t.Fatal("stock restart changed held runner identities/states")
		}
		if ingress[0].Load() != 1 {
			t.Fatal("stock retried the successful physical create while ownership was ambiguous")
		}
	}
	// Re-open the database independently. An in-memory RPC result or a stock
	// status is not evidence of an original, durable, identified create.
	reader, e := admission.OpenSQLite(filepath.Join(wd, "ledger.db"), admission.Config{})
	check(t, e)
	defer reader.Close()
	snap, e := reader.Snapshot(ctx)
	check(t, e)
	if len(snap.Reservations) != 1 || physical.CreatePosts.Load() != 1 || physical.Deletes.Load() != 0 {
		t.Fatal("wrong canonical charges or physical effect count")
	}
	for _, r := range snap.Reservations {
		if r.Request.Pool != pools[0] || r.Request.Resources != budget {
			t.Fatal("charge not bound to winning pool")
		}
		ev, e := reader.LookupCreateEvidence(ctx, r.Request.Key)
		check(t, e)
		subj := ev.Observation.Identity.Subject
		if ev.Request != r.Request || subj.Name != ar.Name || subj.ControllerID != ctl.ID || subj.PoolID != pools[0] || subj.ReservationKey != r.Request.Key || subj.UUID == "" || subj.Generation == "" || !ev.Observation.ResourceReadbackMatched || !ev.Observation.RequiresExclusiveFence {
			t.Fatal("stored create observation did not bind winning stock identity and simulated incarnation")
		}
	}
	state, e = store.ReadBrokerGrantState(ctx)
	check(t, e)
	if _, e = store.IssueBrokerGrants(ctx, grant(1, state.Sequence)); !errors.Is(e, admission.ErrDenied) {
		t.Fatalf("second grant did not return a capacity denial: %v", e)
	}
	t.Log("two stock repositories, two distinct ordinary pools and creator leaves, one canonical slot, one fake Incus create; no live guest, job, retirement or runtime qualification")
}
