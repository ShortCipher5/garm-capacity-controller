//go:build linux && amd64

package installed

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

// This fixture substitutes only owner-side physical operations. The actual
// controller, SQLite permits, GARM fork/exec, TLS and stock readback all run.
const fixtureCreateOp = "11111111-1111-4111-8111-111111111111"
const fixtureStartOp = "22222222-2222-4222-8222-222222222222"
const fixtureResource = "33333333-3333-4333-8333-333333333333"

type positiveOwner struct {
	t                       *testing.T
	mu                      sync.Mutex
	descriptor              nativeidentity.Descriptor
	store                   *admission.SQLiteStore
	authority               admission.NativeOwnerAuthority
	parent                  admission.FreshNativeClaim
	create, start           admission.NativeOperationClaim
	bootstrap               admission.NativeBootstrapClaim
	bootstrapCalls          int
	createCalls, startCalls int
	unexpectedMutations     int
}

func (o *positiveOwner) serve(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if r.URL.Path == nativeidentity.Path {
		json.NewEncoder(w).Encode(o.descriptor)
		return
	}
	if r.URL.Path == "/test/auth" {
		a, e := admission.AuthenticateNativeOwner(r.TLS)
		if e != nil {
			o.t.Error(e)
		}
		o.authority = a
		w.WriteHeader(204)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/v1/native/executions" {
		o.createCalls++
		var in struct {
			Envelope admission.NativeExecutionEnvelope `json:"envelope"`
			UserData string                            `json:"user_data"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			w.WriteHeader(400)
			return
		}
		digest, e := admission.NativeEnvelopeDigest(in.Envelope)
		if e != nil {
			o.t.Error(e)
			w.WriteHeader(500)
			return
		}
		parent, e := o.store.ConsumeNativeExecution(r.Context(), o.authority, in.Envelope.PermitID, digest)
		if e != nil {
			o.t.Error(e)
			w.WriteHeader(409)
			return
		}
		o.parent = parent
		payload, e := protectedboot.Decode([]byte(in.UserData))
		if e != nil || payload.RunnerName != parent.Envelope.NativeName {
			o.t.Error("protected fixture payload did not bind claimed guest")
			w.WriteHeader(400)
			return
		}
		claim, e := o.store.ClaimNativeCreate(r.Context(), o.authority, parent.Envelope.PermitID, parent.EnvelopeDigest, parent.ClaimID)
		if e != nil {
			o.t.Error(e)
			w.WriteHeader(409)
			return
		}
		o.create = claim
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"create_step_claim_id": claim.ID})
		return
	}
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/bootstrap") {
		o.bootstrapCalls++
		claim, e := o.store.ClaimNativeBootstrap(r.Context(), o.authority, o.parent.Envelope.PermitID, o.parent.EnvelopeDigest, o.parent.ClaimID)
		if e != nil {
			o.t.Error(e)
			w.WriteHeader(409)
			return
		}
		o.bootstrap = claim
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"bootstrap_claim_id": claim.ID})
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/native/bootstraps/"+o.bootstrap.ID {
		c := o.bootstrap
		p := c.Plan
		outcome := "verified"
		record := nativeidentity.BootstrapRecord{ClaimID: c.ID, PlanDigest: c.PlanDigest, PermitID: p.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ParentClaimID, DomainID: p.DomainID, PolicyDigest: p.PolicyDigest, NativeName: p.NativeName, ResourceID: p.ResourceID, ImageFingerprint: p.ImageFingerprint, Outcome: outcome, LaunchSHA256: p.LaunchSHA256, LaunchBytes: p.LaunchBytes, JITSHA256: p.JITSHA256, JITBytes: p.JITBytes, LaunchMode: "0600", LaunchType: "file", JITMode: "0600", JITType: "file"}
		json.NewEncoder(w).Encode(record)
		return
	}
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start") {
		o.startCalls++
		claim, e := o.store.ClaimNativeStart(r.Context(), o.authority, o.parent.Envelope.PermitID, o.parent.EnvelopeDigest, o.parent.ClaimID)
		if e != nil {
			o.t.Error(e)
			w.WriteHeader(409)
			return
		}
		o.start = claim
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"start_step_claim_id": claim.ID})
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/operations/") {
		id := strings.TrimPrefix(r.URL.Path, "/v1/native/operations/")
		terminal := strings.HasSuffix(id, "/terminal")
		id = strings.TrimSuffix(id, "/terminal")
		claim := o.create
		op := fixtureCreateOp
		if id == o.start.ID {
			claim = o.start
			op = fixtureStartOp
		}
		if id != claim.ID {
			w.WriteHeader(404)
			return
		}
		outcome := "accepted"
		rid := ""
		if claim.Step == admission.NativeStart {
			rid = fixtureResource
		}
		if terminal {
			outcome = "succeeded"
			rid = fixtureResource
		}
		record := nativeidentity.OperationRecord{PermitID: claim.PermitID, EnvelopeDigest: claim.EnvelopeDigest, ParentClaimID: claim.ParentClaimID, Step: claim.Step, StepClaimID: claim.ID, DomainID: o.parent.Envelope.DomainID, PolicyDigest: o.parent.Envelope.PolicyDigest, NativeName: o.parent.Envelope.NativeName, OperationID: op, Outcome: outcome, ResourceID: rid}
		json.NewEncoder(w).Encode(record)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/native/quotas/"+o.create.ID {
		envelope := o.parent.Envelope
		bytes := envelope.Resources.Disk * (1 << 20)
		enforced := bytes
		json.NewEncoder(w).Encode(nativeidentity.QuotaRecord{PermitID: o.create.PermitID, EnvelopeDigest: o.create.EnvelopeDigest, ParentClaimID: o.create.ParentClaimID, CreateStepClaimID: o.create.ID, DomainID: envelope.DomainID, PolicyDigest: envelope.PolicyDigest, NativeName: envelope.NativeName, ResourceID: fixtureResource, CreateOperationID: fixtureCreateOp, Backend: "zfs", Dataset: "private/containers/" + envelope.NativeName, DatasetGUID: "1234", QuotaKind: "quota", RequestedBytes: bytes, EnforcedBytes: enforced, InstanceState: "stopped"})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		o.unexpectedMutations++
	}
	w.WriteHeader(404)
}

const syntheticRunnerID = 123
const syntheticRepository = "https://forge.invalid/local/alpha"

func syntheticJIT(t *testing.T, r *http.Request) any {
	t.Helper()
	var in struct{ Name string }
	if json.NewDecoder(r.Body).Decode(&in) != nil || in.Name == "" {
		return nil
	}
	runner, e := json.Marshal(object{"agentId": syntheticRunnerID, "agentName": in.Name, "gitHubUrl": syntheticRepository, "ephemeral": true, "workFolder": "_work", "disableUpdate": true})
	if e != nil {
		t.Error("fixture runner settings failed")
		return nil
	}
	docs, e := json.Marshal(map[string]string{
		".runner":                base64.StdEncoding.EncodeToString(runner),
		".credentials":           base64.StdEncoding.EncodeToString([]byte(`{"scheme":"OAuth","secret":"fixture-only"}`)),
		".credentials_rsaparams": base64.StdEncoding.EncodeToString([]byte(`{"D":"fixture-only"}`)),
	})
	if e != nil {
		t.Error("fixture JIT encoding failed")
		return nil
	}
	return object{"runner": object{"id": syntheticRunnerID, "name": in.Name, "status": "offline", "busy": false}, "encoded_jit_config": base64.StdEncoding.EncodeToString(docs)}
}

type positiveRetry struct {
	native                                                   *gateway.NativeStock
	owner                                                    *positiveOwner
	ownership                                                stockidentity.Configuration
	profile                                                  admission.BrokerPoolProfile
	creates, noDispatchReplies, unacknowledged, acknowledged atomic.Int64
	deletionMu                                               sync.Mutex
	deletions                                                []deletionProbe
}

func connectPositiveRetry(t *testing.T, a localAPI, s *admission.SQLiteStore, scope gatewayrpc.StockScope, repo string, budget admission.Resources, gatewayPolicy gateway.PoolPolicy, trust *tls.Config) *positiveRetry {
	t.Helper()
	ctx := t.Context()
	owner := &positiveOwner{t: t, store: s}
	server, controllerTLS, ownerTLS := testsupport.NativeTLS(t, http.HandlerFunc(owner.serve))
	domain := strings.Repeat("a", 64)
	files := map[string]string{"bin/Runner.Listener": strings.Repeat("1", 64), "bin/Runner.Listener.dll": strings.Repeat("2", 64)}
	raw, e := json.Marshal(files)
	check(t, e)
	image := protectedboot.ImageDescriptor{InitSHA256: strings.Repeat("3", 64), LauncherSHA256: strings.Repeat("4", 64), BundleDigest: protectedboot.Hash(raw), RunnerRelease: "2.338.2", UID: 1001, GID: 1001, Files: files}
	policy, e := nativeapi.NewPolicy(nativeapi.PolicySpec{Version: nativeapi.ProtectedPolicyVersion, Controller: scope.Controller, Host: "host", DomainID: domain, NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), ServerVersion: "6.0.4", Pools: map[string]nativeapi.Pool{
		scope.PoolID: {Flavor: gatewayPolicy.Flavor, Image: gatewayPolicy.Image, Fingerprint: gatewayPolicy.Fingerprint, Type: gatewayPolicy.Type, Arch: string(gatewayPolicy.Arch), ExpectedProfiles: gatewayPolicy.Profiles, StoragePool: "storage", Bridge: "bridge", ZFSDataset: "private", ProtectedImage: &image},
	}})
	check(t, e)
	descriptor := nativeidentity.Descriptor{DomainID: domain, PolicyDigest: policy.Digest(), OwnerServerLeaf: nativeidentity.Fingerprint(server.TLS.Certificates[0].Certificate[0]), OwnerClientLeaf: fp(ownerTLS), NativeServerKey: strings.Repeat("e", 64), NativeOrigin: nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)), NativeScope: nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")), NativeServerName: "test-owner", NativeServerVersion: "6.0.4"}
	owner.mu.Lock()
	owner.descriptor = descriptor
	owner.mu.Unlock()
	endpoint := nativeidentity.Configuration{Endpoint: server.URL, TLS: controllerTLS, DomainID: domain, PolicyDigest: policy.Digest(), OwnerServerLeaf: descriptor.OwnerServerLeaf, OwnerClientLeaf: descriptor.OwnerClientLeaf}
	fence, e := s.BeginReconciliation(ctx)
	check(t, e)
	observed, e := nativeidentity.Observe(ctx, endpoint)
	check(t, e)
	measured, e := admission.ObservedNativeHostBinding("host", observed)
	check(t, e)
	check(t, s.BindHostIdentities(ctx, fence, []admission.HostBinding{measured}))
	host, e := s.LookupHostBinding(ctx, "host")
	check(t, e)
	binding, e := s.EnrollNativeDomain(ctx, admission.NativeDomainSpec{Controller: scope.Controller, Host: "host", HostBindingSequence: host.Sequence, DomainID: domain, PolicyDigest: policy.Digest(), OwnerClientLeaf: endpoint.OwnerClientLeaf, OwnerServerLeaf: endpoint.OwnerServerLeaf}, observed)
	check(t, e)
	check(t, s.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{Host: "host", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}}}))
	transport := &http.Transport{TLSClientConfig: ownerTLS, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	response, e := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get(server.URL + "/test/auth")
	check(t, e)
	check(t, response.Body.Close())
	if response.StatusCode != 204 {
		t.Fatal("fixture owner mTLS authority unavailable")
	}
	source := stockidentity.Configuration{Endpoint: a.origin, Token: a.token, Provider: scope.ProviderName, Pool: scope.PoolID, TLS: trust}
	p, e := stockidentity.Observe(ctx, source)
	check(t, e)
	if p.Facts().Repository != repo {
		t.Fatal("stock fixture repo readback mismatch")
	}
	execution := admission.ExecutionImage{Controller: scope.Controller, Flavor: gatewayPolicy.Flavor, Image: gatewayPolicy.Image, Fingerprint: gatewayPolicy.Fingerprint, Profiles: gatewayPolicy.Profiles, Type: gatewayPolicy.Type, Arch: string(gatewayPolicy.Arch)}
	profile, e := s.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{ExpectedResources: budget, SourceIdentity: p.SourceIdentity(), SizeProfile: "small", Authority: admission.StockProviderAuthority(scope), Execution: execution}, p, map[int64]nativeapi.Policy{binding.Sequence: policy})
	check(t, e)
	policyDoc := admission.BrokerPolicy{Repositories: []admission.BrokerRepositoryPolicy{{ID: repo, Weight: 1, MaxRunners: 1, Pools: []admission.BrokerPoolPolicy{{ID: scope.PoolID, MaxRunners: 1, WarmIdle: 1}}}}}
	check(t, s.ReplaceBrokerPolicy(ctx, policyDoc))
	jit, e := stockjit.New(stockjit.Policy{MetadataURL: a.origin + "/api/v1/metadata", ControllerID: scope.Controller, PoolID: scope.PoolID, GitHubURL: syntheticRepository}, trust)
	check(t, e)
	t.Cleanup(jit.Close)
	native, e := gateway.NewNativeStock(ctx, s, scope.Controller, map[string]gateway.NativeStockPool{
		scope.PoolID: {Metadata: jit, Ownership: source, Hosts: map[string]nativecontroller.Configuration{"host": {Store: s, Policy: policy, Owner: endpoint, DomainBindingSequence: binding.Sequence, PollInterval: 10 * time.Millisecond, TerminalTimeout: 2 * time.Second}}},
	})
	check(t, e)
	return &positiveRetry{native: native, owner: owner, ownership: source, profile: profile}
}

func runStockLifecycle(t *testing.T, mode scenario, a localAPI, s *admission.SQLiteStore, ledger, controller, pool, repo, provider, providerConfig string, budget admission.Resources, policy gateway.PoolPolicy, stockTLS *tls.Config) {
	t.Helper()
	var active atomic.Pointer[http.Handler]
	service, ordinary, creator := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := active.Load()
		if h == nil {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		(*h).ServeHTTP(w, r)
	}))
	scope := gatewayrpc.StockScope{Controller: controller, PoolID: pool, ProviderName: provider, ClientFingerprint: fp(creator)}
	proof := connectPositiveRetry(t, a, s, scope, repo, budget, policy, stockTLS)
	// The retry-only scenario leaves ordinary mutations disabled. The
	// deletion scenarios exercise the real ordinary facade on an offline
	// ledger, with no qualified native retirement/release capability.
	physical := testsupport.NewFakeIncus(t, "stock-diagnostic-unused")
	t.Cleanup(physical.Client.Close)
	facade, e := gateway.New(t.Context(), s, controller, map[string]gateway.PoolPolicy{pool: policy}, map[string]gateway.Backend{"host": physical.Client})
	check(t, e)
	base, e := gatewayrpc.NewHandler(facade, []string{fp(ordinary)}, mode != scheduledRetry)
	check(t, e)
	stock, e := gatewayrpc.NewNativeStockHandler(base, proof.native, []gatewayrpc.StockScope{scope})
	check(t, e)
	var handler http.Handler = positiveRetryHandler(stock, base, proof)
	active.Store(&handler)
	raw, e := json.Marshal(object{"controller": controller, "gateway": service.URL, "create_origin": "stock-provider-v1", "tls": files(t, ordinary), "stock_tls": files(t, creator)})
	check(t, e)
	check(t, os.WriteFile(providerConfig, raw, 0600))
	proof.run(t, a, s, scope)
	if mode == ordinaryDelete || mode == forcedDelete {
		proof.assertDeletionHeld(t, mode, a, s, ledger, scope)
	}
	if physical.CreatePosts.Load() != 0 || physical.Deletes.Load() != 0 {
		t.Fatal("unexpected direct Incus bypass")
	}
}

func positiveRetryHandler(stock *gatewayrpc.StockHandler, base *gatewayrpc.Handler, p *positiveRetry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/delete":
			raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
			var req gatewayrpc.DeletionRequest
			if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &req) != nil {
				http.Error(w, "invalid disposable Delete request", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			result := httptest.NewRecorder()
			base.ServeHTTP(result, r)
			p.deletionMu.Lock()
			p.deletions = append(p.deletions, deletionProbe{Request: req, Status: result.Code})
			p.deletionMu.Unlock()
			writeProbeResponse(w, result)
		case "/v1/stock/create", "/v1/stock/retry-cleanup":
			if r.URL.Path == "/v1/stock/create" {
				p.creates.Add(1)
			}
			// Only count real handler responses. Do not override them.
			result := httptest.NewRecorder()
			stock.ServeHTTP(result, r)
			if r.URL.Path == "/v1/stock/create" {
				if result.Code == http.StatusConflict {
					p.noDispatchReplies.Add(1)
				}
			} else if result.Code == http.StatusOK {
				p.acknowledged.Add(1)
			} else {
				p.unacknowledged.Add(1)
			}
			writeProbeResponse(w, result)
		default:
			base.ServeHTTP(w, r)
		}
	})
}

func writeProbeResponse(w http.ResponseWriter, result *httptest.ResponseRecorder) {
	for n, values := range result.Header() {
		for _, v := range values {
			w.Header().Add(n, v)
		}
	}
	w.WriteHeader(result.Code)
	_, _ = w.Write(result.Body.Bytes())
}

func (p *positiveRetry) run(t *testing.T, a localAPI, s *admission.SQLiteStore, scope gatewayrpc.StockScope) {
	t.Helper()
	ctx := t.Context()
	a.call(t, "PUT", "pools/"+scope.PoolID, object{"enabled": true, "min_idle_runners": 1}, nil)
	var denied row
	var refusal stockidentity.RefusedInstance
	deadline := time.Now().Add(36 * time.Second)
	for time.Now().Before(deadline) {
		denied = onlyRow(t, a, scope.PoolID)
		if p.noDispatchReplies.Load() == 1 && p.unacknowledged.Load() > 0 && denied.Status == "error" {
			var e error
			refusal, e = stockidentity.ObserveRefusedInstance(ctx, p.ownership, denied.Name)
			if e == nil {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	facts := refusal.Facts()
	if denied.ID == "" || denied.Status != "error" || facts.ID != denied.ID || facts.AgentID != syntheticRunnerID || facts.AgentID != denied.AgentID || facts.Name != denied.Name || facts.Pool != scope.PoolID || facts.Provider != scope.ProviderName || facts.Repository != p.profile.Repository || refusal.SourceIdentity() != p.profile.SourceIdentity {
		t.Fatalf("stock did not persist the exact pre-dispatch refusal: status=%q create-rpcs=%d refusals=%d cleanup-refusals=%d", denied.Status, p.creates.Load(), p.noDispatchReplies.Load(), p.unacknowledged.Load())
	}
	state, e := s.ReadBrokerGrantState(ctx)
	check(t, e)
	p.owner.mu.Lock()
	before := p.owner.createCalls
	p.owner.mu.Unlock()
	if len(state.Grants) != 0 || len(state.Reservations) != 0 || before != 0 || p.acknowledged.Load() != 0 || p.creates.Load() != 1 {
		t.Fatal("a stock refusal created or acknowledged capacity before a grant")
	}
	at := time.Now().UTC()
	grants, e := s.IssueBrokerGrants(ctx, admission.BrokerGrantBatch{ID: strings.Repeat("f", 64), ExpectedSequence: state.Sequence, PolicyRevision: state.Policy.Revision, EvidenceNotBefore: &at, Grants: []admission.BrokerGrantSpec{{Authority: admission.StockProviderAuthority(scope), Host: "host", HostBindingSequence: state.HostBindings["host"].Sequence, Resources: p.profile.Resources, Execution: p.profile.Execution, ExpiresAt: at.Add(time.Hour)}}})
	check(t, e)
	if len(grants) != 1 {
		t.Fatal("real offline SQLite grant not issued")
	}
	// No stock API write, fabricated cleanup ACK or create request after this
	// point: the stock pool manager's own timers must retry that exact row.
	var resumed row
	deadline = time.Now().Add(36 * time.Second)
	for time.Now().Before(deadline) {
		resumed = onlyRow(t, a, scope.PoolID)
		if resumed.Status == "running" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if resumed.Status != "running" || resumed.ID != denied.ID || resumed.Name != denied.Name || resumed.AgentID != denied.AgentID || resumed.ProviderID != denied.Name || p.acknowledged.Load() != 1 || p.creates.Load() != 2 {
		t.Fatalf("stock retry did not resume the exact runner: status=%q confirmed-cleanups=%d create-rpcs=%d", resumed.Status, p.acknowledged.Load(), p.creates.Load())
	}
	p.owner.mu.Lock()
	created, bootstrapped, started := p.owner.createCalls, p.owner.bootstrapCalls, p.owner.startCalls
	p.owner.mu.Unlock()
	records, e := s.NativeRunnerBindings(ctx, "", 2)
	check(t, e)
	if len(records) != 1 || records[0].Instance != facts || records[0].StockSourceIdentity != refusal.SourceIdentity() || records[0].Runner.RunnerID != syntheticRunnerID || records[0].Runner.Name != resumed.Name || records[0].ResourceID != fixtureResource || created != 1 || bootstrapped != 1 || started != 1 {
		t.Fatal("successful retry changed stock identity or duplicated simulated operations")
	}
	state, e = s.ReadBrokerGrantState(ctx)
	check(t, e)
	if len(state.Grants) != 1 || state.Grants[0].ID != grants[0].ID || state.Grants[0].State != "consumed" || len(state.Reservations) != 1 || state.Allocated.Global != p.profile.Resources {
		t.Fatal("retry did not retain exactly one canonical charge")
	}
	t.Log("sealed refusal survived exact stock Error; scheduled GARM retry consumed one real grant and caused exactly one simulated native CREATE/bootstrap/start")
}

type deletionProbe struct {
	Request gatewayrpc.DeletionRequest
	Status  int
}

// Snapshots include completed provider HTTP attempts only, never a synthetic ACK.
func (p *positiveRetry) deleteAttempts() []deletionProbe {
	p.deletionMu.Lock()
	defer p.deletionMu.Unlock()
	return append([]deletionProbe(nil), p.deletions...)
}

func (p *positiveRetry) assertDeletionHeld(t *testing.T, mode scenario, a localAPI, store *admission.SQLiteStore, ledger string, scope gatewayrpc.StockScope) {
	t.Helper()
	ctx := t.Context()
	target := onlyRow(t, a, scope.PoolID)
	if target.Status != "running" || target.ID == "" || target.Name == "" || target.AgentID != syntheticRunnerID || target.ProviderID != target.Name {
		t.Fatal("no exact stock runner to exercise")
	}
	before, err := store.ReadBrokerGrantState(ctx)
	check(t, err)
	original, err := store.NativeRunnerBindings(ctx, "", 2)
	check(t, err)
	if len(original) != 1 || original[0].Instance.ID != target.ID || original[0].Runner.Name != target.Name ||
		original[0].Instance.Pool != scope.PoolID || original[0].ResourceID != fixtureResource {
		t.Fatal("initial native binding did not match the stock row")
	}

	// Keep the pool manager active but do not ask stock to create a replacement
	// when a forced Delete removes the only row. Use only the public stock API.
	a.call(t, "PUT", "pools/"+scope.PoolID, object{"min_idle_runners": 0}, nil)
	path := "instances/" + target.Name
	if mode == forcedDelete {
		path += "?forceRemove=true"
	}
	offset := len(p.deleteAttempts())
	acks := p.acknowledged.Load()
	a.call(t, "DELETE", path, nil, nil)

	var latest row
	var attempts []deletionProbe
	deadline := time.Now().Add(55 * time.Second)
	for time.Now().Before(deadline) {
		latest = onlyRow(t, a, scope.PoolID)
		attempts = p.deleteAttempts()[offset:]
		if mode == forcedDelete {
			if latest == (row{}) && len(attempts) >= 1 {
				break
			}
		} else if latest.Status == "pending_delete" && len(attempts) >= 2 {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	if mode == forcedDelete {
		if latest != (row{}) || len(attempts) != 1 {
			t.Fatalf("forced removal did not drop only the stock row after its refused Delete: stock state %q, provider calls %d", latest.Status, len(attempts))
		}
	} else if latest.Status != "pending_delete" || latest.ID != target.ID || latest.Name != target.Name ||
		latest.AgentID != target.AgentID || latest.ProviderID != target.ProviderID || len(attempts) < 2 {
		t.Fatalf("ordinary removal did not retry the same retained stock row: stock state %q, provider calls %d", latest.Status, len(attempts))
	}
	want := gatewayrpc.DeletionRequest{Controller: scope.Controller, Name: target.Name, PoolID: scope.PoolID}
	for _, attempt := range attempts {
		if attempt.Request != want || attempt.Status != http.StatusServiceUnavailable {
			t.Fatalf("wrong exact Delete request or ordinary gateway refusal: status %d", attempt.Status)
		}
	}

	// read-back through a new SQLite handle establishes that state wasn't only
	// retained in memory. Do not mint a job, PID1, or owner retirement receipt.
	reader, err := admission.OpenSQLite(ledger, admission.Config{})
	check(t, err)
	defer reader.Close()
	after, err := reader.ReadBrokerGrantState(ctx)
	check(t, err)
	bindings, err := reader.NativeRunnerBindings(ctx, "", 2)
	check(t, err)
	if !reflect.DeepEqual(original, bindings) || !reflect.DeepEqual(before.Allocated, after.Allocated) ||
		!reflect.DeepEqual(before.Reservations, after.Reservations) ||
		len(after.Grants) != 1 || len(before.Grants) != 1 || after.Grants[0].ID != before.Grants[0].ID ||
		after.Grants[0].State != "consumed" {
		t.Fatal("stock Delete changed the original native binding or retained charge")
	}
	p.owner.mu.Lock()
	creates, bootstraps, starts, unexpected := p.owner.createCalls, p.owner.bootstrapCalls, p.owner.startCalls, p.owner.unexpectedMutations
	p.owner.mu.Unlock()
	if creates != 1 || bootstraps != 1 || starts != 1 || unexpected != 0 || p.acknowledged.Load() != acks || p.creates.Load() != 2 {
		t.Fatal("refused Delete caused native mutation, acknowledged cleanup, or issued a replacement CREATE")
	}
	t.Logf("stock Delete: force=%v provider refusals=%d; original native binding and charge retained; zero native mutations", mode == forcedDelete, len(attempts))
}
