package nativecontrol

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGuardedDisposablePair(t *testing.T) {
	t.Run("exact fresh grant", func(t *testing.T) { guardedDisposablePair(t, false) })
	t.Run("committed grant response lost", func(t *testing.T) { guardedDisposablePair(t, true) })
}

func guardedDisposablePair(t *testing.T, loseAck bool) {
	t.Helper()
	ctx := t.Context()
	h := func(v string) string { return nativeidentity.Fingerprint([]byte(v)) }
	var d nativeidentity.Descriptor
	discovery, ctrl, owner := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != nativeidentity.Path {
			t.Error("unexpected discovery route")
			return
		}
		json.NewEncoder(w).Encode(d)
	}))
	domain := h("isolated domain")
	d = nativeidentity.Descriptor{DomainID: domain, PolicyDigest: h("policy"), OwnerServerLeaf: fingerprint(discovery.TLS), OwnerClientLeaf: fingerprint(owner), NativeServerKey: h("key"), NativeOrigin: h("garm-owned-domain/v1\x00" + domain), NativeScope: h("garm-owned-domain/v1\x00" + domain + "\x00default"), NativeServerName: "fixture", NativeServerVersion: "6.0.4"}
	b := admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	s, e := admission.OpenSQLite(filepath.Join(t.TempDir(), "lab.db"), admission.Config{Global: b, Hosts: map[string]admission.Host{"lab": {Budget: b, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}}, Pools: map[string]admission.Pool{"pool": {Budget: b, Hosts: []string{"lab"}}}, MaxObservationAge: time.Hour})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	fence, e := s.BeginReconciliation(ctx)
	if e != nil {
		t.Fatal(e)
	}
	obs, e := nativeidentity.Observe(ctx, nativeidentity.Configuration{Endpoint: discovery.URL, TLS: ctrl, DomainID: domain, PolicyDigest: d.PolicyDigest, OwnerServerLeaf: d.OwnerServerLeaf, OwnerClientLeaf: d.OwnerClientLeaf})
	if e != nil {
		t.Fatal(e)
	}
	host, e := admission.ObservedNativeHostBinding("lab", obs)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.BindHostIdentities(ctx, fence, []admission.HostBinding{host}); e != nil {
		t.Fatal(e)
	}
	host, e = s.LookupHostBinding(ctx, "lab")
	if e != nil {
		t.Fatal(e)
	}
	binding, e := s.EnrollNativeDomain(ctx, admission.NativeDomainSpec{Controller: "ctl", Host: "lab", HostBindingSequence: host.Sequence, DomainID: domain, PolicyDigest: d.PolicyDigest, OwnerClientLeaf: d.OwnerClientLeaf, OwnerServerLeaf: d.OwnerServerLeaf}, obs)
	if e != nil {
		t.Fatal(e)
	}
	material, clientTrust, _ := testsupport.NativeTLS(t, http.NotFoundHandler())
	creds := material.TLS.Clone()
	creds.ClientCAs = discovery.TLS.ClientCAs.Clone()
	private, e := makeDisposableClaims(ctx, s, binding, creds, fingerprint(creds))
	if e != nil {
		t.Fatal(e)
	}
	ordinary, e := NewClaimServer(s, creds)
	if e != nil {
		t.Fatal(e)
	}
	serve := func(s *http.Server) *httptest.Server {
		v := httptest.NewUnstartedServer(s.Handler)
		v.TLS = s.TLSConfig
		v.StartTLS()
		t.Cleanup(v.Close)
		return v
	}
	var dropNext atomic.Bool
	original := private.Handler
	private.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != guardedCreateDispatchPath || !dropNext.CompareAndSwap(true, false) {
			original.ServeHTTP(w, r)
			return
		}
		// Invoke the real committed SQLite grant handler first, then drop
		// the test-only HTTP reply without forwarding any authorization.
		recorder := httptest.NewRecorder()
		original.ServeHTTP(recorder, r)
		if recorder.Code != http.StatusCreated {
			t.Errorf("lost-ack test did not reach a committed grant: %d", recorder.Code)
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Error("lost-ack fixture did not use HTTP/1")
			return
		}
		conn, _, err := hijacker.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	})
	guarded, normal := serve(private), serve(ordinary)
	status := func(srv *httptest.Server, cert *tls.Config, route string) int {
		tc := cert.Clone()
		tc.RootCAs = clientTrust.RootCAs.Clone()
		tr := &http.Transport{TLSClientConfig: tc, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		resp, e := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Post(srv.URL+route, "application/json", strings.NewReader("{}"))
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if status(guarded, owner, guardedCreateDispatchPath) != 400 || status(normal, owner, guardedCreateDispatchPath) != 404 || status(guarded, ctrl, guardedCreateDispatchPath) != 401 || status(guarded, owner, StartClaimPath) != 404 {
		t.Fatal("guarded CREATE registration or purpose boundary changed")
	}
	// Exercise a real first grant and rejected replay, not just route dispatch.
	if e = s.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{Host: "lab", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}}}); e != nil {
		t.Fatal(e)
	}
	auth := admission.StockProviderAuthority{Controller: "ctl", PoolID: "pool", ProviderName: "stock", ClientFingerprint: h("stock key")}
	execution := admission.ExecutionImage{Controller: "ctl", Flavor: "small", Image: "fixture", Fingerprint: h("image"), Type: "container", Profiles: []string{"runner"}, Arch: "amd64"}
	resources := admission.Resources{CPU: 1000, RAM: 1024, Disk: 1024, Runners: 1}
	bs, e := s.ReadBrokerGrantState(ctx)
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.IssueBrokerGrants(ctx, admission.BrokerGrantBatch{ID: h("batch"), ExpectedSequence: bs.Sequence, PolicyRevision: bs.Policy.Revision, Grants: []admission.BrokerGrantSpec{{Authority: auth, Host: "lab", HostBindingSequence: host.Sequence, Resources: resources, Execution: execution, ExpiresAt: time.Now().Add(time.Minute)}}})
	if e != nil {
		t.Fatal(e)
	}
	execution.Name = "fixture-one"
	plan, e := s.AdmitStockProviderPlacement(ctx, admission.PlacementRequest{Key: h("ctl\x00pool\x00fixture-one"), Pool: "pool", Resources: resources, Execution: execution, Hosts: []string{"lab"}, Strategy: "first_fit"}, auth, h("command"))
	if e != nil {
		t.Fatal(e)
	}
	trust := owner.Clone()
	trust.RootCAs = clientTrust.RootCAs.Clone()
	cl, e := NewClaimClient(ClaimConfiguration{Endpoint: guarded.URL, TLS: trust, ControllerServerLeaf: fingerprint(creds), OwnerClientLeaf: d.OwnerClientLeaf, DomainID: domain, PolicyDigest: d.PolicyDigest})
	if e != nil {
		t.Fatal(e)
	}
	defer cl.Close()
	reached := false
	_, e = s.ExecuteStockProviderDispatch(ctx, plan, host, auth, h("command"), func(ctx context.Context, permit admission.DispatchPermit) (admission.DispatchReceipt, error) {
		env, e := s.BindNativeExecution(ctx, permit, binding.Sequence, h("body"))
		if e != nil {
			return admission.DispatchReceipt{}, e
		}
		parent, e := cl.consume(ctx, env)
		if e != nil {
			return admission.DispatchReceipt{}, e
		}
		step, e := cl.step(ctx, parent, admission.NativeCreateStopped)
		if e != nil {
			return admission.DispatchReceipt{}, e
		}
		scope := h(strings.Join([]string{"native-owner-create-dispatch/v1", domain, d.NativeServerKey, d.NativeOrigin, d.NativeScope, d.PolicyDigest, d.OwnerServerLeaf}, "\x00"))
		dropNext.Store(loseAck)
		grantErr := cl.commitGuardedCreate(ctx, parent, step, scope)
		if (grantErr != nil) != loseAck || dropNext.Load() {
			t.Errorf("grant receipt did not match actual delivery outcome: %v", grantErr)
			return admission.DispatchReceipt{}, errors.New("unexpected fixture response")
		}
		if cl.commitGuardedCreate(ctx, parent, step, scope) == nil {
			t.Error("repeated final grant accepted")
		}
		if loseAck {
			status, err := s.GuardedCreateStopStatus(ctx, binding.Sequence)
			if err != nil || !status.GrantBurned {
				t.Fatal("lost grant acknowledgement did not retain durable ambiguity", status, err)
			}
			stopped, err := s.ChangeGuardedCreateStop(ctx, status, true)
			if err != nil || !stopped.Stopped || !stopped.GrantBurned {
				t.Fatal("stop incorrectly cleared ambiguous grant", stopped, err)
			}
			if _, err := s.ChangeGuardedCreateStop(ctx, stopped, false); err == nil {
				t.Fatal("lost grant acknowledgement incorrectly permitted resume")
			}
		}
		reached = true
		return admission.DispatchReceipt{}, errors.New("intentional end before any native dispatch")
	})
	if !errors.Is(e, admission.ErrDispatchUnknown) || !reached {
		t.Fatalf("first authenticated central grant not observed: %v", e)
	}
	wrong := binding
	wrong.Spec.PolicyDigest = h("other")
	if _, e = makeDisposableClaims(ctx, s, wrong, creds, fingerprint(creds)); e == nil {
		t.Fatal("substituted domain binding accepted")
	}
	if _, e = makeDisposableClaims(ctx, s, binding, creds, h("wrong-tls")); e == nil {
		t.Fatal("wrong central identity accepted")
	}
}
