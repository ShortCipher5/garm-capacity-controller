package gatewayrpc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
	common "github.com/cloudbase/garm-provider-common/params"
)

type blockedStockService struct {
	NativeStockService
	authority admission.StockProviderAuthority
}

func (s blockedStockService) AuthorizesStockAuthority(authority admission.StockProviderAuthority) bool {
	return authority == s.authority
}

func (s blockedStockService) DeleteStockProviderWithReason(context.Context, string, admission.StockProviderAuthority) (gateway.DeletionReceipt, gateway.NativeStockBlockedReason, error) {
	return gateway.DeletionReceipt{}, gateway.NativeStockBlockedPhysicalProof, gateway.ErrUnavailable
}

func TestGuardedStockDeleteReportsHeldReasonWithoutAcknowledgingRelease(t *testing.T) {
	var handler *StockHandler
	server, credentials, _ := rpcTLSRolesFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	fingerprint := sha256.Sum256(credentials.Certificates[0].Certificate[0])
	stock := blockedStockService{authority: admission.StockProviderAuthority{
		Controller: "controller", PoolID: "pool", ProviderName: "stock", ClientFingerprint: hex.EncodeToString(fingerprint[:]),
	}}
	var err error
	handler, err = NewStandaloneActiveNativeStockHandler(stock, []StockScope{{
		Controller: stock.authority.Controller, PoolID: stock.authority.PoolID,
		ProviderName: stock.authority.ProviderName, ClientFingerprint: stock.authority.ClientFingerprint,
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(server.URL, credentials)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	handle, err := stockhandle.New()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(NativeStockDeletionRequest{Controller: stock.authority.Controller, PoolID: stock.authority.PoolID, Handle: handle.String()})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+NativeStockDeletePath, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var result nativeStockDeleteBlocked
	if err := Decode(resp.Body, &result); err != nil || resp.StatusCode != http.StatusServiceUnavailable ||
		result.BlockedReason != gateway.NativeStockBlockedPhysicalProof || result.OperatorAction != result.BlockedReason.OperatorAction() || result.OperatorAction == "" {
		t.Fatalf("bad guarded hold response: status=%d reason=%q err=%v", resp.StatusCode, result.BlockedReason, err)
	}
	out, err := client.DeleteNativeStockProvider(t.Context(), NativeStockDeletionRequest{Controller: stock.authority.Controller, PoolID: stock.authority.PoolID, Handle: handle.String()})
	var hold *NativeStockDeleteHold
	if out.Outcome != "" || !errors.Is(err, ErrUnavailable) || !errors.As(err, &hold) || hold.Reason != gateway.NativeStockBlockedPhysicalProof {
		t.Fatalf("client lost authenticated hold or confirmed a release: %+v %v", out, err)
	}
}

func TestStockSeparateLeafAndExactPoolWire(t *testing.T) {
	f, b, store := facadeStore(t)
	var h *StockHandler
	server, credentials, other := rpcTLSRolesFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	sum := sha256.Sum256(credentials.Certificates[0].Certificate[0])
	fp := hex.EncodeToString(sum[:])
	scope := StockScope{Controller: "controller-a", PoolID: "pool-a", ProviderName: "stock-provider", ClientFingerprint: fp}
	state, e := store.ReadBrokerGrantState(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	binding, e := store.LookupHostBinding(context.Background(), "a")
	if e != nil {
		t.Fatal(e)
	}
	_, e = store.IssueBrokerGrants(context.Background(), admission.BrokerGrantBatch{ID: strings.Repeat("c", 64), ExpectedSequence: state.Sequence, PolicyRevision: state.Policy.Revision, Grants: []admission.BrokerGrantSpec{{Authority: admission.StockProviderAuthority{Controller: scope.Controller, PoolID: scope.PoolID, ProviderName: scope.ProviderName, ClientFingerprint: scope.ClientFingerprint}, Host: "a", HostBindingSequence: binding.Sequence, Resources: admission.Resources{CPU: 1000, RAM: 1024, Runners: 1}, Execution: admission.ExecutionImage{Controller: "controller-a", Flavor: "small", Image: "linux", Fingerprint: strings.Repeat("a", 64), Profiles: []string{"base"}, Type: "container", Arch: "amd64"}, ExpiresAt: time.Now().Add(time.Hour)}}})
	if e != nil {
		t.Fatal(e)
	}
	base, err := NewHandler(f, []string{strings.Repeat("a", 64)}, false)
	if err != nil {
		t.Fatal(err)
	}
	h, err = NewStockHandler(base, []StockScope{scope})
	if err != nil {
		t.Fatal(err)
	}
	collision, _ := NewHandler(f, []string{fp}, false)
	if _, e := NewStockHandler(collision, []StockScope{scope}); e == nil {
		t.Fatal("ordinary leaf reused")
	}
	client, e := NewClient(server.URL, credentials)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	input := bootstrap()
	input.RepoURL = "https://github.com/example/disposable"
	if _, e = client.CreateNativeStockProvider(context.Background(), input); e == nil || b.creates.Load() != 0 {
		t.Fatal("native CREATE crossed into the legacy handler", e)
	}
	for i := 0; i < 2; i++ {
		result, e := client.CreateStockProvider(context.Background(), input)
		if e != nil || result.ProviderID != input.Name {
			t.Fatal("legacy wire did not return the original named response", e)
		}
	}
	if b.creates.Load() != 1 {
		t.Fatal("wire replay redispatched")
	}
	input.PoolID = "pool-b"
	if _, e = client.CreateStockProvider(context.Background(), input); e == nil {
		t.Fatal("cross-pool accepted")
	}
	alien, e := NewClient(server.URL, other(4))
	if e != nil {
		t.Fatal(e)
	}
	defer alien.Close()
	input.PoolID = "pool-a"
	if _, e = alien.CreateStockProvider(context.Background(), input); e == nil {
		t.Fatal("CA-only peer accepted")
	}
	if _, e = client.Create(context.Background(), input); e == nil {
		t.Fatal("stock listener exposed prepared path")
	}
}

func TestStockCreateClientPinsRouteAndResponseShape(t *testing.T) {
	b := bootstrap()
	handle, err := stockhandle.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path, id string
		native, ok     bool
	}{
		{"legacy accepts name", legacyStockCreatePath, b.Name, false, true},
		{"legacy refuses handle", legacyStockCreatePath, handle.String(), false, false},
		{"native accepts handle", NativeStockCreatePath, handle.String(), true, true},
		{"native refuses name", NativeStockCreatePath, b.Name, true, false},
		{"native refuses malformed handle", NativeStockCreatePath, handle.String() + "=", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server, credentials, _ := rpcTLSRolesFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.RequestURI() != tc.path {
					t.Error("request crossed into the wrong CREATE route")
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if err := json.NewEncoder(w).Encode(common.ProviderInstance{ProviderID: tc.id, Name: b.Name, Status: common.InstanceRunning, OSType: b.OSType, OSArch: b.OSArch}); err != nil {
					t.Error(err)
				}
			}))
			client, err := NewClient(server.URL, credentials)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			create := client.CreateStockProvider
			if tc.native {
				create = client.CreateNativeStockProvider
			}
			result, err := create(t.Context(), b)
			if calls.Load() != 1 || (err == nil) != tc.ok || tc.ok && result.ProviderID != tc.id || !tc.ok && result.ProviderID != "" {
				t.Fatalf("unexpected response or fallback: %v / %q / %d calls", err, result.ProviderID, calls.Load())
			}
		})
	}
}
