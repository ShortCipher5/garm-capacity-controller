package gatewayrpc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestStockSeparateLeafAndExactPoolWire(t *testing.T) {
	f, b, store := facadeStore(t)
	var h *StockHandler
	var base *Handler
	server, credentials, other := rpcTLSRolesFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/stock/create" {
			h.ServeHTTP(w, r)
		} else {
			base.ServeHTTP(w, r)
		}
	}))
	sum := sha256.Sum256(credentials.Certificates[0].Certificate[0])
	fp := hex.EncodeToString(sum[:])
	scope := StockScope{Controller: "controller-a", PoolID: "pool-a", ProviderName: "stock-provider", ClientFingerprint: fp}
	ordinary := other(5)
	ordinaryFP := sha256.Sum256(ordinary.Certificates[0].Certificate[0])
	var err error
	base, err = NewHandler(f, []string{hex.EncodeToString(ordinaryFP[:])}, true)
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
	// Separate authenticated create and lifecycle roles are used by the stock
	// plugin. A refusal before dispatch is not a deletion receipt, even when
	// the same stock invocation becomes eligible after the next grant.
	lifecycle, e := NewClient(server.URL, ordinary)
	if e != nil {
		t.Fatal(e)
	}
	defer lifecycle.Close()
	if _, err := client.CreateStockProvider(context.Background(), input); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("ungranted create must remain unavailable: %v", err)
	}
	if _, err := lifecycle.Delete(context.Background(), DeletionRequest{Controller: scope.Controller, PoolID: input.PoolID, Name: input.Name}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no authoritative cleanup receipt was recorded: %v", err)
	}
	snapshot, err := store.Snapshot(context.Background())
	if err != nil || len(snapshot.Reservations) != 0 || b.creates.Load() != 0 {
		t.Fatalf("pre-dispatch refusal changed capacity or contacted Incus: %v", err)
	}
	state, e := store.ReadBrokerGrantState(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	// The stock plugin is allowed ONE request: do not simulate GARM retrying
	// Create after an error. Wait for its first admission denial before
	// issuing a grant, and prove it completes without a cleanup round-trip.
	waitCtx, stopWaiting := context.WithTimeout(context.Background(), 12*time.Second)
	defer stopWaiting()
	done := make(chan error, 1)
	go func() { _, e := client.CreateStockProvider(waitCtx, input); done <- e }()
	before := state.Sequence
	for state.Sequence == before {
		if waitCtx.Err() != nil {
			t.Fatal("wire call did not reach admission")
		}
		time.Sleep(10 * time.Millisecond)
		state, e = store.ReadBrokerGrantState(waitCtx)
		if e != nil {
			t.Fatal(e)
		}
	}
	if b.creates.Load() != 0 {
		t.Fatal("waiter dispatched before grant")
	}
	binding, e := store.LookupHostBinding(context.Background(), "a")
	if e != nil {
		t.Fatal(e)
	}
	_, e = store.IssueBrokerGrants(context.Background(), admission.BrokerGrantBatch{ID: strings.Repeat("c", 64), ExpectedSequence: state.Sequence, PolicyRevision: state.Policy.Revision, Grants: []admission.BrokerGrantSpec{{Authority: admission.StockProviderAuthority{Controller: scope.Controller, PoolID: scope.PoolID, ProviderName: scope.ProviderName, ClientFingerprint: scope.ClientFingerprint}, Host: "a", HostBindingSequence: binding.Sequence, Resources: admission.Resources{CPU: 1000, RAM: 1024, Runners: 1}, Execution: admission.ExecutionImage{Controller: "controller-a", Flavor: "small", Image: "linux", Fingerprint: strings.Repeat("a", 64), Profiles: []string{"base"}, Type: "container", Arch: "amd64"}, ExpiresAt: time.Now().Add(time.Hour)}}})
	if e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatalf("single stock create did not wait for grant: %v", e)
	}
	for i := 0; i < 2; i++ {
		if _, e = client.CreateStockProvider(context.Background(), input); e != nil {
			t.Fatal(e)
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
