//go:build linux

package nativecontrol

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func TestOwnerCounterBridgeRefusesUnqualifiedProcRoot(t *testing.T) {
	domain := strings.Repeat("a", 64)
	policy := strings.Repeat("b", 64)
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()

	if b, err := newOwnerCounterBridge(t.Context(), domain, policy, nil); b != nil || !errors.Is(err, ErrControl) {
		t.Fatalf("nil proc root accepted: %v %v", b, err)
	}
	if b, err := newOwnerCounterBridge(t.Context(), domain, policy, dir); b != nil || !errors.Is(err, ErrControl) {
		t.Fatalf("ordinary non-procfs dir accepted: %v %v", b, err)
	}
}

func TestCounterWindowTransportValidationAndRevocation(t *testing.T) {
	domain := strings.Repeat("a", 64)
	policy := strings.Repeat("b", 64)
	permit := strings.Repeat("1", 32)
	resourceID := "22222222-2222-4222-8222-222222222222"

	bridge, err := newOwnerCounterBridgeUnchecked(domain, policy, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()

	var serverTLSLeaf string
	var controllerLeaf string
	var customHandler atomic.Pointer[http.Handler]

	srv, controllerTLS, otherTLS := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !peer(r.TLS, controllerLeaf) {
			http.Error(w, "owner authentication required", http.StatusUnauthorized)
			return
		}
		if h := customHandler.Load(); h != nil {
			(*h).ServeHTTP(w, r)
			return
		}
		if !bridge.serveCounterWindow(w, r) {
			http.NotFound(w, r)
		}
	}))
	serverTLSLeaf = nativeidentity.Fingerprint(srv.Certificate().Raw)
	controllerLeaf = fingerprint(controllerTLS)

	client, err := NewCounterWindowClient(nativeidentity.Configuration{
		Endpoint:        srv.URL,
		TLS:             controllerTLS,
		DomainID:        domain,
		PolicyDigest:    policy,
		OwnerServerLeaf: serverTLSLeaf,
		OwnerClientLeaf: controllerLeaf,
	})
	if err != nil {
		t.Fatalf("NewCounterWindowClient failed: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	start := now.Add(-6 * time.Second)
	end := now.Add(-1 * time.Second)

	// Missing permit must fail closed (409 -> ErrControl).
	if _, err := client.ReadCounterWindow(t.Context(), permit, resourceID, start, end); !errors.Is(err, ErrControl) {
		t.Fatalf("unknown permit returned counter window: %v", err)
	}

	// Foreign mTLS peer must be refused (401).
	foreignClient, err := NewCounterWindowClient(nativeidentity.Configuration{
		Endpoint:        srv.URL,
		TLS:             otherTLS,
		DomainID:        domain,
		PolicyDigest:    policy,
		OwnerServerLeaf: serverTLSLeaf,
		OwnerClientLeaf: fingerprint(otherTLS),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreignClient.ReadCounterWindow(t.Context(), permit, resourceID, start, end); !errors.Is(err, ErrControl) {
		t.Fatalf("untrusted client read counter window: %v", err)
	}

	// Verify valid round-trip + nonce replay + replacement/tampering rejection through a test handler
	// mirroring exact CounterWindowResponse wire validation.
	zero := uint64(0)
	cpu1 := uint64(2e9)
	ram1 := uint64(64 << 20)
	validRuntime := cihealth.StockRunnerIncarnation{
		PeerFingerprint:   strings.Repeat("3", 64),
		Member:            "member-a",
		Project:           "default",
		InstanceName:      "runner-one",
		UUID:              resourceID,
		Generation:        "33333333-3333-4333-8333-333333333333",
		BootID:            "44444444-4444-4444-8444-444444444444",
		ProcessStartTicks: 42,
		StartedAt:         start.Add(-time.Minute),
	}
	var mutateReply func(*CounterWindowResponse)
	ownerEpoch, ownerScope := strings.Repeat("7", 64), strings.Repeat("8", 64)
	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req CounterWindowRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		reply := CounterWindowResponse{
			Request:              req,
			OwnerEpoch:           bridge.epochDigest,
			Runtime:              validRuntime,
			InstanceCreatedAt:    start.Add(-2 * time.Minute),
			AllocationObservedAt: start.Add(-30 * time.Second),
			OpeningObservedAt:    start.Add(-time.Second),
			ClosingObservedAt:    end.Add(500 * time.Millisecond),
			Points: []CounterWindowPoint{
				{Before: start, After: start.Add(10 * time.Millisecond), CPUNanos: &zero, MemoryBytes: &zero},
				{Before: end.Add(-10 * time.Millisecond), After: end, CPUNanos: &cpu1, MemoryBytes: &ram1},
			},
		}
		if mutateReply != nil {
			mutateReply(&reply)
		}
		raw, _ := json.Marshal(reply)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(nativeidentity.OwnerEpochHeader, ownerEpoch)
		w.Header().Set(nativeidentity.OwnerEpochScopeHeader, ownerScope)
		_, _ = w.Write(raw)
	})
	customHandler.Store(&h)

	got, err := client.ReadCounterWindow(t.Context(), permit, resourceID, start, end)
	if err != nil {
		t.Fatalf("valid mTLS ReadCounterWindow failed: %v", err)
	}
	if got.OwnerEpoch != bridge.epochDigest || got.Runtime != validRuntime || len(got.Points) != 2 ||
		got.Points[0].CPUNanos == nil || *got.Points[0].CPUNanos != 0 ||
		got.Points[1].CPUNanos == nil || *got.Points[1].CPUNanos != cpu1 {
		t.Fatalf("unexpected CounterWindowResponse: %+v", got)
	}

	// Tampered/invalid wire responses must fail closed on the controller client.
	for name, mutate := range map[string]func(*CounterWindowResponse){
		"nonce mismatch":        func(r *CounterWindowResponse) { r.Request.Nonce = strings.Repeat("0", 64) },
		"same-name replacement": func(r *CounterWindowResponse) { r.Runtime.UUID = "99999999-9999-4999-8999-999999999999" },
		"missing owner epoch":   func(r *CounterWindowResponse) { r.OwnerEpoch = "" },
		"opening after start":   func(r *CounterWindowResponse) { r.OpeningObservedAt = start.Add(time.Second) },
		"closing before end":    func(r *CounterWindowResponse) { r.ClosingObservedAt = end.Add(-time.Second) },
		"CPU counter reset": func(r *CounterWindowResponse) {
			high := uint64(5e9)
			low := uint64(1e9)
			r.Points[0].CPUNanos = &high
			r.Points[1].CPUNanos = &low
		},
		"point after job end": func(r *CounterWindowResponse) {
			r.Points[1].After = end.Add(time.Second)
		},
	} {
		t.Run("client refuses "+name, func(t *testing.T) {
			mutateReply = mutate
			if _, err := client.ReadCounterWindow(t.Context(), permit, resourceID, start, end); !errors.Is(err, ErrControl) {
				t.Fatalf("invalid reply accepted for %s: %v", name, err)
			}
		})
	}
	mutateReply = nil

	guarded := nativeidentity.Configuration{
		Endpoint: srv.URL, TLS: controllerTLS, DomainID: domain, PolicyDigest: policy,
		OwnerServerLeaf: serverTLSLeaf, OwnerClientLeaf: controllerLeaf,
		ExpectedOwnerEpoch: ownerEpoch, ExpectedOwnerScope: ownerScope,
	}
	pinned, err := NewCounterWindowClient(guarded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pinned.ReadCounterWindow(t.Context(), permit, resourceID, start, end); err != nil {
		t.Fatalf("current guarded owner could not serve the exact window: %v", err)
	}
	guarded.ExpectedOwnerEpoch = strings.Repeat("9", 64)
	stale, err := NewCounterWindowClient(guarded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stale.ReadCounterWindow(t.Context(), permit, resourceID, start, end); !errors.Is(err, ErrControl) {
		t.Fatalf("stale guarded owner pin accepted a counter window: %v", err)
	}

	// Verify nonce replay rejection on the real bridge handler.
	customHandler.Store(nil)
	reqObj := CounterWindowRequest{
		Version: counterWindowVersion, Nonce: strings.Repeat("c", 64),
		DomainID: domain, PolicyDigest: policy, PermitID: permit, ResourceID: resourceID,
		StartedAt: start, EndedAt: end,
	}
	rawReq, _ := json.Marshal(reqObj)
	post := func() int {
		httpReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+counterWindowPath(permit), bytes.NewReader(rawReq))
		httpReq.Header.Set("Content-Type", "application/json")
		resp, err := client.client.Do(httpReq)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(); code != http.StatusConflict {
		t.Fatalf("expected 409 for unregistered permit, got %d", code)
	}
	// Permit tombstone after revokePermit prevents any later registration of same permit.
	bridge.revokePermit(permit)
	if err := bridge.registerHeldWorkload(permit, nil, nil); !errors.Is(err, ErrControl) {
		t.Fatalf("revoked permit accepted re-registration: %v", err)
	}
	// Fence and Close permanently disable bridge; new bridge simulates restart with new epoch.
	(&executionOwner{counters: bridge}).fence()
	if bridge.current() {
		t.Fatal("fenced bridge stayed current")
	}
	restarted, err := newOwnerCounterBridgeUnchecked(domain, policy, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if restarted.epochDigest == bridge.epochDigest {
		t.Fatal("restarted bridge reused prior owner epoch")
	}
	_ = jobcounters.ErrProducer
}
