//go:build linux

package nativecontrol

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func neutralWireFixture() (neutralWireRequest, neutralWireExpectation, time.Time) {
	h := func(x string) string { return strings.Repeat(x, 64) }
	scope := neutralWireScope{
		PermitID: strings.Repeat("a", 32), ParentClaimID: h("b"), EnvelopeDigest: h("c"), DomainID: h("d"),
		PolicyDigest: h("e"), ReconciliationEpoch: 7, DomainBindingSequence: 8,
		ResourceID: "ab0def11-2222-3333-4444-555555555555", BootID: "cc0def11-2222-3333-4444-555555555555", InitStartTicks: 9,
		ManifestDigest: h("f"), StockSourceIdentity: h("1"),
		StockPoolID: "ac0def11-2222-3333-4444-555555555555", StockInstanceID: "ad0def11-2222-3333-4444-555555555555",
		RunnerAgentID: 21, StopClaimID: h("2"), StopIntentDigest: h("3"), StopOperationID: "dd0def11-2222-3333-4444-555555555555",
	}
	began := time.Now().UTC().Round(time.Second).Add(-80 * time.Second)
	wireTime := func(s int) string { return began.Add(time.Duration(s) * time.Second).Format(time.RFC3339Nano) }
	cpu, mem, cpu2 := uint64(0), uint64(0), uint64(30_000_000_000)
	r := neutralWireRequest{
		Version: neutralWireVersion, Scope: scope, StartedAt: wireTime(0), SealedAt: wireTime(60),
		Points: []neutralWirePoint{
			{Before: wireTime(1), After: wireTime(2), CPU: &cpu, RAM: &mem},
			{Before: wireTime(31), After: wireTime(32), CPU: &cpu2},
			{Before: wireTime(58), After: wireTime(59), RAM: &mem},
		},
	}
	return r, neutralWireExpectation{scope: scope, launchNotBefore: began.Add(-time.Second),
		stopClaimedAt: began.Add(61 * time.Second), stopSettledAt: began.Add(62 * time.Second)}, began.Add(80 * time.Second)
}

// The server has no application routes; only this test asks for listener
// connection state from two actual verified mTLS peers from the same CA.
func neutralWireTLSFixture(t *testing.T) (tls.ConnectionState, tls.ConnectionState, string) {
	t.Helper()
	states := make(chan tls.ConnectionState, 2)
	server, controller, owner := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		states <- *r.TLS
		w.WriteHeader(http.StatusNoContent)
	}))
	handshake := func(config *tls.Config) tls.ConnectionState {
		transport := &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}
		t.Cleanup(transport.CloseIdleConnections)
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			t.Fatal(response.StatusCode)
		}
		select {
		case state := <-states:
			return state
		default:
			t.Fatal("test server failed to observe TLS state")
			return tls.ConnectionState{}
		}
	}
	return handshake(owner), handshake(controller), fingerprint(owner)
}

func TestNeutralWireRequiresOwnerAndCanonicalNeutralPayload(t *testing.T) {
	owner, otherVerified, leaf := neutralWireTLSFixture(t)
	req, want, now := neutralWireFixture()
	want.ownerLeaf = leaf
	marshal := func(r neutralWireRequest) []byte {
		t.Helper()
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	body := marshal(req)
	out, err := checkNeutralWire(body, &owner, want, now)
	if err != nil || out.Scope != req.Scope || len(out.Points) != 3 || out.Points[0].CPU == nil || *out.Points[0].CPU != 0 {
		t.Fatalf("valid same-leaf neutral series was rejected: %v", err)
	}

	missingChain := owner
	missingChain.VerifiedChains = nil
	for _, tc := range []struct {
		name string
		raw  []byte
		peer *tls.ConnectionState
	}{
		{"no TLS", body, nil},
		{"same CA wrong role", body, &otherVerified},
		{"no verified chain", body, &missingChain},
		{"unknown job field", bytes.Replace(body, []byte(`"started_at"`), []byte(`"job_id":1,"started_at"`), 1), &owner},
		{"truncated/raw-extra", bytes.Replace(body, []byte(`"points"`), []byte(`"truncated":true,"points"`), 1), &owner},
		{"duplicate key", bytes.Replace(body, []byte(`"scope"`), []byte(`"version":"native-neutral-capture/v1","scope"`), 1), &owner},
		{"leading whitespace", append([]byte(" "), body...), &owner},
		{"trailing document", append(bytes.Clone(body), []byte("{}")...), &owner},
		{"oversize", bytes.Repeat([]byte{0}, neutralWireLimit+1), &owner},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, e := checkNeutralWire(tc.raw, tc.peer, want, now); e == nil || len(got.Points) != 0 {
				t.Fatal("accepted an unqualified peer or wire shape")
			}
		})
	}

	for _, tc := range []struct {
		name string
		mut  func(*neutralWireRequest)
	}{
		{"replacement boot", func(r *neutralWireRequest) { r.Scope.BootID = r.Scope.ResourceID }},
		{"replacement init", func(r *neutralWireRequest) { r.Scope.InitStartTicks++ }},
		{"replacement enrollment", func(r *neutralWireRequest) { r.Scope.DomainBindingSequence++ }},
		{"replacement epoch", func(r *neutralWireRequest) { r.Scope.ReconciliationEpoch++ }},
		{"replacement stock row", func(r *neutralWireRequest) { r.Scope.StockInstanceID = r.Scope.BootID }},
		{"replacement stock pool", func(r *neutralWireRequest) { r.Scope.StockPoolID = r.Scope.BootID }},
		{"replacement runner", func(r *neutralWireRequest) { r.Scope.RunnerAgentID++ }},
		{"misbound parent claim", func(r *neutralWireRequest) { r.Scope.ParentClaimID = r.Scope.EnvelopeDigest }},
		{"misbound permit", func(r *neutralWireRequest) { r.Scope.PermitID = strings.Repeat("4", 32) }},
		{"misbound STOP operation", func(r *neutralWireRequest) { r.Scope.StopOperationID = r.Scope.ResourceID }},
		{"misbound STOP claim", func(r *neutralWireRequest) { r.Scope.StopClaimID = r.Scope.EnvelopeDigest }},
		{"sealed at STOP", func(r *neutralWireRequest) { r.SealedAt = want.stopClaimedAt.Format(time.RFC3339Nano) }},
		{"non-canonical time", func(r *neutralWireRequest) { r.StartedAt = strings.Replace(r.StartedAt, "Z", "+00:00", 1) }},
		{"reset CPU", func(r *neutralWireRequest) { x, y := uint64(1), uint64(0); r.Points[0].CPU = &x; r.Points[1].CPU = &y }},
		{"overlapping samples", func(r *neutralWireRequest) { r.Points[1].Before = r.Points[0].Before }},
		{"missing counters", func(r *neutralWireRequest) { r.Points[1].CPU = nil }},
		{"too few points", func(r *neutralWireRequest) { r.Points = r.Points[:1] }},
		{"too many points", func(r *neutralWireRequest) { r.Points = make([]neutralWirePoint, neutralWirePoints+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := req
			r.Points = append([]neutralWirePoint(nil), req.Points...)
			tc.mut(&r)
			if _, e := checkNeutralWire(marshal(r), &owner, want, now); e == nil {
				t.Fatal("accepted an unrelated or discontinuous capture")
			}
		})
	}

	for _, ts := range []time.Time{want.stopClaimedAt, now.Add(ownerSealLifetime), owner.PeerCertificates[0].NotAfter} {
		if _, err := checkNeutralWire(body, &owner, want, ts); err == nil {
			t.Fatal("accepted pending, expired or credential-expired observation")
		}
	}
}

// The mutex is an offline model only. Production has no in-memory receiver,
// retries, or routes: qualification plus insert-once must share one durable
// ledger transaction, keyed by the canonical allocation permit alone.
func TestNeutralWireFixtureDurableSlotSemantics(t *testing.T) {
	owner, _, leaf := neutralWireTLSFixture(t)
	r, want, now := neutralWireFixture()
	want.ownerLeaf = leaf
	good, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Points[2].RAM = new(uint64)
	*r.Points[2].RAM = 31
	differentBody, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, e := checkNeutralWire(differentBody, &owner, want, now); e != nil {
		t.Fatal("second body must be independently valid for one-shot check")
	}

	var mu sync.Mutex
	slots := map[string]bool{}
	consume := func(b []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		c, e := checkNeutralWire(b, &owner, want, now)
		if e != nil || slots[want.scope.PermitID] {
			return false
		}
		slots[c.Scope.PermitID] = true
		return true
	}
	if consume(append(bytes.Clone(good), '\n')) {
		t.Fatal("invalid submission consumed the slot")
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := range 20 {
		data := good
		if i%2 == 0 {
			data = differentBody
		}
		wg.Go(func() {
			if consume(data) {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 || consume(good) || consume(differentBody) {
		t.Fatal("not exactly one accepted body for the original permit")
	}
}
