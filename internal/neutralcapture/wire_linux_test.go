//go:build linux

package neutralcapture

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

const (
	neutralFixtureCgroupDevice uint64 = 7
	neutralFixtureCgroupInode  uint64 = 1234
)

func neutralWireFixture() (Request, Expectation, time.Time) {
	h := func(x string) string { return strings.Repeat(x, 64) }
	scope := Scope{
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
	r := Request{
		Version: Version, Scope: scope, StartedAt: wireTime(0), SealedAt: wireTime(60),
		Points: []Point{
			{Device: neutralFixtureCgroupDevice, Inode: neutralFixtureCgroupInode, Before: wireTime(1), After: wireTime(2), CPU: &cpu, RAM: &mem},
			{Device: neutralFixtureCgroupDevice, Inode: neutralFixtureCgroupInode, Before: wireTime(31), After: wireTime(32), CPU: &cpu2},
			{Device: neutralFixtureCgroupDevice, Inode: neutralFixtureCgroupInode, Before: wireTime(58), After: wireTime(59), RAM: &mem},
		},
	}
	return r, Expectation{Scope: scope, CgroupDevice: neutralFixtureCgroupDevice, CgroupInode: neutralFixtureCgroupInode, LaunchNotBefore: began.Add(-time.Second),
		StopClaimedAt: began.Add(61 * time.Second), StopSettledAt: began.Add(62 * time.Second)}, began.Add(80 * time.Second)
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
	leaf := sha256.Sum256(owner.Certificates[0].Certificate[0])
	return handshake(owner), handshake(controller), hex.EncodeToString(leaf[:])
}

func TestNeutralWireRequiresOwnerAndCanonicalNeutralPayload(t *testing.T) {
	owner, otherVerified, leaf := neutralWireTLSFixture(t)
	req, want, now := neutralWireFixture()
	want.OwnerLeaf = leaf
	marshal := func(r Request) []byte {
		t.Helper()
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	body := marshal(req)
	out, err := Validate(body, &owner, want, now)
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
		{"duplicate key", bytes.Replace(body, []byte(`"scope"`), []byte(`"version":"`+Version+`","scope"`), 1), &owner},
		{"leading whitespace", append([]byte(" "), body...), &owner},
		{"trailing document", append(bytes.Clone(body), []byte("{}")...), &owner},
		{"legacy capture without identity contract", bytes.Replace(body, []byte(Version), []byte("native-neutral-capture/v1"), 1), &owner},
		{"missing inode field", bytes.Replace(body, []byte(`,"cgroup_inode":1234`), nil, 1), &owner},
		{"oversize", bytes.Repeat([]byte{0}, MaxBodyBytes+1), &owner},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, e := Validate(tc.raw, tc.peer, want, now); e == nil || len(got.Points) != 0 {
				t.Fatal("accepted an unqualified peer or wire shape")
			}
		})
	}

	for _, tc := range []struct {
		name string
		mut  func(*Request)
	}{
		{"same launch, replacement cgroup", func(r *Request) {
			for i := range r.Points {
				r.Points[i].Inode++
			}
		}},
		{"cgroup switches mid-capture", func(r *Request) { r.Points[1].Inode++ }},
		{"same inode on different device", func(r *Request) { r.Points[1].Device++ }},
		{"unknown inode", func(r *Request) { r.Points[0].Inode = 0 }},
		{"replacement boot", func(r *Request) { r.Scope.BootID = r.Scope.ResourceID }},
		{"replacement init", func(r *Request) { r.Scope.InitStartTicks++ }},
		{"replacement enrollment", func(r *Request) { r.Scope.DomainBindingSequence++ }},
		{"replacement epoch", func(r *Request) { r.Scope.ReconciliationEpoch++ }},
		{"replacement stock row", func(r *Request) { r.Scope.StockInstanceID = r.Scope.BootID }},
		{"replacement stock pool", func(r *Request) { r.Scope.StockPoolID = r.Scope.BootID }},
		{"replacement runner", func(r *Request) { r.Scope.RunnerAgentID++ }},
		{"misbound parent claim", func(r *Request) { r.Scope.ParentClaimID = r.Scope.EnvelopeDigest }},
		{"misbound permit", func(r *Request) { r.Scope.PermitID = strings.Repeat("4", 32) }},
		{"misbound STOP operation", func(r *Request) { r.Scope.StopOperationID = r.Scope.ResourceID }},
		{"misbound STOP claim", func(r *Request) { r.Scope.StopClaimID = r.Scope.EnvelopeDigest }},
		{"sealed at STOP", func(r *Request) { r.SealedAt = want.StopClaimedAt.Format(time.RFC3339Nano) }},
		{"non-canonical time", func(r *Request) { r.StartedAt = strings.Replace(r.StartedAt, "Z", "+00:00", 1) }},
		{"reset CPU", func(r *Request) { x, y := uint64(1), uint64(0); r.Points[0].CPU = &x; r.Points[1].CPU = &y }},
		{"overlapping samples", func(r *Request) { r.Points[1].Before = r.Points[0].Before }},
		{"missing counters", func(r *Request) { r.Points[1].CPU = nil }},
		{"too few points", func(r *Request) { r.Points = r.Points[:1] }},
		{"too many points", func(r *Request) { r.Points = make([]Point, maxPoints+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := req
			r.Points = append([]Point(nil), req.Points...)
			tc.mut(&r)
			if _, e := Validate(marshal(r), &owner, want, now); e == nil {
				t.Fatal("accepted an unrelated or discontinuous capture")
			}
		})
	}

	missingWitness := want
	missingWitness.CgroupInode = 0
	if _, err := Validate(body, &owner, missingWitness, now); err == nil {
		t.Fatal("accepted a capture without independent guarded CREATE cgroup identity")
	}

	for _, ts := range []time.Time{want.StopClaimedAt, now.Add(sealLifetime), owner.PeerCertificates[0].NotAfter} {
		if _, err := Validate(body, &owner, want, ts); err == nil {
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
	want.OwnerLeaf = leaf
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
	if _, e := Validate(differentBody, &owner, want, now); e != nil {
		t.Fatal("second body must be independently valid for one-shot check")
	}

	var mu sync.Mutex
	slots := map[string]bool{}
	consume := func(b []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		c, e := Validate(b, &owner, want, now)
		if e != nil || slots[want.Scope.PermitID] {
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
