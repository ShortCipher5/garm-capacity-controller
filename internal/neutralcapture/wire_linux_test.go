//go:build linux

package neutralcapture

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/neutralcapture/contract"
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
	began := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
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

func TestNeutralWireRequiresOwnerAndCanonicalNeutralPayload(t *testing.T) {
	req, want, now := neutralWireFixture()
	owner, otherVerified, leaf := neutralWireTLSFixture(t, now)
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

func TestNeutralWireNormalizesNothing(t *testing.T) {
	body, want, peer, now := neutralWireLexicalFixture(t)
	var decoded Request
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	qualified, err := Validate(body, &peer, want, now)
	if err != nil || !reflect.DeepEqual(decoded, qualified) {
		t.Fatalf("original canonical fixture refused: %v", err)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil {
		t.Fatal(err)
	}
	reordered, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		raw  []byte
	}{
		{"case-folded field name", bytes.Replace(body, []byte("\"scope\":"), []byte("\"Scope\":"), 1)},
		{"escaped field spelling", bytes.Replace(body, []byte("\"scope\":"), []byte("\"sc\\u006fpe\":"), 1)},
		{"escaped permit spelling", bytes.Replace(body, []byte("\"permit_id\":\"a"), []byte("\"permit_id\":\"\\u0061"), 1)},
		{"reordered object", reordered},
		{"missing explicit empty RAM slot", bytes.Replace(body, []byte(",\"ram_bytes\":null"), nil, 1)},
		{"missing explicit empty CPU slot", bytes.Replace(body, []byte("\"cpu_ns\":null,"), nil, 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if bytes.Equal(body, tc.raw) {
				t.Fatal("fixture mutation was not applied")
			}
			var ordinary Request
			if err := json.Unmarshal(tc.raw, &ordinary); err != nil || !reflect.DeepEqual(decoded, ordinary) {
				t.Fatalf("control must be an alias accepted by ordinary typed Go decoding: %v", err)
			}
			requireNeutralWireRefusal(t, tc.raw, peer, want, now)
		})
	}
}

func TestNeutralWireKeepsUnsignedExactAndNullable(t *testing.T) {
	body, want, peer, now := neutralWireLexicalFixture(t)
	got, err := Validate(body, &peer, want, now)
	if err != nil {
		t.Fatal(err)
	}
	a, b, c := got.Points[0], got.Points[1], got.Points[2]
	if a.CPU == nil || *a.CPU != 0 || a.RAM != nil ||
		b.CPU == nil || *b.CPU != ^uint64(0) || b.RAM == nil || *b.RAM != 0 ||
		c.CPU != nil || c.RAM == nil || *c.RAM != 9007199254740993 {
		t.Fatal("typed counter data lost zero/null semantics or exact integer precision")
	}
	for _, literal := range []string{"-0", "0e0", "0.0", "\"0\"", "18446744073709551616"} {
		t.Run(literal, func(t *testing.T) {
			forged := bytes.Replace(body, []byte("\"cpu_ns\":0,"), []byte("\"cpu_ns\":"+literal+","), 1)
			if bytes.Equal(body, forged) {
				t.Fatal("counter fixture mutation was not applied")
			}
			requireNeutralWireRefusal(t, forged, peer, want, now)
		})
	}
}

func TestNeutralWireEnforcesExactContractPointLimit(t *testing.T) {
	body, want, peer, now := neutralWireLexicalFixture(t)
	var req Request
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	start, err := time.Parse(time.RFC3339Nano, req.StartedAt)
	if err != nil {
		t.Fatal(err)
	}
	const protocolV2Limit = 241
	if contract.MaxAllocationWindowPoints != protocolV2Limit {
		t.Fatal("versioned neutral receipt point cap changed")
	}
	points := make([]Point, 0, protocolV2Limit+1)
	for i := 0; i <= protocolV2Limit; i++ {
		before := start.Add(time.Duration(i) * 2 * time.Millisecond)
		n := uint64(i)
		points = append(points, Point{
			Device: want.CgroupDevice, Inode: want.CgroupInode, CPU: &n,
			Before: before.Format(time.RFC3339Nano), After: before.Add(time.Millisecond).Format(time.RFC3339Nano),
		})
	}
	req.Points = points[:protocolV2Limit]
	maximum, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Validate(maximum, &peer, want, now)
	if err != nil || len(got.Points) != protocolV2Limit {
		t.Fatalf("protocol maximum refused for a fully valid sequence: %v", err)
	}
	req.Points = points
	tooMany, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(tooMany) > MaxBodyBytes {
		t.Fatal("control must violate only the v2 point limit, not the body cap")
	}
	requireNeutralWireRefusal(t, tooMany, peer, want, now)
}

func requireNeutralWireRefusal(t *testing.T, raw []byte, peer tls.ConnectionState, want Expectation, now time.Time) {
	t.Helper()
	got, err := Validate(raw, &peer, want, now)
	if err == nil || !reflect.DeepEqual(Request{}, got) {
		t.Fatalf("refusal exposed candidate fields: %v", err)
	}
}

// These extreme values verify exact encoding, not realistic sizing.
func neutralWireLexicalFixture(t *testing.T) ([]byte, Expectation, tls.ConnectionState, time.Time) {
	t.Helper()
	req, want, now := neutralWireFixture()
	owner, _, leaf := neutralWireTLSFixture(t, now)
	want.OwnerLeaf = leaf
	max := ^uint64(0)
	large := uint64(9007199254740993)
	zero := uint64(0)
	req.Points[0].RAM = nil
	req.Points[1].CPU, req.Points[1].RAM = &max, &zero
	req.Points[2].RAM = &large
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return raw, want, owner, now
}

// Exercise a real TLS handshake entirely through in-memory pipes. There is no
// listener, socket endpoint, production credential, or exported fixture role.
func neutralWireTLSFixture(t *testing.T, now time.Time) (tls.ConnectionState, tls.ConnectionState, string) {
	t.Helper()
	rootPublic, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, ca, ca, rootPublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	leaf := func(serial int64, dns string, usage x509.ExtKeyUsage) tls.Certificate {
		public, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
			DNSNames: []string{dns}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, root, public, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}

	returnState := func(clientCert tls.Certificate) tls.ConnectionState {
		serverRaw, clientRaw := net.Pipe()
		defer serverRaw.Close()
		defer clientRaw.Close()
		at := func() time.Time { return now }
		server := tls.Server(serverRaw, &tls.Config{
			Time: at, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
			Certificates: []tls.Certificate{leaf(2, "neutral-fixture.invalid", x509.ExtKeyUsageServerAuth)},
		})
		client := tls.Client(clientRaw, &tls.Config{
			Time: at, MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "neutral-fixture.invalid",
			Certificates: []tls.Certificate{clientCert},
		})
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		serverErr := make(chan error, 1)
		go func() { serverErr <- server.HandshakeContext(ctx) }()
		if err := client.HandshakeContext(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}
		state := server.ConnectionState()
		if !state.HandshakeComplete || len(state.PeerCertificates) != 1 || len(state.VerifiedChains) == 0 {
			t.Fatal("in-memory TLS did not verify fixture owner")
		}
		return state
	}
	owner := returnState(leaf(3, "owner-fixture.invalid", x509.ExtKeyUsageClientAuth))
	other := returnState(leaf(4, "controller-fixture.invalid", x509.ExtKeyUsageClientAuth))
	digest := sha256.Sum256(owner.PeerCertificates[0].Raw)
	return owner, other, hex.EncodeToString(digest[:])
}
