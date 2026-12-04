package remotedisktelemetry

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/diskallocation"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func originalTestProofPin(server *httptest.Server) string {
	spki := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	return hex.EncodeToString(spki[:])
}

func originalTestRole(v byte) (key [32]byte) {
	for i := range key {
		key[i] = v
	}
	return key
}

func originalTestRoles() originalReaderRoles {
	return originalReaderRoles{incus: originalTestRole(0x11), sender: originalTestRole(0x22),
		display: originalTestRole(0x33), expires: time.Now().Add(time.Minute)}
}

// The synthetic Incus pin is intentionally not the proof route's TLS key.
func originalTestReceipt() diskallocation.Receipt {
	return diskallocation.Receipt{
		Controller:    "3f6f47d4-1f2a-4c2b-9a55-0d7e8f9a0b1c",
		Pool:          "8a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
		Host:          "incus-eu-1",
		Reservation:   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Operation:     "5b6c7d8e-9f0a-4b1c-8d2e-3f4a5b6c7d8e",
		StockInstance: "6c7d8e9f-0a1b-4c2d-9e3f-4a5b6c7d8e9f",
		Project:       "garm-pool-1",
		Instance:      "runner-7",
		UUID:          "7d8e9f0a-1b2c-4d3e-8f4a-5b6c7d8e9f0a",
		Generation:    "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
		Created:       time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		Server:        "incus-1",
		Version:       "6.0.4",
		ServerSPKI:    strings.Repeat("11", 32),
	}
}

func originalTestTrust(t *testing.T, trust *tls.Config) HTTPClientTrust {
	t.Helper()
	client, err := x509.ParseCertificate(trust.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return HTTPClientTrust{TLS: trust, ClientKeySHA256: sha256.Sum256(client.RawSubjectPublicKeyInfo)}
}

// originalTestRoute serves the producer's exact wire form and echoes the
// proof nonce, after checking the request shape the observer requires.
func originalTestRoute(t *testing.T, receipt func() diskallocation.Receipt) (*httptest.Server, HTTPClientTrust, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	server, trust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != diskallocation.Path || r.URL.RawQuery != "" ||
			r.ContentLength != 0 || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			t.Error("unexpected or unauthenticated receipt request")
			return
		}
		nonce := r.Header.Values("X-Disk-Proof-Nonce")
		if len(nonce) != 1 || !diskallocation.Hash(nonce[0]) {
			t.Error("missing or malformed proof nonce")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Disk-Proof-Nonce", nonce[0])
		_ = json.NewEncoder(w).Encode(receipt())
	}))
	return server, originalTestTrust(t, trust), &hits
}

func TestOriginalReaderReadsExactReceipt(t *testing.T) {
	var want diskallocation.Receipt
	server, trust, hits := originalTestRoute(t, func() diskallocation.Receipt { return want })
	want = originalTestReceipt()
	reader, err := newOriginalReader(server.URL, originalTestProofPin(server), want.Host, want.Reservation, trust, originalTestRoles())
	if err != nil {
		t.Fatal(err)
	}
	lease, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for range 2 {
		got, err := reader.read(lease)
		if err != nil || got != want {
			t.Fatalf("expected the exact original receipt: %+v %v", got, err)
		}
	}
	if hits.Load() != 2 {
		t.Fatal("unexpected backend requests", hits.Load())
	}
}

func TestOriginalReaderRejectsWrongPinBeforeAnyRequest(t *testing.T) {
	var want diskallocation.Receipt
	server, trust, hits := originalTestRoute(t, func() diskallocation.Receipt { return want })
	want = originalTestReceipt()
	reader, err := newOriginalReader(server.URL, strings.Repeat("ab", 32), want.Host, want.Reservation, trust, originalTestRoles())
	if err != nil {
		t.Fatal(err)
	}
	lease, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if got, err := reader.read(lease); !errors.Is(err, errOriginalReader) || got != (diskallocation.Receipt{}) {
		t.Fatal("wrong pinned peer accepted", err)
	}
	if hits.Load() != 0 {
		t.Fatal("request sent to a peer with the wrong SPKI pin")
	}
}

func TestOriginalReaderRejectsNonceEchoFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		echo func(w http.ResponseWriter, nonce string)
	}{
		{"missing echo", func(w http.ResponseWriter, nonce string) {}},
		{"different echo", func(w http.ResponseWriter, nonce string) {
			w.Header().Set("X-Disk-Proof-Nonce", strings.Repeat("cd", 32))
		}},
		{"duplicate echo", func(w http.ResponseWriter, nonce string) {
			w.Header().Add("X-Disk-Proof-Nonce", nonce)
			w.Header().Add("X-Disk-Proof-Nonce", nonce)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want diskallocation.Receipt
			var hits atomic.Int32
			server, rawTrust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				nonce := r.Header.Get("X-Disk-Proof-Nonce")
				w.Header().Set("Content-Type", "application/json")
				tc.echo(w, nonce)
				_ = json.NewEncoder(w).Encode(want)
			}))
			want = originalTestReceipt()
			reader, err := newOriginalReader(server.URL, originalTestProofPin(server), want.Host, want.Reservation, originalTestTrust(t, rawTrust), originalTestRoles())
			if err != nil {
				t.Fatal(err)
			}
			lease, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			if got, err := reader.read(lease); !errors.Is(err, errOriginalReader) || got != (diskallocation.Receipt{}) {
				t.Fatal("bad nonce echo accepted", err)
			}
			if hits.Load() != 1 {
				t.Fatal("unexpected backend requests", hits.Load())
			}
		})
	}
}

func TestOriginalReaderRejectsBadBodiesAndWrongAllocation(t *testing.T) {
	var want diskallocation.Receipt
	for _, tc := range []struct {
		name string
		body func(w http.ResponseWriter, r *http.Request)
	}{
		{"oversized body", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("a", diskallocation.MaxBody+1)))
		}},
		{"malformed body", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("not json\n"))
		}},
		{"noncanonical body", func(w http.ResponseWriter, r *http.Request) {
			raw, _ := json.MarshalIndent(want, "", "  ")
			_, _ = w.Write(append(raw, '\n'))
		}},
		{"receipt for another host", func(w http.ResponseWriter, r *http.Request) {
			other := want
			other.Host = "incus-eu-2"
			_ = json.NewEncoder(w).Encode(other)
		}},
		{"receipt for another reservation", func(w http.ResponseWriter, r *http.Request) {
			other := want
			other.Reservation = strings.Repeat("ff", 32)
			_ = json.NewEncoder(w).Encode(other)
		}},
		{"wrong Incus SPKI", func(w http.ResponseWriter, _ *http.Request) {
			moved := want
			moved.ServerSPKI = strings.Repeat("44", 32)
			_ = json.NewEncoder(w).Encode(moved)
		}},
		{"unsupported version", func(w http.ResponseWriter, r *http.Request) {
			other := want
			other.Version = "6.0.5"
			_ = json.NewEncoder(w).Encode(other)
		}},
		{"wrong media type", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_ = json.NewEncoder(w).Encode(want)
		}},
		{"compressed body", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_ = json.NewEncoder(w).Encode(want)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			server, rawTrust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Disk-Proof-Nonce", r.Header.Get("X-Disk-Proof-Nonce"))
				tc.body(w, r)
			}))
			want = originalTestReceipt()
			reader, err := newOriginalReader(server.URL, originalTestProofPin(server), want.Host, want.Reservation, originalTestTrust(t, rawTrust), originalTestRoles())
			if err != nil {
				t.Fatal(err)
			}
			lease, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			if got, err := reader.read(lease); !errors.Is(err, errOriginalReader) || got != (diskallocation.Receipt{}) {
				t.Fatal("bad response accepted", err)
			}
			if hits.Load() != 1 {
				t.Fatal("unexpected backend requests", hits.Load())
			}
		})
	}
}

func TestOriginalReaderLeaseAndDeadlineCutoffs(t *testing.T) {
	var want diskallocation.Receipt
	server, trust, hits := originalTestRoute(t, func() diskallocation.Receipt { return want })
	want = originalTestReceipt()
	reader, err := newOriginalReader(server.URL, originalTestProofPin(server), want.Host, want.Reservation, trust, originalTestRoles())
	if err != nil {
		t.Fatal(err)
	}
	// No lease deadline on the caller's context.
	if got, err := reader.read(t.Context()); !errors.Is(err, errOriginalReader) || got != (diskallocation.Receipt{}) {
		t.Fatal("read without a lease deadline accepted", err)
	}
	// Lease already expired.
	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	if got, err := reader.read(expired); !errors.Is(err, errOriginalReader) || got != (diskallocation.Receipt{}) {
		t.Fatal("expired lease accepted", err)
	}
	if hits.Load() != 0 {
		t.Fatal("request sent without a current lease")
	}
}

func TestOriginalReaderRejectsLeaseExpiringMidRead(t *testing.T) {
	var want diskallocation.Receipt
	var hits atomic.Int32
	server, rawTrust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Disk-Proof-Nonce", r.Header.Get("X-Disk-Proof-Nonce"))
		time.Sleep(400 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(want)
	}))
	want = originalTestReceipt()
	reader, err := newOriginalReader(server.URL, originalTestProofPin(server), want.Host, want.Reservation, originalTestTrust(t, rawTrust), originalTestRoles())
	if err != nil {
		t.Fatal(err)
	}
	lease, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	if got, err := reader.read(lease); !errors.Is(err, errOriginalReader) || got != (diskallocation.Receipt{}) {
		t.Fatal("result delivered after the lease expired was accepted", err)
	}
	if hits.Load() != 1 {
		t.Fatal("unexpected backend requests", hits.Load())
	}
}

func TestNewOriginalReaderRefusesUnreviewedInputs(t *testing.T) {
	var want diskallocation.Receipt
	server, trust, hits := originalTestRoute(t, func() diskallocation.Receipt { return want })
	want = originalTestReceipt()
	good := func() (string, string, string, string, HTTPClientTrust) {
		return server.URL, originalTestProofPin(server), want.Host, want.Reservation, trust
	}
	cases := map[string]func() (string, string, string, string, HTTPClientTrust){
		"plain http origin": func() (string, string, string, string, HTTPClientTrust) {
			o, p, h, k, tr := good()
			return strings.Replace(o, "https", "http", 1), p, h, k, tr
		},
		"origin with path": func() (string, string, string, string, HTTPClientTrust) {
			o, p, h, k, tr := good()
			return o + "/x", p, h, k, tr
		},
		"uppercase pin": func() (string, string, string, string, HTTPClientTrust) {
			o, p, h, k, tr := good()
			return o, strings.ToUpper(p), h, k, tr
		},
		"zero pin": func() (string, string, string, string, HTTPClientTrust) {
			o, _, h, k, tr := good()
			return o, strings.Repeat("0", 64), h, k, tr
		},
		"host not a name": func() (string, string, string, string, HTTPClientTrust) {
			o, p, _, k, tr := good()
			return o, p, "incus_eu_1", k, tr
		},
		"reservation not a hash": func() (string, string, string, string, HTTPClientTrust) {
			o, p, h, _, tr := good()
			return o, p, h, "reservation", tr
		},
		"client key equals pin": func() (string, string, string, string, HTTPClientTrust) {
			o, _, h, k, tr := good()
			return o, hex.EncodeToString(tr.ClientKeySHA256[:]), h, k, tr
		},
		"missing client key pin": func() (string, string, string, string, HTTPClientTrust) {
			o, p, h, k, tr := good()
			tr.ClientKeySHA256 = [32]byte{}
			return o, p, h, k, tr
		},
		"nil trust": func() (string, string, string, string, HTTPClientTrust) {
			o, p, h, k, _ := good()
			return o, p, h, k, HTTPClientTrust{}
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			o, p, h, k, tr := build()
			if _, err := newOriginalReader(o, p, h, k, tr, originalTestRoles()); !errors.Is(err, errOriginalReader) {
				t.Fatal("unreviewed input accepted", err)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatal("construction performed network I/O")
	}
}

// stalledLease is a lease context whose cancellation never arrives:
// Done never closes and Err stays nil, so only the deadline value
// itself, carrying its monotonic reading, can bound the attempt.
type stalledLease struct{ deadline time.Time }

func (s stalledLease) Deadline() (time.Time, bool) { return s.deadline, true }
func (s stalledLease) Done() <-chan struct{}       { return nil }
func (s stalledLease) Err() error                  { return nil }
func (s stalledLease) Value(any) any               { return nil }

func TestOriginalReaderRejectsLateReceiptWithStalledCancellation(t *testing.T) {
	var want diskallocation.Receipt
	var hits atomic.Int32
	server, rawTrust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Disk-Proof-Nonce", r.Header.Get("X-Disk-Proof-Nonce"))
		time.Sleep(350 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(want)
	}))
	want = originalTestReceipt()
	reader, err := newOriginalReader(server.URL, originalTestProofPin(server), want.Host, want.Reservation, originalTestTrust(t, rawTrust), originalTestRoles())
	if err != nil {
		t.Fatal(err)
	}
	// The lease expires while the handler stalls, and this context never
	// delivers cancellation: only the explicit monotonic cutoff can reject.
	lease := stalledLease{deadline: time.Now().Add(150 * time.Millisecond)}
	if got, err := reader.read(lease); !errors.Is(err, errOriginalReader) || got != (diskallocation.Receipt{}) {
		t.Fatal("late receipt accepted while cancellation was delayed", err)
	}
	if hits.Load() != 1 {
		t.Fatal("unexpected backend requests", hits.Load())
	}

}

func TestOriginalReaderRejectsBodyTailAfterLeaseExpiry(t *testing.T) {
	var want diskallocation.Receipt
	var hits atomic.Int32
	server, rawTrust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Disk-Proof-Nonce", r.Header.Get("X-Disk-Proof-Nonce"))
		w.WriteHeader(http.StatusOK)
		raw, _ := json.Marshal(want)
		raw = append(raw, '\n')
		half := len(raw) / 2
		_, _ = w.Write(raw[:half])
		w.(http.Flusher).Flush()
		// The head of the body is already with the client; the tail
		// crosses the lease and must never complete a receipt.
		time.Sleep(400 * time.Millisecond)
		_, _ = w.Write(raw[half:])
	}))
	want = originalTestReceipt()
	reader, err := newOriginalReader(server.URL, originalTestProofPin(server), want.Host, want.Reservation, originalTestTrust(t, rawTrust), originalTestRoles())
	if err != nil {
		t.Fatal(err)
	}
	lease, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	if got, err := reader.read(lease); !errors.Is(err, errOriginalReader) || got != (diskallocation.Receipt{}) {
		t.Fatal("body tail received after the lease expired was accepted", err)
	}
	if hits.Load() != 1 {
		t.Fatal("unexpected backend requests", hits.Load())
	}
}

func TestOriginalReaderRequiresEveryDistinctReviewedRole(t *testing.T) {
	server, trust, hits := originalTestRoute(t, originalTestReceipt)
	want := originalTestReceipt()
	proof := originalTestProofPin(server)
	for name, change := range map[string]func(*originalReaderRoles){
		"unset Incus":             func(r *originalReaderRoles) { r.incus = [32]byte{} },
		"unset sender":            func(r *originalReaderRoles) { r.sender = [32]byte{} },
		"unset display":           func(r *originalReaderRoles) { r.display = [32]byte{} },
		"expired review":          func(r *originalReaderRoles) { r.expires = time.Now().Add(-time.Second) },
		"shared proof peer":       func(r *originalReaderRoles) { _, _ = hex.Decode(r.incus[:], []byte(proof)) },
		"shared proof client":     func(r *originalReaderRoles) { r.display = trust.ClientKeySHA256 },
		"shared sender and Incus": func(r *originalReaderRoles) { r.sender = r.incus },
	} {
		t.Run(name, func(t *testing.T) {
			roles := originalTestRoles()
			change(&roles)
			if _, err := newOriginalReader(server.URL, proof, want.Host, want.Reservation, trust, roles); !errors.Is(err, errOriginalReader) {
				t.Fatal("unset, stale or reused role accepted", err)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatal("invalid role attempted I/O")
	}
}

func TestOriginalReaderRejectsMovedCompletionClocks(t *testing.T) {
	server, trust, hits := originalTestRoute(t, originalTestReceipt)
	want := originalTestReceipt()
	roles := originalTestRoles()
	review := time.Now().Add(20 * time.Second)
	roles.expires = review
	reader, err := newOriginalReader(server.URL, originalTestProofPin(server), want.Host, want.Reservation, trust, roles)
	if err != nil {
		t.Fatal(err)
	}
	lease, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for _, sample := range []func() (time.Time, time.Time){
		func() (time.Time, time.Time) { return time.Now(), review.UTC() },
		func() (time.Time, time.Time) { return time.Now().Add(maxAttempt + time.Second), time.Now().UTC() },
	} {
		if got, err := reader.readWithCompletionSample(lease, sample); !errors.Is(err, errOriginalReader) || got != (diskallocation.Receipt{}) {
			t.Fatal("accepted buffered receipt past one review clock", err)
		}
	}
	if hits.Load() != 2 {
		t.Fatal("fixture never completed both authenticated exchanges", hits.Load())
	}
}

func TestOriginalReaderCannotSubstituteAlternateChainAtCompletion(t *testing.T) {
	now := time.Now()
	cert := func(raw string, before, after time.Time) *x509.Certificate {
		return &x509.Certificate{Raw: []byte(raw), NotBefore: before.UTC(), NotAfter: after.UTC()}
	}
	leaf := cert("leaf", now.Add(-time.Hour), now.Add(time.Hour))
	preferred := cert("preferred", now.Add(-time.Second), now.Add(time.Minute))
	alternate := cert("alternate", now.Add(-time.Hour), now.Add(30*time.Second))
	peer := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf, alternate}, {leaf, preferred}},
	}
	chosen, ok := chooseHTTPPeerChain(peer, now.UTC())
	if !ok || !chosen.notAfter.Equal(preferred.NotAfter) {
		t.Fatal("fixture did not choose the preferred chain")
	}
	cutoff := projectHTTPPeerCutoff(chosen, now, now)
	bounds, ok := newOriginalReadBounds(stalledLease{deadline: now.Add(time.Minute)}, now, now.Add(time.Minute), leaf)
	if !ok || !bounds.accepts(peer, &cutoff, now, now.UTC()) {
		t.Fatal("fixture did not accept exact selected chain")
	}
	rolled := now.Add(-2 * time.Second).UTC()
	if _, ok := chooseHTTPPeerChain(peer, rolled); !ok {
		t.Fatal("fixture has no live alternate after rollback")
	}
	if bounds.accepts(peer, &cutoff, now.Add(time.Millisecond), rolled) {
		t.Fatal("rollback substituted an alternate path for the original")
	}
	replaced := *peer
	replaced.VerifiedChains = [][]*x509.Certificate{{leaf, alternate}}
	if bounds.accepts(&replaced, &cutoff, now, now.UTC()) {
		t.Fatal("response dropped its exact handshake-selected path")
	}
	// A caller deadline is checked even if its cancellation never arrives;
	// its wall projection alone must not allow a slowed completion.
	short := now.Add(time.Second)
	bounds, ok = newOriginalReadBounds(stalledLease{deadline: short}, now, now.Add(time.Minute), leaf)
	if !ok || bounds.current(short, now.UTC()) || bounds.current(now, short.UTC()) {
		t.Fatal("lease cutoff not enforced on both clocks")
	}
}
