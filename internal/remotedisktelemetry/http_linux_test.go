package remotedisktelemetry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func testHTTPRoute(t *testing.T, handler http.Handler) (*httptest.Server, HTTPClientTrust, Review, hostinventory.DirFilesystemSample) {
	t.Helper()
	_, review, sample, _, _ := fixture(t)
	server, trust, _ := testsupport.NativeTLS(t, handler)
	review.PeerKeySHA256 = sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	review.ExpiresAt = time.Now().UTC().Add(time.Minute)
	client, err := x509.ParseCertificate(trust.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return server, HTTPClientTrust{TLS: trust, ClientKeySHA256: sha256.Sum256(client.RawSubjectPublicKeyInfo)}, review, sample
}

func testedChallenge(t *testing.T, r *http.Request) ([32]byte, bool) {
	t.Helper()
	if r.Method != http.MethodPost || r.URL.Path != HTTPPath || r.URL.RawQuery != "" || r.TLS == nil ||
		len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Authorization") != "" || r.Header.Get("Accept-Encoding") != "" ||
		r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Cache-Control") != "no-store" {
		t.Error("unexpected or unauthenticated challenge request")
		return [32]byte{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxChallengeBody+1))
	challenge, ok := DecodeHTTPChallenge(raw)
	if err != nil || !ok {
		t.Error("unexpected challenge frame", err)
		return [32]byte{}, false
	}
	return challenge, true
}

func TestHTTPReaderFixedScopedAuthenticatedRead(t *testing.T) {
	var count atomic.Int32
	var previous atomic.Pointer[[32]byte]
	var review Review
	var trust HTTPClientTrust
	var sample hostinventory.DirFilesystemSample
	server, trust, review, sample := testHTTPRoute(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		challenge, ok := testedChallenge(t, req)
		if !ok {
			return
		}
		if len(req.TLS.PeerCertificates) != 1 && len(req.TLS.PeerCertificates) != 2 {
			t.Error("missing exact client-role certificate")
			return
		}
		if sha256.Sum256(req.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != trust.ClientKeySHA256 {
			t.Error("client did not present expected role key")
			return
		}
		if old := previous.Swap(&challenge); old != nil && challenge == *old {
			t.Error("attempt challenge reused")
			return
		}
		count.Add(1)
		cur := sample
		cur.ObservedAt = time.Now().UTC()
		raw, ok := encode(challenge, cur, review.DirectoryInode, review.ExpiresAt)
		if !ok {
			t.Error("fixture could not encode response")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	reader, err := NewHTTPReader(server.URL, review, trust)
	if err != nil {
		t.Fatal(err)
	}
	// Ownership initialization and route refusal must not read the endpoint.
	foreign := review
	foreign.Scope.StoragePool = "other"
	if out, err := reader.Read(t.Context(), foreign); !errors.Is(err, ErrHTTPReader) || out != (DisplayReading{}) || count.Load() != 0 {
		t.Fatal("route mismatch made a request", err)
	}
	for range 2 {
		out, err := reader.Read(t.Context(), review)
		if err != nil || out.TotalBytes != sample.TotalBytes || out.AvailableBytes != 0 ||
			out.TotalInodes != sample.TotalInodes || out.AvailableInodes != sample.AvailableInodes || out.ExpiresAt.After(review.ExpiresAt) {
			t.Fatalf("expected exact bounded display projection: %+v %v", out, err)
		}
	}
	if count.Load() != 2 {
		t.Fatal("unexpected backend requests", count.Load())
	}
}

func TestHTTPReaderRejectsRedirectWrongPeerAndUnboundedResponses(t *testing.T) {
	var otherRequests atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { otherRequests.Add(1) }))
	defer destination.Close()
	for _, tc := range []struct {
		name     string
		handler  func(http.ResponseWriter, *http.Request)
		wrongPin bool
		hits     int32
	}{
		{"wrong pinned peer", func(http.ResponseWriter, *http.Request) {}, true, 0},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, destination.URL+"/different", http.StatusTemporaryRedirect)
		}, false, 1},
		{"unexpected URI fallback refused", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }, false, 1},
		{"wrong media type", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "test-private-raw-body")
		}, false, 1},
		{"compressed", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = io.WriteString(w, "not-a-sample")
		}, false, 1},
		{"oversized body", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, strings.Repeat("a", maxPayload+1))
		}, false, 1},
		{"oversized header", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Fixture-Large", strings.Repeat("a", 12<<10))
			_, _ = io.WriteString(w, "bad")
		}, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			server, trust, review, _ := testHTTPRoute(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				hits.Add(1)
				if _, ok := testedChallenge(t, req); ok {
					tc.handler(w, req)
				}
			}))
			if tc.wrongPin {
				review.PeerKeySHA256[0] ^= 1
			}
			reader, err := NewHTTPReader(server.URL, review, trust)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := reader.Read(t.Context(), review); got != (DisplayReading{}) || err != ErrHTTPReader ||
				hits.Load() != tc.hits || otherRequests.Load() != 0 {
				t.Fatalf("unexpected response or redirect/fallback: %+v %v, hits=%d redirect=%d", got, err, hits.Load(), otherRequests.Load())
			}
		})
	}
}

func TestHTTPReaderRejectsUnreviewedInputsAndCancellation(t *testing.T) {
	entered := make(chan struct{})
	leave := make(chan struct{})
	defer close(leave)
	server, trust, review, _ := testHTTPRoute(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if _, ok := testedChallenge(t, req); ok {
			close(entered)
			// Force an actual body read to wait for cancellation. Do not hold the
			// loopback server indefinitely even if the implementation regresses.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			select {
			case <-req.Context().Done():
			case <-leave:
			}
		}
	}))
	for _, origin := range []string{
		"http://example.test", "https://user@example.test", "https://example.test/foo", "https://example.test/?",
		"https://example.test/#", "https://example.test/%2f", "https://example.test:", "https://example.test:01",
		"https://EXAMPLE.test", "https://example.test.", "https://[example.test]", "https://[fe80::1%25zone]",
	} {
		if r, err := NewHTTPReader(origin, review, trust); r != nil || err != ErrHTTPReader {
			t.Fatal("ambiguous origin accepted", origin, err)
		}
	}
	for _, dirty := range []func(*tls.Config){
		func(c *tls.Config) { c.InsecureSkipVerify = true },
		func(c *tls.Config) { c.ServerName = "other" },
		func(c *tls.Config) { c.Certificates = nil },
		func(c *tls.Config) { c.KeyLogWriter = io.Discard },
		func(c *tls.Config) {
			c.VerifyConnection = func(tls.ConnectionState) error { t.Error("used unreviewed verifier"); return nil }
		},
	} {
		copy := trust
		copy.TLS = trust.TLS.Clone()
		dirty(copy.TLS)
		if r, err := NewHTTPReader(server.URL, review, copy); r != nil || err != ErrHTTPReader {
			t.Fatal("unexpected trust options accepted", err)
		}
	}
	reader, err := NewHTTPReader(server.URL, review, trust)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	deadline := started.Add(time.Second)
	var peerCutoff atomic.Pointer[httpPeerCutoff]
	transport := reader.singleTransport(t.Context(), deadline.UTC(), started, deadline, &peerCutoff)
	if transport.Proxy != nil || !transport.DisableKeepAlives || !transport.DisableCompression || transport.DialTLSContext == nil {
		t.Fatal("unsafe alternate transport policy")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := reader.Read(ctx, review)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("did not start fixed loopback request")
	}
	alias := *reader
	if got, err := alias.Read(t.Context(), review); got != (DisplayReading{}) || err != ErrHTTPReader {
		t.Fatal("same reader alias started concurrent read", err)
	}
	cancel()
	select {
	case err = <-done:
		if err != ErrHTTPReader {
			t.Fatal("canceled read returned successful or raw error", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not stop body read")
	}
}

func TestHTTPChallengeStrictCanonicalAndBounded(t *testing.T) {
	a := [32]byte{0xaa}
	body, ok := encodeHTTPChallenge(a)
	if !ok {
		t.Fatal("encode refused challenge")
	}
	if got, ok := DecodeHTTPChallenge(body); !ok || got != a {
		t.Fatal("decode did not round-trip")
	}
	for _, raw := range [][]byte{
		nil, bytes.Repeat([]byte{'x'}, maxChallengeBody+1), append(bytes.Clone(body), ' '),
		[]byte(strings.Replace(string(body), "aa", "AA", 1)),
		[]byte(strings.Replace(string(body), "aa", "00", 1)),
		[]byte(strings.Replace(string(body), `"challenge"`, `"Challenge"`, 1)),
		[]byte(strings.Replace(string(body), `"challenge"`, `"other":0,"challenge"`, 1)),
	} {
		if got, ok := DecodeHTTPChallenge(raw); ok || got != ([32]byte{}) {
			t.Fatal("unsafe challenge accepted")
		}
	}
}

func TestHTTPReaderRequiresExactClientRoleBeforeSendingChallenge(t *testing.T) {
	server, trust, review, _ := testHTTPRoute(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("unexpected request on fixture that only supplies reviewed certificates")
	}))
	for _, name := range []string{"missing checked client pin", "mismatched client pin", "same pins", "server-only EKU", "wrong private key"} {
		t.Run(name, func(t *testing.T) {
			candidate := trust
			candidate.TLS = trust.TLS.Clone()
			candidate.TLS.Certificates = append([]tls.Certificate(nil), trust.TLS.Certificates...)
			switch name {
			case "missing checked client pin":
				candidate.ClientKeySHA256 = [32]byte{}
			case "mismatched client pin":
				candidate.ClientKeySHA256[0] ^= 1
			case "same pins":
				candidate.ClientKeySHA256 = review.PeerKeySHA256
			case "server-only EKU":
				// Use a separate server role so its SPKI is independently
				// different from the expected observation server.
				other, _, _, _ := testHTTPRoute(t, http.NotFoundHandler())
				candidate.TLS.Certificates[0] = other.TLS.Certificates[0]
				candidate.ClientKeySHA256 = sha256.Sum256(other.Certificate().RawSubjectPublicKeyInfo)
			case "wrong private key":
				candidate.TLS.Certificates[0].PrivateKey = server.TLS.Certificates[0].PrivateKey
			}
			if got, err := NewHTTPReader(server.URL, review, candidate); err != ErrHTTPReader || got != nil {
				t.Fatal("non-reviewed client role accepted", err)
			}
		})
	}

	var hits atomic.Int32
	noClientAuth := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	}))
	noClientAuth.TLS = &tls.Config{
		Certificates: append([]tls.Certificate(nil), server.TLS.Certificates...),
		ClientAuth:   tls.NoClientCert, MinVersion: tls.VersionTLS13,
	}
	noClientAuth.StartTLS()
	defer noClientAuth.Close()
	reader, err := NewHTTPReader(noClientAuth.URL, review, trust)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reader.Read(t.Context(), review); err != ErrHTTPReader || got != (DisplayReading{}) || hits.Load() != 0 {
		t.Fatalf("pinned server-auth-only peer received HTTP request or issued reading: %+v %v hits=%d", got, err, hits.Load())
	}
}

func TestHTTPReaderCertificateCutoffs(t *testing.T) {
	start := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	makeCert := func(mark byte, seconds int) *x509.Certificate {
		return &x509.Certificate{Raw: []byte{mark}, NotBefore: start.Add(-time.Minute),
			NotAfter: start.Add(time.Duration(seconds) * time.Second)}
	}
	leaf := makeCert(1, 20)
	short := makeCert(2, 4)
	long := makeCert(3, 9)
	foreign := makeCert(4, 60)
	client := makeCert(5, 5)
	peer := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf, foreign},
		VerifiedChains: [][]*x509.Certificate{{leaf, short}, {foreign}, {leaf, long}}}
	result := DisplayReading{ObservedAt: start, ExpiresAt: start.Add(time.Minute),
		TotalBytes: 7, AvailableBytes: 0, TotalInodes: 2, AvailableInodes: 1}

	if got, ok := httpReaderClientDeadline(client, start, start.Add(maxAttempt), start.Add(time.Minute)); !ok || !got.Equal(client.NotAfter) {
		t.Fatalf("request was not clamped to client expiry: %v %v", got, ok)
	}
	if _, ok := httpReaderClientDeadline(client, client.NotAfter, start.Add(maxAttempt), start.Add(time.Minute)); ok {
		t.Fatal("request allowed at client expiry")
	}
	if got, ok := httpVerifiedPeerUntil(&peer, start); !ok || !got.Equal(long.NotAfter) {
		t.Fatalf("matched chain cutoff: %v %v", got, ok)
	}
	a, ok := boundHTTPReading(result, client, &peer, start)
	if !ok || !a.ExpiresAt.Equal(client.NotAfter) || a.TotalBytes != 7 || a.AvailableBytes != 0 {
		t.Fatalf("client cutoff lost measured values or was ignored: %+v %v", a, ok)
	}
	if got, ok := boundHTTPReading(result, client, &peer, client.NotAfter); ok || got != (DisplayReading{}) {
		t.Fatal("client expiry remained current")
	}
	b, ok := boundHTTPReading(result, foreign, &peer, start)
	if !ok || !b.ExpiresAt.Equal(long.NotAfter) {
		t.Fatalf("peer chain expiry ignored: %+v %v", b, ok)
	}
	if got, ok := boundHTTPReading(result, foreign, &peer, long.NotAfter); ok || got != (DisplayReading{}) {
		t.Fatal("peer expiry remained current despite unverified alternatives")
	}
	result.ExpiresAt = start.Add(3 * time.Second)
	if got, ok := boundHTTPReading(result, client, &peer, start); !ok || got != result {
		t.Fatal("certificate cutoff extended a shorter display lease")
	}
}

func TestHTTPReaderRejectsBufferedCompletionOutsideEitherClock(t *testing.T) {
	for _, tt := range []struct {
		name                    string
		elapsedDelta, wallDelta time.Duration
		want                    bool
	}{
		{"live on both clocks", 0, 0, true},
		{"elapsed expired while wall still current", maxAttempt + time.Second, 0, false},
		{"wall expired while elapsed still current", 0, 2 * time.Minute, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var hits atomic.Int32
			var review Review
			var sample hostinventory.DirFilesystemSample
			server, trust, review, sample := testHTTPRoute(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				challenge, ok := testedChallenge(t, req)
				if !ok {
					return
				}
				cur := sample
				cur.ObservedAt = time.Now().UTC()
				raw, ok := encode(challenge, cur, review.DirectoryInode, review.ExpiresAt)
				if !ok {
					t.Error("cannot encode exact fresh response")
					return
				}
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(raw)
			}))
			reader, err := NewHTTPReader(server.URL, review, trust)
			if err != nil {
				t.Fatal(err)
			}
			var samples int
			out, err := reader.readWithCompletionSample(t.Context(), review, func() (time.Time, time.Time) {
				samples++
				now := time.Now()
				return now.Add(tt.elapsedDelta), now.UTC().Add(tt.wallDelta)
			})
			if hits.Load() != 1 || samples != 1 {
				t.Fatalf("did not test authenticated response completion: requests=%d samples=%d err=%v", hits.Load(), samples, err)
			}
			if tt.want {
				if err != nil || out.TotalBytes != sample.TotalBytes {
					t.Fatalf("expected display reading: %+v %v", out, err)
				}
			} else if !errors.Is(err, ErrHTTPReader) || out != (DisplayReading{}) {
				t.Fatalf("expired completion returned data: %+v %v", out, err)
			}
		})
	}
}

func TestHTTPPeerCutoffKeepsOriginalElapsedAndWallBoundaries(t *testing.T) {
	started := time.Now()
	until := started.UTC().Add(4 * time.Second)
	// Round strips monotonic readings; use a retained start and the separate
	// real-time input below to emulate a delayed read after wall rollback.
	chain := httpVerifiedPeerChain{notBefore: started.UTC().Add(-time.Second), notAfter: until}
	cutoff := projectHTTPPeerCutoff(chain, started, started.Add(time.Second))
	if !cutoff.elapsed.Equal(started.Add(4*time.Second)) || !cutoff.chain.notAfter.Equal(until) {
		t.Fatalf("wrong projected peer cutoff: %+v", cutoff)
	}
	if !cutoff.current(started.Add(3*time.Second), until.Add(-time.Second)) {
		t.Fatal("current on both clocks was refused")
	}
	if cutoff.current(started.Add(4*time.Second), until.Add(-time.Second)) {
		t.Fatal("wall rollback revived expired elapsed peer authority")
	}
	if cutoff.current(started.Add(time.Second), until) {
		t.Fatal("elapsed budget revived expired wall peer authority")
	}
	var missing *httpPeerCutoff
	if missing.current(started, started.UTC()) {
		t.Fatal("display accepted without this socket's captured peer authority")
	}
}

func TestHTTPPeerCutoffCannotBeExtendedByLaterAlternateChain(t *testing.T) {
	start := time.Now()
	wall := start.UTC()
	leaf := &x509.Certificate{Raw: []byte{1}, NotBefore: wall.Add(-time.Second), NotAfter: wall.Add(12 * time.Second)}
	first := &x509.Certificate{Raw: []byte{2}, NotBefore: wall.Add(-time.Second), NotAfter: wall.Add(4 * time.Second)}
	alternate := &x509.Certificate{Raw: []byte{3}, NotBefore: wall.Add(time.Second), NotAfter: wall.Add(9 * time.Second)}
	client := &x509.Certificate{Raw: []byte{4}, NotBefore: wall.Add(-time.Second), NotAfter: wall.Add(11 * time.Second)}
	peer := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf, first}, {leaf, alternate}},
	}
	initial, ok := chooseHTTPPeerChain(peer, wall)
	if !ok || !initial.notAfter.Equal(first.NotAfter) {
		t.Fatalf("initial eligible chain: %v %v", initial, ok)
	}
	cutoff := projectHTTPPeerCutoff(initial, start, start)
	out := DisplayReading{ObservedAt: wall, ExpiresAt: wall.Add(10 * time.Second), TotalBytes: 7}
	finished := wall.Add(2 * time.Second)
	if later, ok := httpVerifiedPeerUntil(peer, finished); !ok || !later.Equal(alternate.NotAfter) {
		t.Fatalf("alternate test chain not exercised: %v %v", later, ok)
	}
	got, ok := boundHTTPPeerReading(out, client, peer, &cutoff, start.Add(2*time.Second), finished)
	if !ok || !got.ExpiresAt.Equal(initial.notAfter) || got.TotalBytes != out.TotalBytes {
		t.Fatalf("alternate chain extended authority or removed measured values: %+v %v", got, ok)
	}
	if got, ok := boundHTTPPeerReading(out, client, peer, &cutoff, start.Add(4*time.Second), finished); ok || got != (DisplayReading{}) {
		t.Fatal("wall rollback plus later alternate chain revived elapsed peer authority")
	}
}

func TestHTTPPeerCutoffRejectsWallRollbackBeforeOriginalChainNotBefore(t *testing.T) {
	start := time.Now()
	wall := start.UTC()
	leaf := &x509.Certificate{Raw: []byte{1}, NotBefore: wall.Add(-10 * time.Second), NotAfter: wall.Add(15 * time.Second)}
	original := &x509.Certificate{Raw: []byte{2}, NotBefore: wall.Add(-time.Second), NotAfter: wall.Add(9 * time.Second)}
	alternative := &x509.Certificate{Raw: []byte{3}, NotBefore: wall.Add(-5 * time.Second), NotAfter: wall.Add(5 * time.Second)}
	client := &x509.Certificate{Raw: []byte{4}, NotBefore: wall.Add(-10 * time.Second), NotAfter: wall.Add(15 * time.Second)}
	peer := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf, alternative}, {leaf, original}},
	}
	initial, ok := chooseHTTPPeerChain(peer, wall)
	if !ok || !initial.notAfter.Equal(original.NotAfter) || !initial.notBefore.Equal(original.NotBefore) {
		t.Fatalf("original chain not selected: %+v %v", initial, ok)
	}
	rollback := wall.Add(-2 * time.Second)
	if eligible, ok := chooseHTTPPeerChain(peer, rollback); !ok || eligible.identity == initial.identity || !eligible.notAfter.Equal(alternative.NotAfter) {
		t.Fatalf("alternate chain not independently eligible at rollback: %+v %v", eligible, ok)
	}
	cutoff := projectHTTPPeerCutoff(initial, start, start)
	out := DisplayReading{ObservedAt: rollback, ExpiresAt: wall.Add(10 * time.Second), TotalBytes: 7}
	if got, ok := boundHTTPPeerReading(out, client, peer, &cutoff, start.Add(time.Second), rollback); ok || got != (DisplayReading{}) {
		t.Fatal("an alternative chain substituted for the originally retained chain")
	}

	// Even if wall time is again valid, the exact retained ordered chain
	// must still be present on the actual response, not a matching lifetime.
	foreign := *original
	foreign.Raw = []byte{5}
	changed := *peer
	changed.VerifiedChains = [][]*x509.Certificate{{leaf, &foreign}}
	if got, ok := boundHTTPPeerReading(out, client, &changed, &cutoff, start.Add(time.Second), wall); ok || got != (DisplayReading{}) {
		t.Fatal("same times but different certificate bytes replaced retained authority")
	}
}
