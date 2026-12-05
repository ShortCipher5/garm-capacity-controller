package enrolledmonitoring

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func pressureServerFixtureReply(role ReviewRole, c Challenge, private ed25519.PrivateKey) []byte {
	msg, err := PressureAttestationMessage(role, c, c.Issued)
	if err != nil {
		return nil
	}
	raw, _ := json.Marshal(map[string]string{"role": string(role), "nonce": hex.EncodeToString(c.Nonce[:]),
		"observed_at": c.Issued.UTC().Format(time.RFC3339Nano), "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(private, msg))})
	return append(raw, '\n')
}

func preparePressureServerFixture(t *testing.T, p *Projection, role ReviewRole, serial int64, root reviewerFixtureCA,
	pub ed25519.PublicKey, issue PressureAttestationIssuer) PressureReviewerTransport {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, serverPin := root.leaf(t, serial, x509.ExtKeyUsageServerAuth)
	client, clientPin := root.leaf(t, serial+1, x509.ExtKeyUsageClientAuth)
	endpoint := listener.Addr().String()
	input := PressureReviewerServerInput{Role: role, Monitoring: p.config, Address: endpoint,
		ServerCertificate: server, ServerSPKI: serverPin, ClientSPKI: clientPin,
		ClientRootDER: [][]byte{bytes.Clone(root.root.Raw)}, ReviewerPublicKey: bytes.Clone(pub)}
	s, err := NewPressureReviewerServer(t.Context(), input, issue)
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	// Configuration ownership does not retain caller-mutated DER or key bytes.
	input.ClientRootDER[0][0] ^= 0xff
	input.ServerCertificate.Certificate[0][0] ^= 0xff
	input.ServerCertificate.PrivateKey.(ed25519.PrivateKey)[0] ^= 0xff
	input.ReviewerPublicKey[0] ^= 0xff
	done := make(chan error, 1)
	go func() { done <- s.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		_ = s.Close()
		_ = listener.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("fixture shutdown: %v", err)
		}
	})
	return PressureReviewerTransport{Address: endpoint, ServerName: "reviewer.test",
		ServerSPKI: serverPin, ClientSPKI: clientPin, RootCertificatesDER: [][]byte{bytes.Clone(root.root.Raw)}, ClientCertificate: client}
}

func TestPressureReviewerServerAndClientCompleteExactSignedPair(t *testing.T) {
	p, ek, ok := transportTestProjection(t)
	root := newReviewerFixtureCA(t)
	var eCalls, oCalls atomic.Int32
	requests := make(chan PressureIssuerRequest, 2)
	enroll := preparePressureServerFixture(t, p, EnrollmentReviewer, 2, root, p.enrollmentKey, func(ctx context.Context, r PressureIssuerRequest) ([]byte, error) {
		eCalls.Add(1)
		requests <- r
		return pressureServerFixtureReply(r.Role(), r.Challenge(), ek), nil
	})
	observer := preparePressureServerFixture(t, p, ObserverReviewer, 4, root, p.observerKey, func(ctx context.Context, r PressureIssuerRequest) ([]byte, error) {
		oCalls.Add(1)
		requests <- r
		return pressureServerFixtureReply(r.Role(), r.Challenge(), ok), nil
	})
	readE, readO, err := NewPressureReviewerReaders(p, enroll, observer)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if err := p.RefreshPressureReview(ctx, readE, readO); err != nil || eCalls.Load() != 1 || oCalls.Load() != 1 {
		t.Fatalf("pair could not issue: %v e=%d o=%d", err, eCalls.Load(), oCalls.Load())
	}
	e, o := <-requests, <-requests
	if e.Role() != EnrollmentReviewer || o.Role() != ObserverReviewer || e.ClientSPKI() != enroll.ClientSPKI ||
		o.ClientSPKI() != observer.ClientSPKI || !sameChallenge(e.Challenge(), o.Challenge()) {
		t.Fatal("wrong admitted role, peer or challenge for the issuer")
	}
	if _, err := p.Current(ctx, p.config.Enrollment.HostID); err != nil {
		t.Fatal("coordinator did not independently verify admitted replies")
	}
}

func pressureReviewerRawClient(t *testing.T, tlsCert tls.Certificate, root reviewerFixtureCA) *http.Client {
	t.Helper()
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: "reviewer.test",
		RootCAs: root.pool, Certificates: []tls.Certificate{tlsCert}}}}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func testPressureReviewerRequest(t *testing.T, c *http.Client, ep PressureReviewerTransport, method, path string,
	body []byte, adjust func(*http.Request)) (int, []byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "https://"+ep.Address+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if adjust != nil {
		adjust(req)
	}
	res, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, MaxPressureReviewReplyBytes+1))
	return res.StatusCode, raw, err
}

func TestPressureReviewerServerRejectsWrongClientAndMalformedRequestsBeforeIssuer(t *testing.T) {
	p, _, _ := transportTestProjection(t)
	root := newReviewerFixtureCA(t)
	wrongCert, _ := root.leaf(t, 4, x509.ExtKeyUsageClientAuth) // same CA, wrong leaf
	var calls atomic.Int32
	ep := preparePressureServerFixture(t, p, EnrollmentReviewer, 2, root, p.enrollmentKey, func(context.Context, PressureIssuerRequest) ([]byte, error) {
		calls.Add(1)
		return nil, ErrUnavailable
	})
	c := pressureReviewerRawClient(t, ep.ClientCertificate, root)
	wrongClient := pressureReviewerRawClient(t, wrongCert, root)
	valid, err := p.Begin()
	if err != nil {
		t.Fatal(err)
	}
	encode := func(r ReviewRole, ch Challenge) []byte {
		t.Helper()
		b, err := encodePressureReviewRequest(r, ch)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	validBody := encode(EnrollmentReviewer, valid)
	if status, _, err := testPressureReviewerRequest(t, wrongClient, ep, http.MethodPost, PressureEnrollmentReviewPath, validBody, nil); err == nil || status == 200 {
		t.Fatalf("authenticated a different certificate under the same CA: %v, status=%d", err, status)
	}
	expired, future, wrong := valid, valid, valid
	expired.Issued, expired.Expires = valid.Issued.Add(-time.Minute), valid.Expires.Add(-time.Minute)
	future.Issued, future.Expires = valid.Issued.Add(time.Minute), valid.Expires.Add(time.Minute)
	wrong.Enrollment.HostID = "wrong-host"
	for _, tc := range []struct {
		name, method, path string
		body               []byte
		adjust             func(*http.Request)
	}{
		{"role path", http.MethodPost, PressureObserverReviewPath, validBody, nil},
		{"same path query", http.MethodPost, PressureEnrollmentReviewPath + "?proxy=1", validBody, nil},
		{"method", http.MethodGet, PressureEnrollmentReviewPath, validBody, nil},
		{"wrong host header", http.MethodPost, PressureEnrollmentReviewPath, validBody, func(r *http.Request) { r.Host = "not-approved.test" }},
		{"forwarding", http.MethodPost, PressureEnrollmentReviewPath, validBody, func(r *http.Request) { r.Header.Set("X-Forwarded-For", "127.0.0.1") }},
		{"compression", http.MethodPost, PressureEnrollmentReviewPath, validBody, func(r *http.Request) { r.Header.Set("Accept-Encoding", "gzip") }},
		{"unknown field", http.MethodPost, PressureEnrollmentReviewPath, bytes.Replace(validBody, []byte(`"version":1`), []byte(`"version":1,"unexpected":0`), 1), nil},
		{"wrong role", http.MethodPost, PressureEnrollmentReviewPath, encode(ObserverReviewer, valid), nil},
		{"wrong host", http.MethodPost, PressureEnrollmentReviewPath, encode(EnrollmentReviewer, wrong), nil},
		{"expired", http.MethodPost, PressureEnrollmentReviewPath, encode(EnrollmentReviewer, expired), nil},
		{"future", http.MethodPost, PressureEnrollmentReviewPath, encode(EnrollmentReviewer, future), nil},
		{"oversize", http.MethodPost, PressureEnrollmentReviewPath, bytes.Repeat([]byte{'a'}, MaxPressureReviewRequestBytes+1), nil},
		{"chunked", http.MethodPost, PressureEnrollmentReviewPath, validBody, func(r *http.Request) {
			r.ContentLength = -1
			r.TransferEncoding = []string{"chunked"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, reply, err := testPressureReviewerRequest(t, c, ep, tc.method, tc.path, tc.body, tc.adjust)
			if (err == nil && status != http.StatusBadRequest) || len(reply) != 0 || calls.Load() != 0 {
				t.Fatalf("unproved request reached issuer or yielded bytes: status=%d err=%v calls=%d", status, err, calls.Load())
			}
		})
	}
	// Carry the valid body through the exact same harness to prove the no-
	// dispatch negative checks were not all refused by transport setup.
	if status, reply, err := testPressureReviewerRequest(t, c, ep, http.MethodPost, PressureEnrollmentReviewPath, validBody, nil); err != nil ||
		status != http.StatusServiceUnavailable || len(reply) != 0 || calls.Load() != 1 {
		t.Fatalf("control request did not reach refusing issuer: status=%d err=%v", status, err)
	}
}

func TestPressureReviewerServerRefusesUnsignedOrLateIssuerOutput(t *testing.T) {
	for _, tc := range []string{"wrong signer", "wrong role", "bad nonce", "oversize", "late"} {
		t.Run(tc, func(t *testing.T) {
			p, ekey, okey := transportTestProjection(t)
			root := newReviewerFixtureCA(t)
			seen := make(chan time.Time, 1)
			ep := preparePressureServerFixture(t, p, EnrollmentReviewer, 2, root, p.enrollmentKey, func(ctx context.Context, r PressureIssuerRequest) ([]byte, error) {
				ch := r.Challenge()
				switch tc {
				case "wrong signer":
					return pressureServerFixtureReply(r.Role(), ch, okey), nil
				case "wrong role":
					return pressureServerFixtureReply(ObserverReviewer, ch, ekey), nil
				case "bad nonce":
					ch.Nonce[0] ^= 1
					return pressureServerFixtureReply(r.Role(), ch, ekey), nil
				case "oversize":
					return bytes.Repeat([]byte{'x'}, MaxPressureReviewReplyBytes+1), nil
				case "late":
					at, _ := ctx.Deadline()
					seen <- at
					<-ctx.Done()
				}
				return pressureServerFixtureReply(r.Role(), ch, ekey), nil
			})
			c := pressureReviewerRawClient(t, ep.ClientCertificate, root)
			ch, err := p.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if tc == "late" {
				ch.Expires = time.Now().Add(500 * time.Millisecond)
				ch.Issued = ch.Expires.Add(-challengeWindow)
			}
			raw, err := encodePressureReviewRequest(EnrollmentReviewer, ch)
			if err != nil {
				t.Fatal(err)
			}
			status, reply, err := testPressureReviewerRequest(t, c, ep, http.MethodPost, PressureEnrollmentReviewPath, raw, nil)
			if (err == nil && status != http.StatusServiceUnavailable) || len(reply) != 0 {
				t.Fatalf("late or unauthenticated issuer bytes escaped: status=%d, %v", status, err)
			}
			if tc == "late" {
				select {
				case at := <-seen:
					if at.IsZero() || at.UTC().After(ch.Expires.UTC().Add(time.Millisecond)) {
						t.Fatal("issuer inherited a deadline past the reviewed challenge")
					}
				default:
					t.Fatal("did not exercise deadline in the exact issuer")
				}
			}
		})
	}
}

func TestPressureReviewerServerRejectsPublicAndRoleKeyReuse(t *testing.T) {
	p, _, _ := transportTestProjection(t)
	root := newReviewerFixtureCA(t)
	cert, serv := root.leaf(t, 2, x509.ExtKeyUsageServerAuth)
	_, client := root.leaf(t, 3, x509.ExtKeyUsageClientAuth)
	in := PressureReviewerServerInput{Role: ObserverReviewer, Monitoring: p.config, Address: "127.0.0.1:5443",
		ServerCertificate: cert, ServerSPKI: serv, ClientSPKI: client,
		ClientRootDER: [][]byte{bytes.Clone(root.root.Raw)}, ReviewerPublicKey: p.observerKey}
	issuer := func(context.Context, PressureIssuerRequest) ([]byte, error) { return nil, ErrUnavailable }
	if service, err := NewPressureReviewerServer(t.Context(), in, issuer); err != nil || service.Addr != in.Address {
		t.Fatalf("private reviewed startup fixture refused: %v", err)
	}
	// Canonical identity and order-four zero encoding are not enrolled signers.
	identity := make(ed25519.PublicKey, ed25519.PublicKeySize)
	identity[0] = 1
	for _, pub := range []ed25519.PublicKey{identity, make(ed25519.PublicKey, ed25519.PublicKeySize)} {
		bad := in
		bad.ReviewerPublicKey = pub
		if got, err := NewPressureReviewerServer(t.Context(), bad, issuer); got != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatal("non-prime-order reviewer signer accepted")
		}
	}

	for _, bad := range []PressureReviewerServerInput{
		func() PressureReviewerServerInput { v := in; v.Address = "0.0.0.0:5443"; return v }(),
		func() PressureReviewerServerInput { v := in; v.Address = "1.1.1.1:5443"; return v }(),
		func() PressureReviewerServerInput { v := in; v.Address = "100.64.1.2:5443"; return v }(),
		func() PressureReviewerServerInput { v := in; v.Address = "reviewer.test:5443"; return v }(),
		func() PressureReviewerServerInput {
			v := in
			v.ClientSPKI = reviewerSPKI(v.ReviewerPublicKey)
			return v
		}(),
		func() PressureReviewerServerInput { v := in; v.Role = ReviewRole(strings.Repeat("x", 5)); return v }(),
	} {
		if got, err := NewPressureReviewerServer(t.Context(), bad, issuer); got != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatal("public, wrong-role or shared-key server configuration accepted")
		}
	}
}
