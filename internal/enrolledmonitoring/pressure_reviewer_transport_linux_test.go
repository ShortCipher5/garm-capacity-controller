package enrolledmonitoring

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func transportTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	p, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return p, k
}

func transportTestProjection(t *testing.T) (*Projection, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	cfg, _, _ := bindingFixture(time.Now())
	cfg.Observer.Role, cfg.Observer.Mode = PressureObserverRole, PressureObserverMode
	e, ek := transportTestKey(t)
	o, ok := transportTestKey(t)
	p, err := NewPressureProjection(cfg, e, o)
	if err != nil {
		t.Fatal(err)
	}
	return p, ek, ok
}

func TestPressureReviewerRequestCanonical(t *testing.T) {
	p, _, _ := transportTestProjection(t)
	c, err := p.Begin()
	if err != nil {
		t.Fatal(err)
	}
	c.Generation = 1<<64 - 1
	raw, err := encodePressureReviewRequest(EnrollmentReviewer, c)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodePressureReviewRequest(raw, EnrollmentReviewer); err != nil || !sameChallenge(got, c) {
		t.Fatalf("canonical round trip: %v", err)
	}
	bad := [][]byte{
		append(bytes.Clone(raw), '\n'), bytes.TrimSuffix(raw, []byte{'\n'}),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"Version":1`), 1),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"extra":0`), 1),
		bytes.Replace(raw, []byte(`"18446744073709551615"`), []byte(`18446744073709551615`), 1),
		bytes.Repeat([]byte{'x'}, MaxPressureReviewRequestBytes+1),
	}
	for n, input := range bad {
		if _, err := DecodePressureReviewRequest(input, EnrollmentReviewer); err == nil {
			t.Fatalf("ambiguous request %d came through", n)
		}
	}
	if _, err := DecodePressureReviewRequest(raw, ObserverReviewer); err == nil {
		t.Fatal("mismatched role came through")
	}
}

type reviewerFixtureCA struct {
	root *x509.Certificate
	key  ed25519.PrivateKey
	pool *x509.CertPool
}

func newReviewerFixtureCA(t *testing.T) reviewerFixtureCA {
	t.Helper()
	pub, key := transportTestKey(t)
	now := time.Now()
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return reviewerFixtureCA{root, key, pool}
}

func (c reviewerFixtureCA) leaf(t *testing.T, serial int64, usage x509.ExtKeyUsage) (tls.Certificate, string) {
	t.Helper()
	pub, key := transportTestKey(t)
	now := time.Now()
	tmpl := x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{"reviewer.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	raw, err := x509.CreateCertificate(rand.Reader, &tmpl, c.root, pub, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}, reviewerSPKI(pub)
}

func (c reviewerFixtureCA) listener(t *testing.T, serial int64, clientAuth tls.ClientAuthType, handler http.HandlerFunc) PressureReviewerTransport {
	t.Helper()
	peer, serverPin := c.leaf(t, serial, x509.ExtKeyUsageServerAuth)
	client, clientPin := c.leaf(t, serial+1, x509.ExtKeyUsageClientAuth)
	s := httptest.NewUnstartedServer(handler)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		ClientAuth: clientAuth, ClientCAs: c.pool, Certificates: []tls.Certificate{peer}}
	if clientAuth == tls.RequireAndVerifyClientCert {
		s.TLS.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
				reviewerSPKI(state.PeerCertificates[0].PublicKey) != clientPin {
				return ErrUnavailable
			}
			return nil
		}
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return PressureReviewerTransport{Address: strings.TrimPrefix(s.URL, "https://"), ServerName: "reviewer.test",
		ServerSPKI: serverPin, ClientSPKI: clientPin, RootCertificatesDER: [][]byte{bytes.Clone(c.root.Raw)}, ClientCertificate: client}
}

func TestPressureReviewerReadsExactSignedPair(t *testing.T) {
	p, eKey, oKey := transportTestProjection(t)
	root := newReviewerFixtureCA(t)
	var eCount, oCount atomic.Int32
	makeHandler := func(role ReviewRole, path string, key ed25519.PrivateKey, count *atomic.Int32) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			if r.URL.Path != path || r.URL.RawQuery != "" || r.Method != http.MethodPost || r.ProtoMajor != 1 ||
				r.Header.Get("Content-Type") != "application/json" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
				http.Error(w, "unexpected request", http.StatusBadRequest)
				return
			}
			raw, err := io.ReadAll(io.LimitReader(r.Body, MaxPressureReviewRequestBytes+1))
			challenge, dec := DecodePressureReviewRequest(raw, role)
			at := challenge.Issued
			msg, sig := PressureAttestationMessage(role, challenge, at)
			if err != nil || dec != nil || sig != nil {
				http.Error(w, "malformed request", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"role": string(role), "nonce": hex.EncodeToString(challenge.Nonce[:]),
				"observed_at": at.UTC().Format(time.RFC3339Nano), "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg))})
		}
	}
	e := root.listener(t, 2, tls.RequireAndVerifyClientCert, makeHandler(EnrollmentReviewer, PressureEnrollmentReviewPath, eKey, &eCount))
	o := root.listener(t, 4, tls.RequireAndVerifyClientCert, makeHandler(ObserverReviewer, PressureObserverReviewPath, oKey, &oCount))
	readE, readO, err := NewPressureReviewerReaders(p, e, o)
	if err != nil {
		t.Fatal(err)
	}
	// Construction copied the anchors, certificate and standard private key;
	// later mutations of the caller's original bytes cannot alter the role.
	e.RootCertificatesDER[0][0] ^= 0xff
	e.ClientCertificate.Certificate[0][0] ^= 0xff
	e.ClientCertificate.PrivateKey.(ed25519.PrivateKey)[0] ^= 0xff
	ch, err := p.Begin()
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	if _, err := readE(ctx, ch); !errors.Is(err, ErrUnavailable) || eCount.Load() != 0 {
		t.Fatal("uncoordinated pending challenge dialed")
	}
	if err := p.RefreshPressureReview(ctx, readE, readO); err != nil || eCount.Load() != 1 || oCount.Load() != 1 {
		t.Fatalf("exact pair failed: %v; enrollment=%d observer=%d", err, eCount.Load(), oCount.Load())
	}
	if _, err := p.Current(ctx, p.config.Enrollment.HostID); err != nil {
		t.Fatal("valid exact pair did not mint review")
	}
	e.RootCertificatesDER[0][0] ^= 0xff
	e.ClientCertificate.Certificate[0][0] ^= 0xff
	e.ClientCertificate.PrivateKey.(ed25519.PrivateKey)[0] ^= 0xff
	other := o
	other.ServerSPKI = e.ServerSPKI
	if _, _, err := NewPressureReviewerReaders(p, e, other); !errors.Is(err, ErrUnavailable) {
		t.Fatal("reused server identity")
	}
	other = o
	other.ClientSPKI = e.ClientSPKI
	other.ClientCertificate = e.ClientCertificate
	if _, _, err := NewPressureReviewerReaders(p, e, other); !errors.Is(err, ErrUnavailable) {
		t.Fatal("reused client identity")
	}
}

func TestPressureReviewerRefusalKeepsChallengePrivateOrBounded(t *testing.T) {
	for _, tc := range []string{"no client request", "spki", "dns name", "wrong CA", "redirect", "oversize", "compression", "body timeout"} {
		t.Run(tc, func(t *testing.T) {
			p, _, _ := transportTestProjection(t)
			root := newReviewerFixtureCA(t)
			var reached, wrongRole atomic.Int32
			mode := tls.RequireAndVerifyClientCert
			if tc == "no client request" {
				mode = tls.NoClientCert
			}
			// The second role also acts as a forbidden redirect target.
			o := root.listener(t, 2, tls.RequireAndVerifyClientCert, func(w http.ResponseWriter, r *http.Request) {
				wrongRole.Add(1)
				http.Error(w, "must not read", 500)
			})
			e := root.listener(t, 4, mode, func(w http.ResponseWriter, r *http.Request) {
				reached.Add(1)
				w.Header().Set("Content-Type", "application/json")
				switch tc {
				case "redirect":
					http.Redirect(w, r, "https://"+o.Address+PressureObserverReviewPath, http.StatusTemporaryRedirect)
				case "oversize":
					w.(http.Flusher).Flush()
					_, _ = w.Write(bytes.Repeat([]byte{'x'}, MaxPressureReviewReplyBytes+1))
				case "compression":
					w.Header().Set("Content-Encoding", "gzip")
					_, _ = w.Write([]byte("{}"))
				case "body timeout":
					w.(http.Flusher).Flush()
					select {
					case <-r.Context().Done():
					case <-time.After(4 * time.Second):
					}
				default:
					_, _ = w.Write([]byte("{}"))
				}
			})
			if tc == "spki" {
				e.ServerSPKI = strings.Repeat("a", 64)
			}
			if tc == "wrong CA" {
				e.RootCertificatesDER = [][]byte{newReviewerFixtureCA(t).root.Raw}
			}
			if tc == "dns name" {
				e.ServerName = "not-the-reviewed-san.test"
			}
			readE, readO, err := NewPressureReviewerReaders(p, e, o)
			if err != nil {
				t.Fatal(err)
			}
			budget := 3 * time.Second
			if tc == "body timeout" {
				budget = 500 * time.Millisecond
			}
			ctx, stop := context.WithTimeout(t.Context(), budget)
			defer stop()
			if err := p.RefreshPressureReview(ctx, readE, readO); !errors.Is(err, ErrUnavailable) || wrongRole.Load() != 0 {
				t.Fatalf("unsafe result = %v; other=%d", err, wrongRole.Load())
			}
			want := int32(1)
			if tc == "no client request" || tc == "spki" || tc == "dns name" || tc == "wrong CA" {
				want = 0
			}
			if reached.Load() != want {
				t.Fatalf("HTTP request count = %d, want %d", reached.Load(), want)
			}
		})
	}
}

func TestPressureReviewerRestrictsLiteralNetworksAndCAInput(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::1", "10.2.3.4", "172.16.0.1", "172.31.255.254", "192.168.20.7"} {
		if !privatePressureReviewerAddress(netip.MustParseAddr(address)) {
			t.Fatalf("reviewed private scope refused: %s", address)
		}
	}
	for _, address := range []string{
		"1.1.1.1", "172.32.0.1", "169.254.5.4", "0.0.0.0", "224.0.0.1", "100.64.1.2",
		"fd7a:115c:a1e0::1", "fd11:2233::1", "fe80::1", "2001:4860::1", "::", "::ffff:127.0.0.1",
	} {
		if privatePressureReviewerAddress(netip.MustParseAddr(address)) {
			t.Fatalf("unreviewed endpoint eligible: %s", address)
		}
	}
	root := newReviewerFixtureCA(t)
	leaf, _ := root.leaf(t, 2, x509.ExtKeyUsageServerAuth)
	good := root.root.Raw
	if pressureReviewerRoots([][]byte{good}) == nil {
		t.Fatal("reviewed exact certificate refused")
	}
	for _, values := range [][][]byte{
		nil, {nil}, {leaf.Certificate[0]}, {good, good}, {append(bytes.Clone(good), '\n')},
		{make([]byte, 16<<10+1)}, make([][]byte, 9),
	} {
		if pressureReviewerRoots(values) != nil {
			t.Fatal("unproved, ambient or unbounded CA set accepted")
		}
	}
}

func TestPressureReviewerWithdrawalInterruptsHeldResponse(t *testing.T) {
	p, _, _ := transportTestProjection(t)
	root := newReviewerFixtureCA(t)
	entered, exited := make(chan struct{}), make(chan struct{})
	var other atomic.Int32
	e := root.listener(t, 2, tls.RequireAndVerifyClientCert, func(w http.ResponseWriter, r *http.Request) {
		// Consume the POST before waiting for peer EOF; otherwise
		// net/http does not monitor the idle request socket yet.
		n, err := io.Copy(io.Discard, io.LimitReader(r.Body, MaxPressureReviewRequestBytes+1))
		if err != nil || n < 1 || n > MaxPressureReviewRequestBytes {
			http.Error(w, "not a complete bounded request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.(http.Flusher).Flush()
		close(entered)
		select {
		case <-r.Context().Done():
			close(exited)
		case <-time.After(4 * time.Second):
		}
	})
	o := root.listener(t, 4, tls.RequireAndVerifyClientCert, func(w http.ResponseWriter, r *http.Request) {
		other.Add(1)
		http.Error(w, "must not read", 500)
	})
	readE, readO, err := NewPressureReviewerReaders(p, e, o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.RefreshPressureReview(ctx, readE, readO) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("fixture did not enter body read")
	}
	p.Withdraw()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) || other.Load() != 0 {
			t.Fatalf("withdrew during response: %v other=%d", err, other.Load())
		}
	case <-ctx.Done():
		t.Fatal("withdrawal failed to interrupt the inherited reviewer request")
	}
	select {
	case <-exited:
	case <-ctx.Done():
		t.Fatal("client did not close the interrupted response stream")
	}
}

func TestPressureReviewerTLSHandshakeInheritsOriginalDeadline(t *testing.T) {
	p, _, _ := transportTestProjection(t)
	root := newReviewerFixtureCA(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			close(accepted)
			<-release // deliberately never send a TLS handshake reply
		}
	}()
	_, epin := root.leaf(t, 2, x509.ExtKeyUsageServerAuth)
	key, cpin := root.leaf(t, 3, x509.ExtKeyUsageClientAuth)
	e := PressureReviewerTransport{Address: listener.Addr().String(), ServerName: "reviewer.test",
		ServerSPKI: epin, ClientSPKI: cpin, RootCertificatesDER: [][]byte{root.root.Raw}, ClientCertificate: key}
	var other atomic.Int32
	o := root.listener(t, 4, tls.RequireAndVerifyClientCert, func(w http.ResponseWriter, r *http.Request) {
		other.Add(1)
		http.Error(w, "must not read", 500)
	})
	readE, readO, err := NewPressureReviewerReaders(p, e, o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.RefreshPressureReview(ctx, readE, readO) }()
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("did not exercise stalled TLS handshake")
	}
	select {
	case err := <-done:
		deadline, _ := ctx.Deadline()
		if !errors.Is(err, ErrUnavailable) || time.Now().Before(deadline) || other.Load() != 0 {
			t.Fatalf("request bypassed inherited deadline: %v, %v, %d", err, ctx.Err(), other.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled TLS kept the request after the inherited deadline")
	}
}
