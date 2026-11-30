package demandrepair

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestCIWorkflowRuntimePrivateLifecycle(t *testing.T) {
	ctx := t.Context()
	if r, err := buildCIWorkflowRuntime(nil, ciWorkflowRuntimeConfig{}, nil, 0); r != nil || err != nil {
		t.Fatal("disabled runtime performed startup work")
	}
	trust, authorized, wrong, pin := ciWorkflowTestTLS(t)
	missing := filepath.Join(t.TempDir(), "missing.db")
	c := ciWorkflowTestRuntimeConfig(trust, pin, missing, "")
	var calls atomic.Int32
	called := make(chan int32, 10)
	canceled := make(chan struct{})
	wait := make(chan struct{})
	var fakeRSA rsa.PublicKey // key read tests never exercise signatures
	k1 := &ciOIDCKeys{keys: map[string]*rsa.PublicKey{"one": &fakeRSA}, fetched: time.Now()}
	k2 := &ciOIDCKeys{keys: map[string]*rsa.PublicKey{"two": &fakeRSA}, fetched: time.Now()}
	var active atomic.Pointer[ciWorkflowRuntime]
	fetch := func(ctx context.Context) (*ciOIDCKeys, error) {
		n := calls.Add(1)
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > ciWorkflowRefreshTimeout {
			t.Error("unbounded fetch")
		}
		called <- n
		switch n {
		case 1:
			return k1, nil
		case 2:
			return nil, ErrObservation
		case 3:
			<-wait
			return k2, nil
		default:
			<-ctx.Done()
			r := active.Load()
			if r != nil {
				r.enrollment.mu.RLock()
				if r.enrollment.scope != nil {
					t.Error("refresh canceled before enrollment revoked")
				}
				r.enrollment.mu.RUnlock()
			}
			close(canceled)
			return nil, ctx.Err()
		}
	}
	if r, err := buildCIWorkflowRuntime(ctx, c, fetch, time.Minute); r != nil || err == nil || calls.Load() != 0 {
		t.Fatal("missing store unexpectedly adopted or fetched keys")
	}
	path := ciReceiptTestPath(t)
	st, err := initializeCIMetadataReceiptStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	c.ledgerPath, c.ledgerLineage = path, st.lineage
	if st.close() != nil {
		t.Fatal("fixture store did not close")
	}
	if r, err := buildCIWorkflowRuntime(ctx, c, func(context.Context) (*ciOIDCKeys, error) {
		return &ciOIDCKeys{keys: k1.keys, fetched: time.Now().Add(-ciOIDCKeyTTL)}, nil
	}, time.Minute); r != nil || err == nil {
		t.Fatal("runtime started without a fresh key snapshot")
	}
	life, stop := context.WithCancel(ctx)
	defer stop()
	r, err := buildCIWorkflowRuntime(life, c, fetch, 25*time.Millisecond)
	if err != nil || r == nil {
		t.Fatal("valid synthetic runtime refused", err)
	}
	active.Store(r)
	defer r.close(ctx)
	if r.server.Addr != "127.0.0.1:0" || r.server.ReadHeaderTimeout != 3*time.Second || r.server.ReadTimeout != 5*time.Second || r.server.WriteTimeout <= ciWorkflowSubmissionTimeout ||
		r.server.IdleTimeout == 0 || r.server.MaxHeaderBytes < ciOIDCMaxJWT || r.server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || r.server.TLSConfig.MinVersion != tls.VersionTLS13 {
		t.Fatal("runtime opened a socket or omitted private transport limits")
	}
	// A synthetic owner binds a local loopback listener; production config
	// and gateway are not involved. Valid client identity still needs OIDC.
	srv := httptest.NewUnstartedServer(r.server.Handler)
	srv.Config = r.server
	srv.TLS = r.server.TLSConfig
	srv.StartTLS()
	defer srv.Close()
	request := func(cfg *tls.Config, want int, handshakeFail bool) {
		t.Helper()
		tr := &http.Transport{TLSClientConfig: cfg}
		defer tr.CloseIdleConnections()
		cli := &http.Client{Transport: tr, Timeout: 2 * time.Second}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+ciWorkflowSubmissionPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer synthetic-invalid-assertion")
		resp, err := cli.Do(req)
		if handshakeFail {
			if err == nil {
				resp.Body.Close()
				t.Fatal("client without certificate passed mTLS")
			}
			return
		}
		if err != nil {
			t.Fatal("unexpected TLS failure", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want || len(body) != 0 || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("unexpected private request", resp.StatusCode, len(body), err)
		}
	}
	request(&tls.Config{RootCAs: authorized.RootCAs, MinVersion: tls.VersionTLS13}, 0, true)
	request(wrong, http.StatusNotFound, false)
	request(authorized, http.StatusUnauthorized, false)
	for want := int32(1); want <= 3; want++ {
		select {
		case got := <-called:
			if got != want {
				t.Fatalf("unexpected refresh sequence %d", got)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("background refresh did not run")
		}
	}
	if r.keys.Load() != k1 {
		t.Fatal("transient refresh failure evicted fresh previous key")
	}
	close(wait)
	select {
	case got := <-called:
		if got != 4 {
			t.Fatal("unexpected refresh sequence")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("refresh did not continue")
	}
	if r.keys.Load() != k2 {
		t.Fatal("scheduled successful key refresh not published")
	}
	stop()
	if r.close(ctx) != nil || r.close(ctx) != nil {
		t.Fatal("shutdown not idempotent")
	}
	select {
	case <-canceled:
	default:
		t.Fatal("shutdown did not wait for refresh")
	}
	if r.keys.Load() != nil || r.life.Err() == nil || r.store.db.PingContext(ctx) == nil {
		t.Fatal("shutdown retained live keys or store")
	}
}

func ciWorkflowTestRuntimeConfig(trust *tls.Config, pin [32]byte, path, lineage string) ciWorkflowRuntimeConfig {
	repo := CIRepository{Repository: Repository{GarmID: "fixture", Host: "github.com", Owner: "owner", Name: "repo"}, GitHubID: ciRepoID}
	f := func(context.Context, string) (string, error) { return "", ErrObservation } // TLS test never reaches upstream
	return ciWorkflowRuntimeConfig{enabled: true, oidc: ciOIDCEnrollment{Repo: repo, OwnerID: 39, Audience: "garm:offline", Subject: "repo:owner/repo:ref:refs/heads/main"}, workflowID: 10,
		pins: []ciWorkflowFilePin{{repo, ".github/workflows/ci.yml", defSHA}}, actionRef: "fixture-actions", contentsRef: "fixture-contents", resolveActions: f, resolveContents: f,
		githubTrust: &tls.Config{RootCAs: trust.ClientCAs}, serverTrust: trust, relaySPKI: pin, ledgerPath: path, ledgerLineage: lineage}
}

func ciWorkflowTestTLS(t *testing.T) (*tls.Config, *tls.Config, *tls.Config, [32]byte) {
	t.Helper()
	makeKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	now := time.Now()
	caKey := makeKey()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Offline fixture CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caRaw, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := x509.ParseCertificate(caRaw)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parent)
	makeLeaf := func(num int64, role x509.ExtKeyUsage) tls.Certificate {
		k := makeKey()
		leaf := &x509.Certificate{SerialNumber: big.NewInt(num), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{role}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
		raw, err := x509.CreateCertificate(rand.Reader, leaf, parent, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		chain, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: k, Leaf: chain}
	}
	leaf, client, stranger := makeLeaf(2, x509.ExtKeyUsageServerAuth), makeLeaf(3, x509.ExtKeyUsageClientAuth), makeLeaf(4, x509.ExtKeyUsageClientAuth)
	x := func(c tls.Certificate) *tls.Config {
		return &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13}
	}
	return &tls.Config{ClientCAs: pool, Certificates: []tls.Certificate{leaf}}, x(client), x(stranger), sha256.Sum256(client.Leaf.RawSubjectPublicKeyInfo)
}

func TestCIWorkflowRuntimeRequiresActualLoopbackAddresses(t *testing.T) {
	_, authorized, _, pin := ciWorkflowTestTLS(t)
	leaf := authorized.Certificates[0].Leaf
	tcp := func(ip string, port int) *net.TCPAddr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: port} }
	for _, tc := range []struct {
		name  string
		local net.Addr
		peer  string
		allow bool
	}{
		{"exact", tcp("127.0.0.1", 4443), "127.0.0.1:4444", true},
		{"missing local", nil, "127.0.0.1:4444", false},
		{"typed nil local", (*net.TCPAddr)(nil), "127.0.0.1:4444", false},
		{"non-TCP local", &net.UnixAddr{Name: "fixture.sock", Net: "unix"}, "127.0.0.1:4444", false},
		{"nonloopback local", tcp("192.0.2.8", 4443), "127.0.0.1:4444", false},
		{"another IPv4 loopback local", tcp("127.0.0.2", 4443), "127.0.0.1:4444", false},
		{"IPv6 local", tcp("::1", 4443), "127.0.0.1:4444", false},
		{"invalid local port", tcp("127.0.0.1", 65536), "127.0.0.1:4444", false},
		{"missing peer", tcp("127.0.0.1", 4443), "", false},
		{"nonloopback peer", tcp("127.0.0.1", 4443), "192.0.2.8:4444", false},
		{"another IPv4 loopback peer", tcp("127.0.0.1", 4443), "127.0.0.2:4444", false},
		{"IPv6 peer", tcp("127.0.0.1", 4443), "[::1]:4444", false},
		{"mapped IPv6 peer", tcp("127.0.0.1", 4443), "[::ffff:127.0.0.1]:4444", false},
		{"invalid peer port", tcp("127.0.0.1", 4443), "127.0.0.1:0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			if tc.local != nil {
				ctx = context.WithValue(ctx, http.LocalAddrContextKey, tc.local)
			}
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, ciWorkflowSubmissionPath, nil)
			req.RemoteAddr = tc.peer
			req.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
			req.Header.Set("Forwarded", "for=127.0.0.1")
			req.Header.Set("X-Forwarded-For", "127.0.0.1")
			r := &ciWorkflowRuntime{life: ctx}
			calls := 0
			w := httptest.NewRecorder()
			r.wrap(pin, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.WriteHeader(http.StatusNoContent)
			})).ServeHTTP(w, req)
			if tc.allow {
				if w.Code != http.StatusNoContent || calls != 1 {
					t.Fatal("valid exact loopback request refused")
				}
			} else if w.Code != http.StatusNotFound || calls != 0 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("invalid transport reached the submission handler")
			}
		})
	}
}

// Exercise a real mTLS connection using only a disposable loopback socket.
// Override the connection's LocalAddr as a synthetic nonloopback accept;
// net/http, not the request, will supply the address to the wrapper.
type ciWorkflowTestAddrListener struct{ net.Listener }

func (l ciWorkflowTestAddrListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return ciWorkflowTestAddrConn{c}, nil
}

type ciWorkflowTestAddrConn struct{ net.Conn }

func (c ciWorkflowTestAddrConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 8), Port: 4443}
}

func TestCIWorkflowRuntimeRejectsNonLoopbackLocalWithVerifiedRelay(t *testing.T) {
	trust, authorized, _, pin := ciWorkflowTestTLS(t)
	config, err := ciWorkflowTransportTLS(trust)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	r := &ciWorkflowRuntime{life: ctx}
	var calls atomic.Int32
	handler := r.wrap(pin, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	srv := httptest.NewUnstartedServer(handler)
	srv.Config = ciWorkflowPrivateServer(config, ctx, handler)
	srv.TLS = config
	srv.Listener = ciWorkflowTestAddrListener{srv.Listener}
	srv.StartTLS()
	defer srv.Close()
	tr := &http.Transport{TLSClientConfig: authorized}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	resp, err := client.Get(srv.URL + ciWorkflowSubmissionPath)
	if err != nil {
		t.Fatal("authorized client should complete mTLS", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || calls.Load() != 0 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("mTLS let a nonloopback transport reach the handler: status=%d calls=%d", resp.StatusCode, calls.Load())
	}
}
