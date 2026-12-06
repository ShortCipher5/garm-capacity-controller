//go:build linux

package nativecontrol

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type keeperEpochTestFixture struct {
	enrollment                keeperEpochEnrollment
	pins                      keeperEpochPins
	listener, reader, unknown *tls.Config
}

func keeperCertDER(c *tls.Config) []byte { return c.Certificates[0].Certificate[0] }

func keeperEpochTestSetup(t *testing.T) keeperEpochTestFixture {
	t.Helper()
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The disposable CA exercises chain validation; it represents no
	// installed or independently administered trust domain.
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	newRole := func(serial int64, reuse ed25519.PrivateKey) *tls.Config {
		t.Helper()
		key := reuse
		if key == nil {
			_, key, err = ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		raw, err := x509.CreateCertificate(rand.Reader, template, ca, key.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Config{RootCAs: roots, ClientCAs: roots, Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: key}}}
	}
	owner, claim, controlClient, controlServer := newRole(2, nil), newRole(3, nil), newRole(4, nil), newRole(5, nil)
	listener, reader, unknown := newRole(6, nil), newRole(7, nil), newRole(8, nil)
	scope := testOwnerEpochScope()
	scope.serverLeaf, scope.serverSPKI = fingerprint(owner), ownerEpochLeafKey(owner)
	scope.claimLeaf, scope.claimSPKI = fingerprint(claim), ownerEpochLeafKey(claim)
	scope.controllerClientLeaf, scope.controllerServerLeaf = fingerprint(controlClient), fingerprint(controlServer)
	epoch := optionalLocalOwnerEpoch(scope, owner, claim)
	enrollment := keeperEpochEnrollment{epoch.scope, epoch.incarnation, keeperCertDER(controlClient), keeperCertDER(controlServer), keeperCertDER(listener), keeperCertDER(reader)}
	pins, err := pinKeeperEpoch(enrollment)
	if err != nil {
		t.Fatal(err)
	}

	// A reissued different leaf under a known controller key is still a
	// role collision. Its fingerprint must differ to test SPKI separation.
	reissued := newRole(9, controlClient.Certificates[0].PrivateKey.(ed25519.PrivateKey))
	aliased := enrollment
	aliased.keeperReaderDER = keeperCertDER(reissued)
	if fingerprint(reissued) == scope.controllerClientLeaf || ownerEpochLeafKey(reissued) != ownerEpochLeafKey(controlClient) {
		t.Fatal("test needs different leaves sharing a known controller key")
	}
	if _, err := pinKeeperEpoch(aliased); !errors.Is(err, ErrControl) {
		t.Fatal("known remote controller key reissued as keeper was accepted", err)
	}
	return keeperEpochTestFixture{enrollment, pins, listener, reader, unknown}
}

func startKeeperEpochTestServer(t *testing.T, f keeperEpochTestFixture, handler http.Handler) *httptest.Server {
	t.Helper()
	cfg, err := keeperEpochListenerTLS(f.listener, f.pins)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = cfg
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func TestKeeperEpochObserverRefusesUnknownPeerReplayAndMissingOwner(t *testing.T) {
	f := keeperEpochTestSetup(t)
	if server, err := newKeeperEpochObserver(nil, f.enrollment, f.listener); server != nil || !errors.Is(err, ErrControl) {
		t.Fatal("caller enrollment without retained owner created observer", err)
	}
	bad := f.enrollment
	bad.controllerServerDER = bad.controllerClientDER
	if _, err := pinKeeperEpoch(bad); !errors.Is(err, ErrControl) {
		t.Fatal("unverifiable remote role DER accepted", err)
	}
	h := &keeperEpochHandler{pins: f.pins, seen: make(map[[32]byte]struct{})}
	server := startKeeperEpochTestServer(t, f, h)
	send := func(clientTLS *tls.Config, method, path, nonce string) (int, error) {
		t.Helper()
		transport := &http.Transport{TLSClientConfig: clientTLS, DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
		req, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(keeperEpochNonce, nonce)
		response, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer response.Body.Close()
		return response.StatusCode, nil
	}
	nonce := strings.Repeat("a", 64)
	if _, err := send(f.unknown, http.MethodGet, keeperEpochPath, nonce); err == nil {
		t.Fatal("CA-trusted unknown role passed the dedicated leaf pin")
	}
	for _, tc := range []struct {
		method, path, nonce string
		status              int
	}{
		{http.MethodPost, keeperEpochPath, nonce, http.StatusBadRequest},
		{http.MethodGet, keeperEpochPath + "?nonce=" + nonce, nonce, http.StatusBadRequest},
		{http.MethodGet, keeperEpochPath, strings.Repeat("0", 64), http.StatusBadRequest},
		{http.MethodGet, keeperEpochPath, nonce, http.StatusServiceUnavailable},
		{http.MethodGet, keeperEpochPath, nonce, http.StatusConflict},
	} {
		if status, err := send(f.reader, tc.method, tc.path, tc.nonce); err != nil || status != tc.status {
			t.Fatalf("keeper handler: status %d, want %d, error %v", status, tc.status, err)
		}
	}
}

func TestKeeperEpochReaderChecksAuthenticatedReplyAndDeadline(t *testing.T) {
	for _, mode := range []string{"match", "old-reply", "scope", "epoch", "version", "nonce", "noncanonical", "server-pin", "late"} {
		t.Run(mode, func(t *testing.T) {
			f := keeperEpochTestSetup(t)
			var mu sync.Mutex
			var prior keeperEpochReply
			entered := make(chan struct{})
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// This is only a wire fixture. It has no owner, held boundary,
				// writeranchor, independently enrolled keeper or authority.
				if mode == "late" {
					close(entered)
					<-r.Context().Done()
					return
				}
				mu.Lock()
				defer mu.Unlock()
				reply := keeperEpochReply{keeperEpochVersion, f.pins.scopeHash, f.pins.incarnation, r.Header.Get(keeperEpochNonce)}
				switch mode {
				case "old-reply":
					if prior != (keeperEpochReply{}) {
						reply = prior
					} else {
						prior = reply
					}
				case "scope":
					reply.ScopeSHA256 = strings.Repeat("a", 64)
				case "epoch":
					reply.Incarnation = strings.Repeat("b", 64)
				case "version":
					reply.Version = "unknown"
				case "nonce":
					reply.Nonce = strings.Repeat("c", 64)
				}
				raw, err := json.Marshal(reply)
				if err != nil {
					t.Error(err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if mode == "noncanonical" {
					raw = append(raw, '\n')
				}
				_, _ = w.Write(raw)
			})
			if mode == "server-pin" {
				// A different actual, CA-trusted server certificate. Keep
				// the reader independently pinned to the original.
				fixture := f
				fixture.listener = f.unknown
				fixture.pins.listener = keeperEpochRoleFromDER(keeperCertDER(f.unknown))
				server := startKeeperEpochTestServer(t, fixture, h)
				reader, err := newKeeperEpochReader(server.URL, f.enrollment, f.reader)
				if err != nil {
					t.Fatal(err)
				}
				if reply, err := reader.observe(t.Context()); reply != (keeperEpochReply{}) || !errors.Is(err, ErrControl) {
					t.Fatal("read accepted another CA-trusted server leaf", err)
				}
				return
			}
			server := startKeeperEpochTestServer(t, f, h)
			reader, err := newKeeperEpochReader(server.URL, f.enrollment, f.reader)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "late" {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { _, err := reader.observe(ctx); done <- err }()
				select {
				case <-entered:
				case <-time.After(2 * time.Second):
					t.Fatal("reader did not reach local fixture")
				}
				cancel()
				select {
				case err := <-done:
					if !errors.Is(err, ErrControl) {
						t.Fatal("cancelled reader accepted", err)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("reader ignored cancellation")
				}
				return
			}
			expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			if got, err := reader.observe(expired); got != (keeperEpochReply{}) || !errors.Is(err, ErrControl) {
				cancel()
				t.Fatal("expired reader accepted an observation", err)
			}
			cancel()
			got, err := reader.observe(t.Context())
			if mode == "match" || mode == "old-reply" {
				if err != nil || got.ScopeSHA256 != f.pins.scopeHash || got.Incarnation != f.pins.incarnation {
					t.Fatal("exact wire fixture response refused", err)
				}
				if mode == "match" {
					return
				}
				got, err = reader.observe(t.Context())
			}
			if got != (keeperEpochReply{}) || !errors.Is(err, ErrControl) {
				t.Fatal("invalid wire fixture response accepted", err)
			}
		})
	}
}

func TestKeeperEpochBudgetEnforcesBothCutoffs(t *testing.T) {
	began := time.Now()
	parent := keeperEpochDeadlineOnlyContext{context.Background(), began.Add(time.Second).UTC()}
	window := keeperEpochWindow(parent, began)
	if !window.hasInherited || window.inheritedDeadline != parent.deadline ||
		!window.elapsedCutoff.Equal(parent.deadline) || window.elapsedCutoff == window.elapsedCutoff.Round(0) {
		t.Fatal("wall-only parent deadline or its monotonic projection was lost")
	}
	// No inherited deadline on this context: acceptance still uses the
	// original parent deadline captured before creating the child context.
	ctx := context.Background()
	if !window.active(ctx, began) || window.active(ctx, window.elapsedCutoff) {
		t.Fatal("strict cutoff was not applied independently of context cancellation")
	}
	wallFirst := window
	wallFirst.elapsedCutoff = began.Add(keeperEpochTimeout)
	if wallFirst.active(ctx, window.elapsedCutoff) {
		t.Fatal("later elapsed cutoff overrode the original absolute deadline")
	}
	elapsedFirst := window
	elapsedFirst.inheritedDeadline = began.Add(time.Hour).UTC()
	if elapsedFirst.active(ctx, window.elapsedCutoff) ||
		elapsedFirst.active(ctx, window.elapsedCutoff.Add(time.Nanosecond)) {
		t.Fatal("later inherited deadline overrode the local elapsed cutoff")
	}
	if got := keeperEpochWindow(ctx, began); got.hasInherited || got.elapsedCutoff != began.Add(keeperEpochTimeout) {
		t.Fatal("absent inherited deadline changed the local limit")
	}
	if got := keeperEpochWindow(keeperEpochDeadlineOnlyContext{ctx, began.Add(time.Hour)}, began); !got.hasInherited ||
		got.inheritedDeadline != began.Add(time.Hour) || got.elapsedCutoff != began.Add(keeperEpochTimeout) {
		t.Fatal("later monotonic parent deadline was not retained or widened the local limit")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if window.active(cancelled, began) {
		t.Fatal("canceled read was accepted before its cutoff")
	}
}

type keeperEpochDeadlineOnlyContext struct {
	context.Context
	deadline time.Time
}

func (c keeperEpochDeadlineOnlyContext) Deadline() (time.Time, bool) { return c.deadline, true }
