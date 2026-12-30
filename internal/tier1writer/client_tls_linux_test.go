//go:build linux

package tier1writer

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	common "github.com/cloudbase/garm-provider-common/params"
)

func TestTier1WriterClientPinsLeafDuringTLS13Handshake(t *testing.T) {
	pki := newWriterTestPKI(t)
	server, serverFP := pki.mintTLS(t, "fixture-writer", false)
	_, wrongFP := pki.mintTLS(t, "other-trusted-writer", false)
	operator, operatorFP := pki.mintTLS(t, "fixture-operator", true)

	var handled atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handled.Add(1)
		leaf := verifiedPeerLeaf(r.TLS)
		if r.Method != http.MethodGet || r.URL.Path != RouteStatus ||
			leaf == nil || LeafFingerprint(leaf) != operatorFP {
			t.Error("request did not reach handler with the completed pinned mTLS session")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		incomplete := *r.TLS
		incomplete.HandshakeComplete = false
		if verifiedPeerLeaf(&incomplete) != nil {
			t.Error("HTTP verification accepted an incomplete handshake")
		}
		writeJSON(w, http.StatusOK, admission.Tier1ActiveStatusReport{})
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{
		Certificates: server.Certificates,
		ClientCAs:    pki.roots.Clone(),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	status := func(pin string, trust *tls.Config) error {
		c, err := NewClient(ClientConfig{Endpoint: srv.URL, ServerLeafFingerprint: pin}, trust)
		if err != nil {
			return err
		}
		defer c.Close()
		_, err = c.Status(ctx)
		return err
	}

	if err := status(serverFP, operator); err != nil || handled.Load() != 1 {
		t.Fatalf("valid TLS 1.3 writer did not reach HTTP exactly once: calls=%d error=%v", handled.Load(), err)
	}
	if err := status(wrongFP, operator); !errors.Is(err, ErrUnavailable) || handled.Load() != 1 {
		t.Fatalf("same-CA wrong writer pin reached HTTP or returned unexpected error: calls=%d error=%v", handled.Load(), err)
	}
	untrusted := operator.Clone()
	untrusted.RootCAs = newWriterTestPKI(t).roots
	if err := status(serverFP, untrusted); !errors.Is(err, ErrUnavailable) || handled.Load() != 1 {
		t.Fatalf("correct pin without trusted CA reached HTTP or returned unexpected error: calls=%d error=%v", handled.Load(), err)
	}
}

func TestEnrolledGatewayAndAllocatorDoNotFollowWriterGeneration(t *testing.T) {
	pki := newWriterTestPKI(t)
	server, serverFP := pki.mintTLS(t, "fixture-writer", false)
	gatewayTLS, _ := pki.mintTLS(t, "fixture-gateway", true)
	allocatorTLS, _ := pki.mintTLS(t, "fixture-allocator", true)
	lineage := strings.Repeat("a", 64)
	var generation atomic.Uint64
	generation.Store(1)
	var writes atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(expectedWriterLineageHeader) != lineage {
			t.Error("request omitted the enrolled writer lineage")
		}
		switch r.URL.Path {
		case RouteStatus:
			writeJSON(w, http.StatusOK, admission.Tier1ActiveStatusReport{Activated: true, LineageID: lineage, Generation: generation.Load()})
		case RoutePlanningState:
			writeJSON(w, http.StatusOK, PlanningStateResponse{Generation: generation.Load()})
		case RouteGatewayList:
			writeJSON(w, http.StatusOK, []common.ProviderInstance{})
		default:
			writes.Add(1)
			w.WriteHeader(http.StatusConflict)
		}
	}))
	srv.TLS = &tls.Config{
		Certificates: server.Certificates, ClientCAs: pki.roots.Clone(), ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cfg := ClientConfig{Endpoint: srv.URL, ServerLeafFingerprint: serverFP, ExpectedLineageID: lineage, ExpectedGeneration: 1}
	gwClient, err := NewClient(cfg, gatewayTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer gwClient.Close()
	allocClient, err := NewClient(cfg, allocatorTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer allocClient.Close()
	auth := admission.StockProviderAuthority{Controller: "controller", PoolID: "pool", ProviderName: "stock", ClientFingerprint: strings.Repeat("b", 64)}
	bridge, err := NewGatewayStockBridge(gwClient, auth.Controller, []admission.StockProviderAuthority{auth})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gwClient.Status(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := allocClient.ReadPlanningState(ctx); err != nil {
		t.Fatal(err)
	}

	generation.Store(2)
	if _, err := bridge.CreateStockProvider(ctx, common.BootstrapInstance{Name: "runner", PoolID: auth.PoolID}, auth); !errors.Is(err, gateway.ErrUnavailable) {
		t.Fatalf("stale gateway CREATE returned %v", err)
	}
	if _, err := allocClient.ReadPlanningState(ctx); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale allocator planning returned %v", err)
	}
	if _, err := allocClient.IssueGrants(ctx, strings.Repeat("c", 64), 2, admission.BrokerGrantBatch{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale allocator grant returned %v", err)
	}
	if _, err := gwClient.DeleteStockProviderWithReason(ctx, strings.Repeat("d", 64), 2, "", auth); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale gateway DELETE returned %v", err)
	}
	if got := writes.Load(); got != 0 {
		t.Fatalf("stale clients sent %d writes", got)
	}
	if _, err := bridge.ListStockProvider(ctx, auth); err != nil {
		t.Fatalf("stale gateway could not read the pinned lineage: %v", err)
	}
}

func TestManagedWriterRelayTLSIdentity(t *testing.T) {
	pki := newWriterTestPKI(t)
	server, pin := pki.mintTLSWithIPs(t, "enrolled-writer", false, []net.IP{net.ParseIP("172.31.254.2")})
	_, wrongPin := pki.mintTLS(t, "wrong-leaf", false)
	gatewayTLS, gatewayFP := pki.mintTLS(t, "gateway", true)
	allocatorTLS, allocatorFP := pki.mintTLS(t, "allocator", true)
	lineage := strings.Repeat("a", 64)
	const relay = "172.31.248.1:19440"

	var handled atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handled.Add(1)
		peer := verifiedPeerLeaf(r.TLS)
		if r.Host != relay || r.Header.Get(expectedWriterLineageHeader) != lineage ||
			peer == nil || (LeafFingerprint(peer) != gatewayFP && LeafFingerprint(peer) != allocatorFP) {
			t.Error("relay request changed endpoint, lineage, or role certificate")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, admission.Tier1ActiveStatusReport{Activated: true, LineageID: lineage, Generation: 1})
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{
		Certificates: server.Certificates, ClientCAs: pki.roots.Clone(), ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	cfg := ClientConfig{
		Endpoint: "https://" + relay, RelayTLSServerName: "172.31.254.2",
		ServerLeafFingerprint: pin, ExpectedLineageID: lineage, ExpectedGeneration: 1,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	status := func(config ClientConfig, role *tls.Config) error {
		c, err := NewClient(config, role)
		if err != nil {
			return err
		}
		defer c.Close()
		// Test-only adapter emulates the independently bound TCP relay using
		// a loopback fixture. The production transport and TLS verification
		// still derive their destination and identity from config.
		c.http.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != relay {
				t.Errorf("wrong relay dial target %s", addr)
				return nil, ErrUnavailable
			}
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}
		_, err = c.Status(ctx)
		return err
	}
	for _, role := range []*tls.Config{gatewayTLS, allocatorTLS} {
		if err := status(cfg, role); err != nil {
			t.Fatal(err)
		}
	}
	wrongName := cfg
	wrongName.RelayTLSServerName = "172.31.254.1"
	wrongLeaf := cfg
	wrongLeaf.ServerLeafFingerprint = wrongPin
	direct := cfg
	direct.RelayTLSServerName = ""
	untrusted := gatewayTLS.Clone()
	untrusted.RootCAs = newWriterTestPKI(t).roots
	for _, bad := range []struct {
		config ClientConfig
		role   *tls.Config
	}{{wrongName, gatewayTLS}, {wrongLeaf, gatewayTLS}, {direct, gatewayTLS}, {cfg, untrusted}} {
		if err := status(bad.config, bad.role); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("unverified TLS relay reached HTTP or gave unexpected error: %v", err)
		}
	}
	if handled.Load() != 2 {
		t.Fatalf("only two valid role calls may reach the handler, got %d", handled.Load())
	}

	for _, change := range []func(*ClientConfig){
		func(c *ClientConfig) { c.Endpoint = "https://172.31.248.1:9440" },
		func(c *ClientConfig) { c.Endpoint = "https://127.0.0.1:19440" },
		func(c *ClientConfig) { c.Endpoint = "https://relay.example:19440" },
		func(c *ClientConfig) { c.Endpoint += "/extra" },
		func(c *ClientConfig) { c.Endpoint += "#fragment" },
		func(c *ClientConfig) { c.Endpoint = "https://user@" + relay },
		func(c *ClientConfig) { c.RelayTLSServerName = "8.8.8.8" },
		func(c *ClientConfig) { c.RelayTLSServerName = "writer.example" },
		func(c *ClientConfig) { c.RelayTLSServerName = "172.31.248.1" },
		func(c *ClientConfig) { c.ExpectedGeneration = 0 },
		func(c *ClientConfig) { c.ExpectedLineageID = "" },
		func(c *ClientConfig) { c.ServerLeafFingerprint = "bad" },
	} {
		bad := cfg
		change(&bad)
		if !errors.Is(bad.ValidateRelayTLSName(), ErrUnavailable) {
			t.Fatalf("invalid relay config accepted by static validation: %+v", bad)
		}
		if c, err := NewClient(bad, gatewayTLS); c != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatal("invalid relay config accepted by client constructor", err)
		}
	}
}
