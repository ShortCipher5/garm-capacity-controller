package incusapi

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func TestWitnessStockTLSMatchesObservedClientKey(t *testing.T) {
	var server *httptest.Server
	var requests atomic.Int32
	var withdrawOnRead atomic.Bool
	var ownerLive atomic.Bool
	ownerLive.Store(true)
	peerKey := make(chan string, 4)
	server, credentials := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "GET" || r.URL.Path != "/1.0" || r.URL.Query().Get("project") != "runners" || r.TLS.DidResume ||
			len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		peerKey <- fmt.Sprintf("%x", sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo))
		if withdrawOnRead.Load() {
			ownerLive.Store(false)
		}
		writeSync(w, physicalRoot(server))
	}))
	client := witnessFixtureClient(t, server, credentials)
	ctx := context.Background()
	owner := ownerLive.Load
	identity, err := client.PhysicalIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	<-peerKey
	if result, err := client.WitnessStockTLS(ctx, identity, owner); err == nil || result.ClientKeyFingerprint() != "" || requests.Load() != 1 {
		t.Fatal("unbound evidence reached the server or returned a fingerprint")
	}
	if err := client.PinPhysicalIdentity(identity); err != nil {
		t.Fatal(err)
	}
	result, err := client.WitnessStockTLS(ctx, identity, owner)
	if err != nil || result.PhysicalIdentity() != identity || requests.Load() != 2 {
		t.Fatalf("fresh pinned witness unavailable: %v", err)
	}
	select {
	case observed := <-peerKey:
		if result.ClientKeyFingerprint() != observed {
			t.Fatal("witness did not name the authenticated client key")
		}
	default:
		t.Fatal("server saw no authenticated client key")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if result, err := client.WitnessStockTLS(canceled, identity, owner); err == nil || result.ClientKeyFingerprint() != "" || requests.Load() != 2 {
		t.Fatal("canceled witness reached the server or returned a fingerprint")
	}
	withdrawOnRead.Store(true)
	if result, err := client.WitnessStockTLS(ctx, identity, owner); err == nil || result.ClientKeyFingerprint() != "" || requests.Load() != 3 {
		t.Fatal("evidence escaped a withdrawn owner")
	}
}

func TestWitnessStockTLSRefusesServerNotRequestingClientCert(t *testing.T) {
	fixture, credentials := tlsFixture(t, http.NotFoundHandler())
	var server *httptest.Server
	server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 0 {
			t.Error("fixture unexpectedly received a client certificate")
		}
		writeSync(w, physicalRoot(server))
	}))
	server.TLS = &tls.Config{Certificates: fixture.TLS.Certificates, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	client := witnessFixtureClient(t, server, credentials)
	identity, err := client.PhysicalIdentity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := client.PinPhysicalIdentity(identity); err != nil {
		t.Fatal(err)
	}
	if result, err := client.WitnessStockTLS(context.Background(), identity, func() bool { return true }); err == nil || result.ClientKeyFingerprint() != "" {
		t.Fatal("trusted root alone minted client-key evidence")
	}
}

func witnessFixtureClient(t *testing.T, server *httptest.Server, credentials *tls.Config) *Client {
	t.Helper()
	dir := t.TempDir()
	files := securefiles.TLSFiles{CA: filepath.Join(dir, "ca"), Certificate: filepath.Join(dir, "cert"), Key: filepath.Join(dir, "key")}
	pair := credentials.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	for path, data := range map[string][]byte{
		files.CA:          pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[1]}),
		files.Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}),
		files.Key:         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}),
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	client, err := NewStockClientFromTLSFiles(server.URL, "runners", files)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}
