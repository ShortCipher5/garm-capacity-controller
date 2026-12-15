// Disposable localhost-only browser test fixture. Never contacts infrastructure.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"log"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// testCertificate creates a fresh, in-memory key for this disposable server.
// Only its public-key fingerprint is written for the test browser allowlist.
func testCertificate() (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "disposable-admin-browser-test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	hash := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, base64.StdEncoding.EncodeToString(hash[:]), nil
}

func main() {
	dir, err := os.MkdirTemp("", "admin-browser-test-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)
	budget := admission.Resources{CPU: 4000, RAM: 8192, Runners: 4}
	now := time.Now()
	config := admission.Config{Global: budget, Hosts: map[string]admission.Host{"host-a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: now, CPUCapMillis: 3000}}, Pools: map[string]admission.Pool{"pool-a": {Budget: budget, Hosts: []string{"host-a"}}}, MaxObservationAge: time.Hour}
	store, err := admission.OpenSQLite(filepath.Join(dir, "ledger.db"), config)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()
	fence, err := store.BeginReconciliation(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	now = time.Now()
	err = store.CompleteReconciliation(context.Background(), fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{Host: "host-a", ObservedAt: now, Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}}, Resources: browserFixtureInventory()})
	if err != nil {
		log.Fatal(err)
	}
	// Measured utilization for host-a: three five-minute samples, a fifteen
	// minute monitoring gap, then two more samples. The operator chart must
	// render the gap as a break, never a fabricated bridge or zero-fill.
	base := time.Now().UTC().Truncate(time.Second).Add(-30 * time.Minute)
	for index, sample := range []struct {
		offset    time.Duration
		cpuMillis int64
		ramMiB    int64
		diskMiB   int64
	}{
		{0, 1200, 2048, 10240},
		{5 * time.Minute, 1500, 2304, 10496},
		{10 * time.Minute, 1800, 2560, 10752},
		{25 * time.Minute, 900, 1536, 11008},
		{26 * time.Minute, 1000, 1600, 11059},
	} {
		if err := store.RecordUsageSample(context.Background(), "host-a", base.Add(sample.offset), sample.cpuMillis, sample.ramMiB, sample.diskMiB, "fixture-collector"); err != nil {
			log.Fatalf("usage sample %d: %v", index, err)
		}
	}
	assets := os.Getenv("GARM_E2E_ASSET_DIR")
	if assets == "" {
		assets = "dist"
	}
	root, err := os.OpenRoot(assets)
	if err != nil {
		log.Fatal(err)
	}
	defer root.Close()
	handler, err := adminview.New(store, strings.Repeat("a", 64), root, false)
	if err != nil {
		log.Fatal(err)
	}
	if os.Getenv("GARM_E2E_OBSERVATIONS") == "synthetic" {
		closeArchive, err := fixtureArchive(dir, handler)
		if err != nil {
			log.Fatal(err)
		}
		defer closeArchive()
	}
	if err := handler.EnableManagement(strings.Repeat("c", 64)); err != nil {
		log.Fatal(err)
	}
	garmManager, closeGarm, err := browserGarm(dir)
	if err != nil {
		log.Fatal(err)
	}
	defer closeGarm()
	if err := handler.SetGarmManager(garmManager, true); err != nil {
		log.Fatal(err)
	}
	onboardingManager, closeOnboarding, err := browserOnboarding(store)
	if err != nil {
		log.Fatal(err)
	}
	defer closeOnboarding()
	if err := handler.SetOnboarding(onboardingManager, strings.Repeat("c", 64)); err != nil {
		log.Fatal(err)
	}
	closeWorkflows, err := browserWorkflows(dir, handler)
	if err != nil {
		log.Fatal(err)
	}
	defer closeWorkflows()
	address := os.Getenv("GARM_E2E_LISTEN")
	if address != "127.0.0.1:0" {
		address = "127.0.0.1:4173"
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		log.Fatal(err)
	}
	server := httptest.NewUnstartedServer(fleetJourneyFixture(handler, store, os.Getenv("GARM_E2E_RECONCILE_TOKEN")))
	server.Listener.Close()
	server.Listener = listener
	certificate, spki, err := testCertificate()
	if err != nil {
		log.Fatal(err)
	}
	// Worker fixtures read this only after Playwright's readiness probe succeeds.
	spkiFile := os.Getenv("GARM_E2E_SPKI_FILE")
	if spkiFile == "" {
		spkiFile = ".admin-test-spki"
	}
	if err := os.WriteFile(spkiFile, []byte(spki+"\n"), 0600); err != nil {
		log.Fatal(err)
	}
	defer os.Remove(spkiFile)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}}
	server.StartTLS()
	defer server.Close()
	log.Printf("Disposable browser fixture ready on %s", server.URL)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	<-ctx.Done()
}
