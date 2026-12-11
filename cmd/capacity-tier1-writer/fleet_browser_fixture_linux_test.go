//go:build linux && fleet_browser_fixture

package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Playwright starts this short-lived test binary with its own disposable ledger,
// operator certificate and loopback listener. Closing stdin releases the fixture.
func TestServeFleetBrowserFixture(t *testing.T) {
	assets := os.Getenv("GARM_FLEET_BROWSER_ASSETS")
	if !filepath.IsAbs(assets) {
		t.Fatal("built fixture assets required")
	}
	ctx := t.Context()
	pki := newCLITestPKI(t)
	db, id, _, _, _, tlsConfig, operator := setupActivatedCLILedger(t, pki)
	srv, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{Database: db, IdentityFile: id, ServerTLS: tlsConfig})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	cert, _, _ := pki.mintFiles(t, "fixture-dashboard", false)
	dir := t.TempDir()
	read, write := filepath.Join(dir, "read.token"), filepath.Join(dir, "write.token")
	if err := os.WriteFile(read, []byte(strings.Repeat("a", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(write, []byte(strings.Repeat("b", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	binding, err := srv.Store().LookupHostBinding(ctx, "host-a")
	if err != nil {
		t.Fatal(err)
	}
	cfg := writerServeConfig{FleetDashboard: &writerFleetDashboardConfig{
		Listener: writerJobUsageDashboardConfig{Listen: address, Token: read, Assets: assets, TLS: cert}, WriteToken: write,
		HostObservations: startBrowserMetricsFixture(t, binding.Sequence),
	}}
	stop, err := startWriterFleetDashboard(ctx, srv, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	raw, err := os.ReadFile(cert.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	info, err := json.Marshal(map[string]string{"url": "https://" + address, "ca": operator.CA, "cert": operator.Certificate, "key": operator.Key, "spki": base64.StdEncoding.EncodeToString(spki[:])})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("Writer browser fixture " + string(info))
	bufio.NewScanner(os.Stdin).Scan()
}
