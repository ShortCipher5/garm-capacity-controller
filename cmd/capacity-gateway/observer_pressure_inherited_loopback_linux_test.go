//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observerpressureowner"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const pressureLoopbackChildAddress = "GARM_TEST_PRESSURE_LOOPBACK_ADDRESS"
const pressureLoopbackChildDir = "GARM_TEST_PRESSURE_LOOPBACK_DIR"

func TestInheritedPressureOwnerWithdrawsSignedLoopbackObserver(t *testing.T) {
	if addr := os.Getenv(pressureLoopbackChildAddress); addr != "" {
		runInheritedPressureLoopbackFixture(t, addr, os.Getenv(pressureLoopbackChildDir))
		return
	}
	for range 3 {
		if tryInheritedPressureLoopbackFixture(t) {
			return
		}
	}
	t.Fatal("three independently picked loopback ports were already in use")
}

func runInheritedPressureLoopbackFixture(t *testing.T, addr, dir string) {
	t.Helper()
	host, _, err := net.SplitHostPort(addr)
	info, statErr := os.Stat(dir)
	if err != nil || host != "127.0.0.1" || statErr != nil || !info.IsDir() {
		t.Fatal("invalid disposable fixture scope")
	}
	raw, bundle, _, expires := observerPressurePreparedBundleFixture(t)
	owner, stop, err := observerpressureowner.WatchInherited(t.Context(), 3, expires)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	bundle.authority = owner
	config, _ := observerPressureLoopbackConfigFixture(t, addr)
	config.Stock.Controller = "11111111-1111-4111-8111-111111111111"
	config.Stock.Providers = []string{"fixture"}
	config.Stock.Repositories = []string{"22222222-2222-4222-8222-222222222222"}
	if err := os.WriteFile(config.TokenFile, []byte(strings.Repeat("b", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	proof := combinedObserverPressureApprovalFixture(t, config)
	bundle.reservations = combinedObserverPressureReservationsFixture(t, proof)
	body, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	envelope, trust := signObserverPressureBundleFixture(t, bundle, digest, key, expires)
	topology := completeObserverPressureArtifactFixture(t, bundle, digest, proof)
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	configPath := write("config.json", body)
	paths := map[string]string{
		observerPressureDeploymentEnvelopePath: write("envelope.json", envelope),
		observerPressureDeploymentBundlePath:   write("topology.json", topology),
		observerPressureDeploymentManifestPath: write("manifest.json", raw),
	}
	base, err := prepareCurrentObserverPressureCandidate(configPath, bundle, func(b *observerPressurePilotApprovalBundle, d [32]byte) (*observerSignedPressureLaunchInput, error) {
		return loadObserverPressureDeploymentArtifacts(b, d, trust, func(path string, limit int64) ([]byte, error) {
			return securefiles.Read(paths[path], limit)
		}, time.Now)
	})
	if err != nil {
		t.Fatal(err)
	}
	launch, err := prepareSignedObserverPressureStartupFromDormant(t.Context(), base)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(config.ServerTLS.CA)
	if err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ready+".tmp", ca, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(ready+".tmp", ready); err != nil {
		t.Fatal(err)
	}
	if err := servePreparedSignedObserverPressure(t.Context(), launch, nil); errors.Is(err, syscall.EADDRINUSE) {
		os.Exit(77)
	} else if err != nil {
		t.Fatal(err)
	}
	if owner.Err() == nil || t.Context().Err() != nil || !time.Now().Before(expires) {
		t.Fatal("observer did not stop from withdrawal of the inherited owner")
	}
}

func tryInheritedPressureLoopbackFixture(t *testing.T) bool {
	t.Helper()
	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := reserved.Addr().String()
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInheritedPressureOwnerWithdrawsSignedLoopbackObserver$")
	cmd.Env = append(os.Environ(), pressureLoopbackChildAddress+"="+addr, pressureLoopbackChildDir+"="+dir)
	cmd.ExtraFiles = []*os.File{reader}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = reader.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	joined := false
	defer func() {
		if !joined {
			cancel()
			<-done
		}
	}()
	dialer := &tls.Dialer{}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			joined = true
			var exit *exec.ExitError
			if errors.As(err, &exit) && exit.ExitCode() == 77 {
				return false
			}
			t.Fatalf("observer exited before strict TLS was reachable: %v %s", err, output.String())
		case <-ctx.Done():
			t.Fatal("observer never became reachable with strict loopback TLS")
		case <-ticker.C:
			ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
			if err != nil {
				continue
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(ca) {
				t.Fatal("invalid fixture CA")
			}
			dialer.Config = &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13}
			probe, endProbe := context.WithTimeout(ctx, 250*time.Millisecond)
			conn, err := dialer.DialContext(probe, "tcp4", addr)
			endProbe()
			if err != nil {
				continue
			}
			_ = conn.Close()
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				joined = true
				if err != nil {
					t.Fatalf("observer did not exit cleanly after owner withdrawal: %v %s", err, output.String())
				}
			case <-ctx.Done():
				t.Fatal("observer did not exit on owner withdrawal")
			}
			if conn, err := net.DialTimeout("tcp4", addr, 250*time.Millisecond); err == nil {
				_ = conn.Close()
				t.Fatal("listener remained reachable after confirmed worker exit")
			}
			return true
		}
	}
}
