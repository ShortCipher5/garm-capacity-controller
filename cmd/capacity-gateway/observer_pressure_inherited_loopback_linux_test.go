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
	"net/http"
	"net/http/httptest"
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

const supersededObserverMarker = "observer-clean-exit"

const pressureLoopbackChildAddress = "GARM_TEST_PRESSURE_LOOPBACK_ADDRESS"
const pressureLoopbackChildDir = "GARM_TEST_PRESSURE_LOOPBACK_DIR"

func TestInheritedPressureOwnerWithdrawsSignedLoopbackObserver(t *testing.T) {
	if n := len(os.Args); n >= 4 && os.Args[n-3] == "--supervised-loopback" {
		// The supervisor intentionally clears the environment. Keep all child
		// fixture files inside the private directory allocated by the parent.
		t.Setenv("TMPDIR", os.Args[n-1])
		runInheritedPressureLoopbackFixture(t, os.Args[n-2], os.Args[n-1])
		return
	}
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
	if err := os.WriteFile(filepath.Join(dir, supersededObserverMarker), nil, 0600); err != nil {
		t.Fatal(err)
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

func TestSupervisorReplacesSignedLoopbackObserver(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var supervisor observerpressureowner.Supervisor
	ports := make([]net.Listener, 2)
	for i := range ports {
		ports[i], err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ports[i].Close() })
	}
	var old *observerpressureowner.Generation
	var previousCA []byte
	for _, port := range ports {
		address := port.Addr().String()
		if err := port.Close(); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		g, err := supervisor.Start(path, "-test.run=^TestInheritedPressureOwnerWithdrawsSignedLoopbackObserver$", "--", "--supervised-loopback", address, dir)
		if err != nil {
			t.Fatal(err)
		}
		revoke := func(g *observerpressureowner.Generation) error {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			return supervisor.Revoke(ctx, g)
		}
		t.Cleanup(func() { _ = revoke(g) })
		if old != nil && (old == g || revoke(old) == nil) {
			t.Fatal("replacement did not establish a fresh generation")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		for {
			if ctx.Err() != nil {
				cancel()
				t.Fatal("supervised child never completed strict loopback TLS")
			}
			ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
			if err == nil {
				roots := x509.NewCertPool()
				if !roots.AppendCertsFromPEM(ca) || bytes.Equal(ca, previousCA) {
					cancel()
					t.Fatal("generation did not establish fresh fixture trust")
				}
				probe, stop := context.WithTimeout(ctx, 250*time.Millisecond)
				dialer := &tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13}}
				conn, err := dialer.DialContext(probe, "tcp4", address)
				stop()
				if err == nil {
					_ = conn.Close()
					previousCA = ca
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
		if _, err := supervisor.Start(path, "-test.run=^$"); err == nil {
			t.Fatal("active child allowed replacement")
		}
		if err := revoke(g); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, supersededObserverMarker)); err != nil {
			t.Fatalf("child was reaped without recording clean owner withdrawal: %v", err)
		}
		if conn, err := net.DialTimeout("tcp4", address, 250*time.Millisecond); err == nil {
			_ = conn.Close()
			t.Fatal("listener remained reachable after reap")
		}
		old = g
	}
}

func TestPreparedObserverCancelsAcceptedReadOnOwnerWithdrawal(t *testing.T) {
	for _, prepared := range []bool{true, false} {
		name := "ordinary"
		if prepared {
			name = "prepared"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			owner, revoke := context.WithCancel(ctx)
			defer revoke()
			accepted := make(chan context.Context, 1)
			release := make(chan struct{})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				accepted <- r.Context()
				select {
				case <-r.Context().Done():
				case <-release:
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			bindPreparedObserverRequests(server.Config, owner, prepared)
			server.StartTLS()
			defer server.Close()
			defer close(release)
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			finished := make(chan error, 1)
			go func() {
				resp, err := server.Client().Do(request)
				if err == nil {
					_ = resp.Body.Close()
				}
				finished <- err
			}()
			var read context.Context
			select {
			case read = <-accepted:
			case err := <-finished:
				t.Fatalf("request completed before it was accepted: %v", err)
			case <-ctx.Done():
				t.Fatal("request was not accepted")
			}
			revoke()
			// Cancellation of child contexts is synchronous with revoke.
			if (read.Err() != nil) != prepared {
				t.Fatalf("accepted request cancellation = %v; prepared = %v", read.Err(), prepared)
			}
			if prepared {
				select {
				case err := <-finished:
					if err != nil {
						t.Fatal(err)
					}
				case <-ctx.Done():
					t.Fatal("accepted request did not finish after owner withdrawal")
				}
				if err := server.Config.Shutdown(ctx); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
