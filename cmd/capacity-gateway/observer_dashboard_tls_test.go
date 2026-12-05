package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func observerDashboardTLSStageFixture(t *testing.T) observerDashboardConfig {
	t.Helper()
	dir := t.TempDir()
	files := func(index byte) securefiles.TLSFiles {
		t.Helper()
		private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{index}, ed25519.SeedSize))
		key, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(index)),
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
		cert, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
		if err != nil {
			t.Fatal(err)
		}
		write := func(name, typ string, body []byte) string {
			t.Helper()
			path := filepath.Join(dir, fmt.Sprintf("%d-%s", index, name))
			if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: body}), 0600); err != nil {
				t.Fatal(err)
			}
			return path
		}
		path := write("cert", "CERTIFICATE", cert)
		return securefiles.TLSFiles{CA: path, Certificate: path, Key: write("key", "PRIVATE KEY", key)}
	}
	pin := func(n byte) string {
		sum := sha256.Sum256([]byte{n})
		return hex.EncodeToString(sum[:])
	}
	return observerDashboardConfig{
		Listen: "127.0.0.1:9400", ServerTLS: files(1),
		Stock: observerStockConfig{Endpoint: "https://127.0.0.1:9401", Controller: "fixture", ServerKeyPin: pin(10), ClientTLS: files(2)},
		Metrics: map[string]observerMetricsConfig{"metrics-host": {
			Project: "test", Endpoint: "https://127.0.0.1:9402", ServerKeyPin: pin(11), ClientTLS: files(3),
		}},
		IncusReportedPools: map[string]observerReportedPoolConfig{"report-pool": {
			Pool: "fixture", Endpoint: "https://127.0.0.1:9403", ServerKeyPin: pin(12), ClientTLS: files(4),
		}},
	}
}

func TestObserverDashboardTLSStageKeepsAllFourRolesWithoutReopeningKeys(t *testing.T) {
	c := observerDashboardTLSStageFixture(t)
	reads := map[securefiles.TLSFiles]int{}
	s, err := loadObserverDashboardTLSSnapshot(c, func(files securefiles.TLSFiles) (*tls.Config, error) {
		reads[files]++
		return securefiles.LoadTLS(files)
	})
	if err != nil || !s.matches(c) || len(reads) != 4 || len(s.identities()) != 4 {
		t.Fatalf("incomplete TLS startup snapshot: %v", err)
	}
	for files, count := range reads {
		if count != 1 || os.Remove(files.Key) != nil {
			t.Fatal("TLS role did not complete exactly one read before source removal")
		}
	}
	for _, identity := range s.identities() {
		bind := s.plan[identity.slot]
		credentials, err := loadObserverDashboardTLS(identity.slot, bind.files, s)
		pin, ok := observerDashboardTLSLocalPin(credentials)
		if err != nil || !ok || identity.localPin != hex.EncodeToString(pin[:]) || identity.expectedPeerPin != bind.peerPin {
			t.Fatal("ordinary startup could not reuse its exact parsed local TLS material")
		}
	}
	if _, err := loadObserverDashboardTLS(observerDashboardTLSSlot{role: observerTLSDashboard}, c.ServerTLS, nil); err == nil {
		t.Fatal("default loader unexpectedly reused prepared material")
	}
	cache, close, err := buildObserverReportedPoolsWithTLS(c.IncusReportedPools, func(conf *tls.Config) bool {
		_, ok := observerDashboardTLSLocalPin(conf)
		return ok
	}, func(id string, files securefiles.TLSFiles) (*tls.Config, error) {
		return loadObserverDashboardTLS(observerDashboardTLSSlot{role: observerTLSReportedPool, id: id}, files, s)
	})
	if err != nil || cache == nil || close == nil {
		t.Fatalf("ordinary reported-pool construction reread the removed key: %v", err)
	}
	close()
}

func TestObserverDashboardTLSStageRejectsMissingOrChangedCredentialRoles(t *testing.T) {
	c := observerDashboardTLSStageFixture(t)
	s, err := prepareObserverDashboardTLS(c)
	if err != nil {
		t.Fatal(err)
	}
	report := c.IncusReportedPools["report-pool"]
	changed := report
	changed.ServerKeyPin = c.Stock.ServerKeyPin
	c.IncusReportedPools["report-pool"] = changed
	if s.matches(c) {
		t.Fatal("changed expected peer was accepted with old snapshot")
	}
	c.IncusReportedPools["report-pool"] = report
	delete(s.credentials, observerDashboardTLSSlot{role: observerTLSReportedPool, id: "report-pool"})
	if s.matches(c) {
		t.Fatal("partial active credential set matched")
	}
	if _, err := loadObserverDashboardTLS(observerDashboardTLSSlot{role: observerTLSReportedPool, id: "report-pool"}, report.ClientTLS, s); !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("partial set fell back to disk")
	}
	changed = report
	changed.ClientTLS = c.Stock.ClientTLS
	c.IncusReportedPools["report-pool"] = changed
	if got, err := prepareObserverDashboardTLS(c); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("local key was reused by two roles")
	}
	changed = report
	changed.ServerKeyPin = ""
	c.IncusReportedPools["report-pool"] = changed
	if got, err := loadObserverDashboardTLSSnapshot(c, func(securefiles.TLSFiles) (*tls.Config, error) {
		t.Fatal("explicit incomplete slot read any credentials")
		return nil, nil
	}); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("incomplete peer expectation accepted")
	}
}
