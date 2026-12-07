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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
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

func TestObserverTimestampTLSRoutesOnlyTheDedicatedCertificate(t *testing.T) {
	now := time.Now()
	sign := func(index byte, parent *x509.Certificate, parentKey ed25519.PrivateKey, usage x509.ExtKeyUsage) (*x509.Certificate, ed25519.PrivateKey, tls.Certificate) {
		t.Helper()
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{index}, ed25519.SeedSize))
		cert := &x509.Certificate{SerialNumber: big.NewInt(int64(index)), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
		if parent == nil {
			cert.IsCA, cert.KeyUsage = true, x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature
			parent, parentKey = cert, key
		} else {
			cert.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		}
		raw, err := x509.CreateCertificate(rand.Reader, cert, parent, key.Public(), parentKey)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return parsed, key, tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}
	}
	dashboardCA, dashboardKey, _ := sign(1, nil, nil, 0)
	dedicatedCA, dedicatedKey, _ := sign(2, nil, nil, 0)
	_, _, server := sign(3, dashboardCA, dashboardKey, x509.ExtKeyUsageServerAuth)
	dedicatedLeaf, _, dedicated := sign(4, dedicatedCA, dedicatedKey, x509.ExtKeyUsageClientAuth)
	_, _, ordinary := sign(5, dashboardCA, dashboardKey, x509.ExtKeyUsageClientAuth)
	_, _, foreign := sign(6, dedicatedCA, dedicatedKey, x509.ExtKeyUsageClientAuth)
	dashboardRoots, dedicatedRoots := x509.NewCertPool(), x509.NewCertPool()
	dashboardRoots.AddCert(dashboardCA)
	dedicatedRoots.AddCert(dedicatedCA)
	sum := sha256.Sum256(dedicatedLeaf.RawSubjectPublicKeyInfo)
	pin := hex.EncodeToString(sum[:])
	original := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server}, RootCAs: dashboardRoots}
	role, err := prepareObserverTimestampTLS(original, dedicatedRoots, pin, nil)
	if err != nil || original.ClientAuth != tls.NoClientCert || original.SessionTicketsDisabled || !role.config.SessionTicketsDisabled {
		t.Fatalf("did not isolate TLS config: %v", err)
	}
	if _, err := prepareObserverTimestampTLS(original, dedicatedRoots, pin, []string{pin}); err == nil {
		t.Fatal("accepted reserved key")
	}
	verified := tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{dedicatedLeaf}, VerifiedChains: [][]*x509.Certificate{{dedicatedLeaf, dedicatedCA}}}
	if !observerTimestampVerifiedPeer(&verified, pin, now) || observerTimestampVerifiedPeer(&verified, pin, dedicatedLeaf.NotAfter) {
		t.Fatal("verified connection identity did not expire")
	}
	verified.DidResume = true
	if observerTimestampVerifiedPeer(&verified, pin, now) {
		t.Fatal("accepted resumed timestamp identity")
	}
	if _, err := prepareObserverTimestampTLS(original, x509.NewCertPool(), pin, nil); err == nil {
		t.Fatal("accepted empty dedicated CA roots")
	}
	if _, err := prepareObserverTimestampTLS(original, dashboardRoots, pin, nil); err == nil {
		t.Fatal("accepted ordinary CA roots")
	}
	shared := dedicatedRoots.Clone()
	shared.AddCert(dashboardCA)
	ordinaryLeaf, _ := x509.ParseCertificate(ordinary.Certificate[0])
	ordinarySum := sha256.Sum256(ordinaryLeaf.RawSubjectPublicKeyInfo)
	sharedRole, err := prepareObserverTimestampTLS(original, shared, hex.EncodeToString(ordinarySum[:]), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sharedRole.config.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{ordinaryLeaf}, VerifiedChains: [][]*x509.Certificate{{ordinaryLeaf, dashboardCA}}}); err == nil {
		t.Fatal("accepted a matching key chained to the ordinary CA through an overlapping pool")
	}
	dashboard := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := observerTimestampTLSIdentity(r.Context()); ok {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(201)
	})
	timestamp := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, ok := observerTimestampTLSIdentity(r.Context()); !ok || got != pin {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(204)
	})
	s := httptest.NewUnstartedServer(role.route(dashboard, timestamp))
	s.TLS = role.config
	s.StartTLS()
	defer s.Close()
	for _, tc := range []struct {
		name, method, path string
		cert               *tls.Certificate
		want               int
	}{
		{"ordinary browser", "GET", "/dashboard", nil, 201},
		{"no certificate", "POST", observerTimestampTLSPath, nil, 404},
		{"dedicated timestamp", "POST", observerTimestampTLSPath, &dedicated, 204},
		{"dedicated cannot enter dashboard", "GET", "/dashboard", &dedicated, 404},
		{"get refused", "GET", observerTimestampTLSPath, &dedicated, 404},
		{"query refused", "POST", observerTimestampTLSPath + "?unexpected=1", &dedicated, 404},
		{"escaped path refused", "POST", "/internal/v1/tier2/held-monitor-%74imestamp", &dedicated, 404},
		{"same CA wrong key", "POST", observerTimestampTLSPath, &foreign, 0},
		{"ordinary CA certificate cannot enter dashboard", "GET", "/dashboard", &ordinary, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: dashboardRoots}
			if tc.cert != nil {
				cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return tc.cert, nil }
			}
			transport := &http.Transport{TLSClientConfig: cfg}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			req, err := http.NewRequestWithContext(t.Context(), tc.method, s.URL+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Timestamp-Client-SPKI", pin)
			res, err := client.Do(req)
			if tc.want == 0 {
				if err == nil {
					res.Body.Close()
					t.Fatal("handshake allowed unknown certificate")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			body, readErr := io.ReadAll(res.Body)
			res.Body.Close()
			if readErr != nil {
				t.Fatal(readErr)
			}
			if tc.want == http.StatusNotFound &&
				(len(body) != 0 || res.Header.Get("Cache-Control") != "no-store" ||
					res.Header.Get("Content-Length") != "0" || res.Header.Get("Content-Type") != "") {
				t.Fatalf("unexpected denial: headers=%v body=%q", res.Header, body)
			}
			if res.StatusCode != tc.want {
				t.Fatalf("status %d, want %d", res.StatusCode, tc.want)
			}
		})
	}
}
