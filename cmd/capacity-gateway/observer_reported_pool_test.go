package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
)

func TestStandaloneObserverReportsIncusPoolWithoutAnyGuestOrSSHSource(t *testing.T) {
	stockKeys, daemonKeys, dashboardKeys := credentials(t), credentials(t), credentials(t)
	pin := func(set testCredentials) string {
		t.Helper()
		leaf, err := x509.ParseCertificate(set.server.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(leaf.RawSubjectPublicKeyInfo))
	}
	const controller = "11111111-1111-4111-8111-111111111111"
	var stockRead, incusRead atomic.Int32
	stock := mutualServer(t, stockKeys, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.RequestURI() {
		case "/api/v1/pools", "/api/v1/jobs", "/api/v1/instances":
			stockRead.Add(1)
			w.Header().Set(managedsource.SourceHeader, strings.Repeat("a", 64))
			w.Header().Set(managedsource.ControllerHeader, controller)
			_, _ = io.WriteString(w, "[]")
		default:
			t.Error("unexpected stock read")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	incus := mutualServer(t, daemonKeys, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		incusRead.Add(1)
		switch {
		case r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.TLS == nil || len(r.TLS.PeerCertificates) == 0:
			t.Error("unexpected authority, method or missing peer")
			w.WriteHeader(http.StatusBadRequest)
		case r.URL.RequestURI() == "/1.0/storage-pools/observed-data/resources" &&
			string(r.TLS.PeerCertificates[0].Raw) == string(daemonKeys.provider.Certificate[0]):
			w.Header().Set("Content-Type", "application/json")
			syncJSON(w, map[string]any{"space": map[string]uint64{"total": 9007199254740993, "used": 42}, "inodes": map[string]uint64{"total": 16, "used": 2}})
		case r.URL.RequestURI() == "/1.0/storage-pools/denied-data/resources" &&
			string(r.TLS.PeerCertificates[0].Raw) == string(daemonKeys.other.Certificate[0]):
			w.WriteHeader(http.StatusForbidden)
		default:
			t.Error("unexpected route or identity")
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	token := strings.Repeat("b", 64)
	tokenFile := filepath.Join(t.TempDir(), "dashboard.token")
	if err := os.WriteFile(tokenFile, []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg := observerDashboardConfig{Listen: listener.Addr().String(), ServerTLS: dashboardKeys.serverFiles, TokenFile: tokenFile,
		Stock: observerStockConfig{Endpoint: stock.URL, Controller: controller, ServerKeyPin: pin(stockKeys), ClientTLS: stockKeys.providerFiles,
			Providers: []string{"fixture"}, Repositories: []string{"22222222-2222-4222-8222-222222222222"}},
		IncusReportedPools: map[string]observerReportedPoolConfig{
			"empty-worker":     {Pool: "observed-data", Endpoint: incus.URL, ServerKeyPin: pin(daemonKeys), ClientTLS: daemonKeys.providerFiles},
			"forbidden-worker": {Pool: "denied-data", Endpoint: incus.URL, ServerKeyPin: pin(daemonKeys), ClientTLS: daemonKeys.otherFiles},
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serveObserverDashboard(ctx, cfg, listener) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	// No browser or stock request has been sent, yet both rows are probed.
	deadline := time.Now().Add(5 * time.Second)
	for incusRead.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if incusRead.Load() != 2 || stockRead.Load() != 0 {
		t.Fatal("raw-pool sampling was not independent of browser or active guests")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: dashboardKeys.root}}}
	defer client.CloseIdleConnections()
	get := func(auth string) (int, []byte) {
		t.Helper()
		r, e := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+cfg.Listen+observerview.Path, nil)
		if e != nil {
			t.Fatal(e)
		}
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		res, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		b, e := io.ReadAll(res.Body)
		if e != nil {
			t.Fatal(e)
		}
		return res.StatusCode, b
	}
	if status, b := get(""); status != http.StatusUnauthorized || len(b) != 0 || stockRead.Load() != 0 {
		t.Fatal("raw values were available without dashboard authorization")
	}
	for checked := 0; checked < 2; {
		status, b := get(token)
		var snap observerview.Snapshot
		if err := json.Unmarshal(b, &snap); err != nil || status != http.StatusOK || len(snap.IncusReportedPools) != 2 ||
			len(snap.WholeHosts) != 0 || len(snap.Hosts) != 0 || strings.Contains(string(b), "available_bytes") {
			t.Fatalf("no independent raw pool projection: status=%d %s %v", status, b, err)
		}
		ok, denied := snap.IncusReportedPools[0], snap.IncusReportedPools[1]
		if time.Now().Before(deadline) && (ok.Status == "pending" || denied.Status == "pending") {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		checked++
		if ok.Source != "empty-worker" || ok.Pool != "observed-data" || ok.Status != "observed" || ok.Sample == nil ||
			ok.Sample.TotalBytes != "9007199254740993" || ok.Sample.UsedBytes != "42" || !ok.Sample.ExpiresAt.After(ok.Sample.ObservedAt) ||
			denied.Status != "unavailable" || denied.Sample != nil {
			t.Fatalf("incorrect positive or forbidden evidence: %s", b)
		}
	}
	if incusRead.Load() != 2 {
		t.Fatal("the browser-triggered API made an Incus read")
	}
}
