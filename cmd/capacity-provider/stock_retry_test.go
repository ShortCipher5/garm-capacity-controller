package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStockPluginPropagatesOnlyExactRefusalAndAcknowledgment(t *testing.T) {
	for _, mode := range []string{"ok", "unknown", "bad-marker", "cross-pool", "no-receipt"} {
		t.Run(mode, func(t *testing.T) {
			marker := strings.Repeat("f", 64)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/stock/create":
					if mode == "unknown" {
						w.WriteHeader(503)
						return
					}
					w.WriteHeader(409)
					m := marker
					if mode == "bad-marker" {
						m = "should never reach stock logs"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"no_dispatch_marker": m})
				case "/v1/delete":
					w.WriteHeader(503)
				case "/v1/stock/retry-cleanup":
					if mode == "no-receipt" {
						w.WriteHeader(404)
						return
					}
					p := "p"
					if mode == "cross-pool" {
						p = "wrong"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"name": "r", "pool_id": p, "outcome": "confirmed_no_dispatch"})
				default:
					t.Error("unexpected request", r.URL.Path)
					w.WriteHeader(500)
				}
			}))
			defer server.Close()
			dir := t.TempDir()
			write := func(name string, b []byte) string {
				p := filepath.Join(dir, name)
				if e := os.WriteFile(p, b, 0600); e != nil {
					t.Fatal(e)
				}
				return p
			}
			der, e := x509.MarshalPKCS8PrivateKey(server.TLS.Certificates[0].PrivateKey)
			if e != nil {
				t.Fatal(e)
			}
			cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			tls := securefiles.TLSFiles{CA: write("ca", cert), Certificate: write("cert", cert), Key: write("key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}
			raw, _ := json.Marshal(configuration{Controller: "c", Gateway: server.URL, TLS: tls, StockTLS: &tls, CreateOrigin: "stock-provider-v1"})
			env := map[string]string{"GARM_COMMAND": "CreateInstance", "GARM_INTERFACE_VERSION": "v0.1.1", "GARM_PROVIDER_CONFIG_FILE": write("config", raw), "GARM_CONTROLLER_ID": "c", "GARM_POOL_ID": "p", "GARM_INSTANCE_ID": "r"}
			var out bytes.Buffer
			if code := run(context.Background(), environment(env), strings.NewReader(`{"name":"r","pool_id":"p","os_type":"linux","arch":"amd64"}`), &out); code != 1 {
				t.Fatalf("create exit %d", code)
			}
			expected := stockidentity.NoDispatchMarkerPrefix + marker
			if mode == "bad-marker" || mode == "unknown" {
				expected = ""
			}
			if out.String() != expected {
				t.Fatalf("unexpected stdout %q", out.String())
			}
			if mode == "cross-pool" || mode == "no-receipt" || mode == "ok" {
				env["GARM_COMMAND"] = "DeleteInstance"
				out.Reset()
				code := run(context.Background(), environment(env), strings.NewReader(""), &out)
				want := 1
				if mode == "ok" {
					want = 30
				}
				if code != want || out.Len() != 0 {
					t.Fatal("wrong deletion disposition", code, out.String())
				}
			}
		})
	}
}
