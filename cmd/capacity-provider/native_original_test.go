package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

func TestNativeOriginalStockPluginRoutesAndRefusesNameFallback(t *testing.T) {
	handle, err := stockhandle.New()
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case gatewayrpc.NativeStockCreatePath:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"provider_id": handle.String(),
				"name":        "runner-a",
				"os_type":     "linux",
				"os_arch":     "amd64",
				"status":      "running",
			})
		case gatewayrpc.NativeStockGetPath:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"provider_id": handle.String(),
				"name":        "runner-a",
				"os_type":     "linux",
				"os_arch":     "amd64",
				"status":      "running",
			})
		case gatewayrpc.NativeStockListPath:
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"provider_id": handle.String(),
				"name":        "runner-a",
				"os_type":     "linux",
				"os_arch":     "amd64",
				"status":      "running",
			}})
		case gatewayrpc.NativeStockDeletePath:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":    handle.String(),
				"pool_id": "pool-a",
				"outcome": gatewayrpc.OutcomeReleased,
				"resources": map[string]any{
					"cpu_millis": 1000,
					"ram_mib":    1024,
					"disk_mib":   4096,
					"runners":    1,
				},
			})
		default:
			t.Errorf("unexpected gateway route %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	dir := t.TempDir()
	write := func(name string, raw []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	keyDER, err := x509.MarshalPKCS8PrivateKey(server.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	goodTLS := securefiles.TLSFiles{
		CA:          write("ca", cert),
		Certificate: write("cert", cert),
		Key:         write("key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
	}
	// Leave ordinary TLS invalid so any accidental fallback away from StockTLS fails.
	cfg := configuration{
		Controller:   "ctrl-1",
		Gateway:      server.URL,
		TLS:          securefiles.TLSFiles{},
		StockTLS:     &goodTLS,
		CreateOrigin: "stock-native-original-v1",
	}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := write("provider.json", rawCfg)

	baseEnv := map[string]string{
		"GARM_INTERFACE_VERSION":    "v0.1.1",
		"GARM_PROVIDER_CONFIG_FILE": cfgPath,
		"GARM_CONTROLLER_ID":        "ctrl-1",
		"GARM_POOL_ID":              "pool-a",
	}

	// 1. CreateInstance uses NativeStockCreatePath and requires an opaque handle response.
	env := map[string]string{"GARM_COMMAND": "CreateInstance"}
	for k, v := range baseEnv {
		env[k] = v
	}
	var out, diag bytes.Buffer
	if code := runWithDiagnostics(context.Background(), environment(env), strings.NewReader(`{"name":"runner-a","pool_id":"pool-a","os_type":"linux","arch":"amd64"}`), &out, &diag); code != 0 {
		t.Fatalf("native CreateInstance failed: code=%d diag=%s", code, diag.String())
	}

	// 2. Failed-CREATE cleanup fallback-to-name on DeleteInstance MUST be refused before TLS/network.
	env["GARM_COMMAND"] = "DeleteInstance"
	env["GARM_INSTANCE_ID"] = "runner-a"
	out.Reset()
	diag.Reset()
	beforeCalls := len(paths)
	if code := runWithDiagnostics(context.Background(), environment(env), strings.NewReader(""), &out, &diag); code != 1 || len(paths) != beforeCalls || !strings.Contains(diag.String(), "name fallback has no authority") {
		t.Fatalf("DeleteInstance name fallback was not refused locally: code=%d calls=%d diag=%q", code, len(paths)-beforeCalls, diag.String())
	}

	// 3. GetInstance with a runner name is also refused before TLS/network.
	env["GARM_COMMAND"] = "GetInstance"
	env["GARM_INSTANCE_ID"] = "runner-a"
	out.Reset()
	diag.Reset()
	if code := runWithDiagnostics(context.Background(), environment(env), strings.NewReader(""), &out, &diag); code != 1 || len(paths) != beforeCalls {
		t.Fatalf("GetInstance name fallback was not refused locally: code=%d", code)
	}

	// 4. Valid opaque handle traverses Get, List, and Delete on native-original routes.
	env["GARM_COMMAND"] = "GetInstance"
	env["GARM_INSTANCE_ID"] = handle.String()
	out.Reset()
	if code := runWithDiagnostics(context.Background(), environment(env), strings.NewReader(""), &out, &diag); code != 0 {
		t.Fatalf("GetInstance with opaque handle failed: code=%d", code)
	}
	env["GARM_COMMAND"] = "ListInstances"
	delete(env, "GARM_INSTANCE_ID")
	out.Reset()
	if code := runWithDiagnostics(context.Background(), environment(env), strings.NewReader(""), &out, &diag); code != 0 {
		t.Fatalf("ListInstances failed: code=%d", code)
	}
	env["GARM_COMMAND"] = "DeleteInstance"
	env["GARM_INSTANCE_ID"] = handle.String()
	out.Reset()
	if code := runWithDiagnostics(context.Background(), environment(env), strings.NewReader(""), &out, &diag); code != 0 {
		t.Fatalf("DeleteInstance with opaque handle failed: code=%d", code)
	}
}
