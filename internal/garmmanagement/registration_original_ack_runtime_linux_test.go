package garmmanagement

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

// Authentic local journal plus the same fixed TLS GET parser used by the
// runtime. The only CREATE is the existing registration fixture used to set
// up the original acknowledgement; the runtime reader sends no write.
func TestRuntimeOriginalAckRecoveryRequiresExactStoredAndStockScope(t *testing.T) {
	const controller = "11111111-1111-4111-8111-111111111111"
	for _, mode := range []string{"exact", "lost-ack", "unmatched-browser-condition", "wrong-configured-locator",
		"wrong-controller", "controller-changed-after-repo", "wrong-version", "wrong-row", "wrong-credential",
		"wrong-nested-app-role", "wrong-forge", "moved-github-identity", "revoked-deadline", "writes-enabled"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			var mu sync.Mutex
			var stockCalls []string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.Method != "GET" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer stored-stock-fixture-bearer" {
					t.Errorf("read-only recovery exceeded stock scope: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(403)
					return
				}
				stockCalls = append(stockCalls, r.URL.Path)
				switch r.URL.Path {
				case "/api/v1/controller":
					id, version := controller, "v0.2.2"
					if mode == "wrong-controller" || (mode == "controller-changed-after-repo" && len(stockCalls) > 1) {
						id = nextID
					}
					if mode == "wrong-version" {
						version = "v0.2.1"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"controller_id": id, "version": version})
				case "/api/v1/repositories/" + repoID:
					end := map[string]any{"name": "reviewed-github", "endpoint_type": "github", "base_url": "https://github.com/", "api_base_url": "https://api.github.com"}
					cred := map[string]any{"name": "reviewed-app", "forge_type": "github", "auth-type": "app", "id": 27, "endpoint": end}
					row := map[string]any{"id": repoID, "owner": "team", "name": "repo", "credentials_id": 27, "credentials_name": "reviewed-app", "credentials": cred, "endpoint": end}
					if mode == "wrong-row" {
						row["id"] = nextID
					}
					if mode == "wrong-credential" {
						cred["id"] = 28
					}
					if mode == "wrong-nested-app-role" {
						cred["auth-type"] = "pat"
					}
					if mode == "wrong-forge" {
						end["api_base_url"] = "https://other.invalid"
					}
					_ = json.NewEncoder(w).Encode(row)
				default:
					t.Error("unexpected stock route", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			cert := x509.NewCertPool()
			cert.AddCert(server.Certificate())
			client, err := garmapi.NewManagement(garmapi.ManagementConfig{Endpoint: server.URL, Token: "stored-stock-fixture-bearer",
				Trust: &tls.Config{RootCAs: cert, MinVersion: tls.VersionTLS12}, Providers: []string{"capacity"},
				RepositoryIDs: []string{repoID, nextID}, AllowWrites: mode == "writes-enabled"})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			path := filepath.Join(privateJournalDir(t), "settings.db")
			j, err := InitializeJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			m, err := New(client, j)
			if err != nil {
				t.Fatal(err)
			}
			locator := repoID
			if mode == "wrong-configured-locator" {
				locator = nextID
			}
			git, scope, writer, gitCalls, moved := originFixtureAtAuthority(t, j, client, "github.com", locator)
			writer.readErr = errors.New("matching readback was interrupted")
			if mode == "lost-ack" {
				writer.createErr = errors.New("original acknowledgement lost")
			}
			if _, err = m.registerRepositoryOrigin(ctx, scope, git, writer); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatal(err)
			}
			lookup, err := NewOriginalRegistrationRecovery(m, scope.key(), locator, git)
			if mode == "writes-enabled" {
				if err == nil || lookup != nil {
					t.Fatal("write-capable transport installed as read-only source")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			ticket := scope.key()
			if mode == "unmatched-browser-condition" {
				ticket = requestID
			}
			if mode == "moved-github-identity" {
				moved.Store(gitCalls.Load() + 2)
			}
			if mode == "revoked-deadline" {
				var stop context.CancelFunc
				ctx, stop = context.WithCancel(ctx)
				stop()
			}
			prior := gitCalls.Load()
			err = lookup.Confirm(ctx, ticket)
			mu.Lock()
			paths := append([]string(nil), stockCalls...)
			mu.Unlock()
			status, statusErr := m.Status(t.Context())
			if statusErr != nil {
				t.Fatal(statusErr)
			}
			if mode == "exact" {
				want := []string{"/api/v1/controller", "/api/v1/repositories/" + repoID, "/api/v1/controller"}
				if err != nil || status.WriteBlocked || !reflect.DeepEqual(paths, want) || gitCalls.Load()-prior != 2 || writer.creates != 1 {
					t.Fatalf("exact readback did not settle once: %+v %v %v", status, err, paths)
				}
				if err = lookup.Confirm(t.Context(), ticket); err != nil || gitCalls.Load()-prior != 2 || writer.creates != 1 {
					t.Fatal("historical readback repeated", err)
				}
				mu.Lock()
				after := len(stockCalls)
				mu.Unlock()
				if after != 3 {
					t.Fatal("historical readback repeated stock requests")
				}
			} else {
				if err == nil || !status.WriteBlocked || len(status.Pending) != 1 || writer.creates != 1 {
					t.Fatalf("missing original/source evidence settled: %+v %v %v", status, err, paths)
				}
				switch mode {
				case "lost-ack", "wrong-configured-locator", "unmatched-browser-condition", "revoked-deadline":
					if len(paths) != 0 || gitCalls.Load() != prior {
						t.Fatal("local failure made upstream requests")
					}
				}
			}
		})
	}
}
