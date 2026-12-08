package incusapi

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestBoundProjectMonitorRequiresReconciledIdentity(t *testing.T) {
	ctx := context.Background()
	var roots, inventory, resources atomic.Int32
	var drift atomic.Bool
	var server *httptest.Server
	server, trust := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Query().Get("project") != "runners" {
			t.Error("monitor must only read the reviewed project")
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case "/1.0":
			roots.Add(1)
			root := physicalRoot(server)
			if drift.Load() {
				root["environment"].(map[string]any)["server_version"] = "7.0.2"
			}
			writeSync(w, root)
		case "/1.0/instances":
			inventory.Add(1)
			writeSync(w, []any{})
		case "/1.0/resources":
			resources.Add(1)
			writeSync(w, map[string]any{})
		default:
			t.Errorf("unexpected monitoring route %q", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	// A valid observation credential and TLS key pin are not on their
	// own a durable enrollment or authority to start the history collector.
	client, err := NewObserver(server.URL, "runners", fmt.Sprintf("%x", sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)), trust)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	monitor := client.BoundProjectMonitor()
	refuse := func() {
		t.Helper()
		if _, err := monitor.SampleUtilization(ctx); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("unbound sample: %v", err)
		}
		if _, err := monitor.HostTotals(ctx); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("unbound witness: %v", err)
		}
	}
	refuse()
	if roots.Load() != 0 || inventory.Load() != 0 || resources.Load() != 0 {
		t.Fatal("unbound monitor contacted Incus")
	}
	identity, err := client.PhysicalIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	refuse() // Seeing identity alone does not install a reconciliation pin.
	if roots.Load() != 1 || inventory.Load() != 0 || resources.Load() != 0 {
		t.Fatal("identity observation alone started monitoring")
	}
	// The fixture installs the authenticated identity the gateway would pin
	// after the immutable SQLite binding check. This test does not create an
	// alternate production path for pin installation.
	if err := client.PinPhysicalIdentity(identity); err != nil {
		t.Fatal(err)
	}
	if _, err := monitor.SampleUtilization(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := monitor.HostTotals(ctx); err != nil {
		t.Fatal(err)
	}
	if inventory.Load() != 1 || resources.Load() != 1 {
		t.Fatal("pinned monitor did not reach its scoped GETs")
	}
	drift.Store(true)
	refuse() // Same TLS key but changed reported daemon identity.
	if inventory.Load() != 1 || resources.Load() != 1 {
		t.Fatal("monitor continued past drifted root identity")
	}
}
