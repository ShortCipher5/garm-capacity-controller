package incusapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOriginalCreateAcceptanceRequiresPinnedExactReply(t *testing.T) {
	const op = "12345678-1234-4234-8234-123456789abc"
	for _, tc := range []struct {
		name string
		pin  bool
		meta map[string]any
		path string
		want bool
	}{
		{"pinned", true, map[string]any{"id": op}, "/1.0/operations/" + op + "?project=runners", true},
		{"no pin", false, map[string]any{"id": op}, "/1.0/operations/" + op, false},
		{"missing ID", true, map[string]any{}, "/1.0/operations/" + op, false},
		{"wrong ID", true, map[string]any{"id": "other"}, "/1.0/operations/" + op, false},
		{"wrong project", true, map[string]any{"id": op}, "/1.0/operations/" + op + "?project=other", false},
		{"folded ID", true, map[string]any{"id": op, "ID": op}, "/1.0/operations/" + op, false},
		{"lost reply", true, nil, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var creates atomic.Int32
			var server *httptest.Server
			server, tls := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/1.0":
					root := physicalRoot(server)
					root["environment"].(map[string]any)["server_version"] = "7.0.2"
					writeSync(w, root)
				case r.Method == http.MethodPost && r.URL.Path == "/1.0/instances" && r.URL.RawQuery == "project=runners":
					creates.Add(1)
					if tc.path == "" {
						http.Error(w, "unknown", http.StatusBadGateway)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"type": "async", "status_code": 100, "operation": tc.path, "metadata": tc.meta})
				default:
					t.Error("unexpected route")
					http.NotFound(w, r)
				}
			}))
			c, err := New(server.URL, "runners", tls)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx := context.Background()
			id, err := c.PhysicalIdentity(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if tc.pin {
				if err := c.PinPhysicalIdentity(id); err != nil {
					t.Fatal(err)
				}
			}
			spec := validSpec()
			digest, err := StockCreateSpecDigest(spec)
			if err != nil {
				t.Fatal(err)
			}
			created, createErr := c.Create(ctx, spec)
			a := created.OriginalAcceptance()
			if creates.Load() != 1 || a.MatchesDispatch(id.ScopeFingerprint(), id.ServerKeyFingerprint(), spec.ReservationKey, digest) != tc.want {
				t.Fatalf("expected sealed=%v, CREATE calls=%d, err=%v", tc.want, creates.Load(), createErr)
			}
			if !tc.want {
				return
			}
			if createErr != nil || a.OperationID() != op || a.MatchesDispatch(id.ScopeFingerprint(), id.ServerKeyFingerprint(), spec.ReservationKey, strings.Repeat("f", 64)) {
				t.Fatal("acceptance not bound to exact operation and spec")
			}
			var forged Created
			if err := json.Unmarshal([]byte(`{"OperationID":"`+op+`","ResourceID":"runner-1","acceptance":{}}`), &forged); err != nil ||
				forged.OriginalAcceptance().MatchesDispatch(id.ScopeFingerprint(), id.ServerKeyFingerprint(), spec.ReservationKey, digest) {
				t.Fatal("public JSON manufactured an original receipt")
			}
			if a.MatchesTerminal(TerminalOperationObservation{}) {
				t.Fatal("missing terminal outcome matched")
			}
			r := TerminalOperationRecord{
				Identity: InstanceIdentityObservation{Subject: InstanceIdentitySubject{
					ScopeFingerprint: id.ScopeFingerprint(), OriginFingerprint: id.OriginFingerprint(), BackendKeyFingerprint: id.ServerKeyFingerprint(),
					ServerName: id.ServerName(), ServerVersion: id.ServerVersion(), Name: spec.Name, ControllerID: spec.ControllerID,
					PoolID: spec.PoolID, ReservationKey: spec.ReservationKey, CPUMillis: spec.CPUMillis, RAMMiB: spec.RAMMiB,
				}},
				OperationID: op, Kind: RecoveryCreate, StatusCode: 200, RequiresExclusiveFence: true, ResourceReadbackMatched: true,
			}
			if !a.MatchesTerminal(TerminalOperationObservation{data: r, verified: true}) {
				t.Fatal("exact sealed outcome not recognized")
			}
			r.Identity.Subject.ScopeFingerprint = strings.Repeat("f", 64)
			if a.MatchesTerminal(TerminalOperationObservation{data: r, verified: true}) {
				t.Fatal("cross-scope outcome matched")
			}
		})
	}
}
