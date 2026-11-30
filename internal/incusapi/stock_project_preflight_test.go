package incusapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestStockQualificationChecksOnlyPinnedNamedProject(t *testing.T) {
	for _, tc := range []struct {
		label, project, returned, version string
		cfg                               map[string]string
		ok                                bool
		wantReads                         int32
	}{
		{"aggregate", "qual-one", "qual-one", "7.0.2", map[string]string{"limits.instances": "1"}, true, 1},
		{"containers", "qual-one", "qual-one", "7.0.2", map[string]string{"limits.containers": "1", "limits.virtual-machines": "0"}, true, 1},
		{"uncapped-vm", "qual-one", "qual-one", "7.0.2", map[string]string{"limits.containers": "1"}, false, 1},
		{"ambiguous-total", "qual-one", "qual-one", "7.0.2", map[string]string{"limits.instances": "2", "limits.containers": "1", "limits.virtual-machines": "0"}, false, 1},
		{"other-project", "qual-one", "qual-two", "7.0.2", map[string]string{"limits.instances": "1"}, false, 1},
		{"wrong-version", "qual-one", "qual-one", "7.0.3", nil, false, 0},
		{"default", "default", "default", "7.0.2", nil, false, 0},
	} {
		t.Run(tc.label, func(t *testing.T) {
			var reads, roots atomic.Int32
			var server *httptest.Server
			server, creds := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RawQuery != "project="+tc.project {
					t.Error("unexpected method or scope")
					http.NotFound(w, r)
					return
				}
				switch r.URL.Path {
				case "/1.0":
					roots.Add(1)
					root := physicalRoot(server)
					root["environment"].(map[string]any)["server_version"] = tc.version
					writeSync(w, root)
				case "/1.0/projects/" + tc.project:
					reads.Add(1)
					writeSync(w, map[string]any{"name": tc.returned, "config": tc.cfg})
				default:
					t.Error("unexpected route")
					http.NotFound(w, r)
				}
			}))
			c, err := New(server.URL, tc.project, creds)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx := context.Background()
			if err := c.CheckStockQualificationProject(ctx); err == nil || reads.Load() != 0 || roots.Load() != 0 {
				t.Fatal("unpinned client made a request or passed")
			}
			id, err := c.PhysicalIdentity(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.PinPhysicalIdentity(id); err != nil {
				t.Fatal(err)
			}
			err = c.CheckStockQualificationProject(ctx)
			if (err == nil) != tc.ok || reads.Load() != tc.wantReads {
				t.Fatalf("err=%v project reads=%d", err, reads.Load())
			}
		})
	}
}
