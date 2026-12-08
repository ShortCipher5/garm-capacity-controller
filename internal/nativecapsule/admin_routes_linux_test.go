//go:build linux

package nativecapsule

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
)

func TestCapsuleAdminRequestAllowed(t *testing.T) {
	const id = "f7142da2-77e6-4ceb-82b9-dba19b1c6805"
	const instance = "/1.0/instances/runner-1"
	journal := "/var/lib/garm-capacity/" + id
	files := func(path string) string {
		return instance + "/files?" + url.Values{"path": []string{path}}.Encode()
	}
	if !strings.Contains(files(protectedboot.ManifestPath), "%2Fetc%2Fgarm-capacity%2Flaunch.json") {
		t.Fatal("fixture does not use nativeapi's canonical encoded query")
	}
	allowed := [][2]string{
		{"GET", "/1.0"},
		{"GET", "/1.0/instances"}, {"POST", "/1.0/instances"},
		{"GET", "/1.0/storage-pools"}, {"POST", "/1.0/storage-pools"},
		{"GET", "/1.0/networks"}, {"POST", "/1.0/networks"},
		{"GET", "/1.0/storage-pools/pool-1"}, {"GET", "/1.0/networks/bridge1"},
		{"GET", instance}, {"DELETE", instance}, {"GET", instance + "/state"}, {"PUT", instance + "/state"},
		{"GET", "/1.0/operations/" + id},
		{"GET", "/1.0/storage-pools/pool-1/volumes/container/runner-1"},
		{"HEAD", files("/etc")}, {"HEAD", files("/etc/garm-capacity")},
		{"HEAD", files(protectedboot.ManifestPath)}, {"GET", files(protectedboot.ManifestPath)}, {"POST", files(protectedboot.ManifestPath)},
		{"HEAD", files(protectedboot.JITPath)}, {"GET", files(protectedboot.JITPath)}, {"POST", files(protectedboot.JITPath)},
		{"HEAD", files("/")}, {"HEAD", files("/var")}, {"HEAD", files("/var/lib")}, {"HEAD", files("/var/lib/garm-capacity")},
		{"HEAD", files(journal)}, {"GET", files(journal + "/state.json")},
	}
	denied := [][2]string{
		{"PUT", "/1.0"}, {"PATCH", "/1.0"}, {"POST", "/1.0/cluster"}, {"PUT", "/1.0/cluster"},
		{"POST", "/1.0/certificates"}, {"GET", "/1.0/certificates"}, {"GET", "/1.0/events"},
		{"PATCH", instance}, {"PUT", instance}, {"POST", instance}, {"OPTIONS", "/1.0"},
		{"POST", instance + "/exec"}, {"GET", "/1.0/operations/" + id + "/websocket"},
		{"DELETE", "/1.0/storage-pools/pool-1"}, {"PUT", "/1.0/networks/bridge1"},
		{"POST", "/1.0/instances?project=custom"}, {"DELETE", instance + "?target=node"}, {"GET", "/1.0?"},
		{"DELETE", "/1.0/instances/runner%2d1"}, {"PUT", "/1.0/instances/runner-1%2fstate"},
		{"GET", "/1.0//instances"}, {"GET", "/1.0/instances/../instances"}, {"GET", "/1.0/instances/"},
		{"DELETE", "/1.0/instances/runner_1"}, {"DELETE", "/1.0/instances/-runner"},
		{"GET", "/1.0/operations/00000000-0000-0000-0000-000000000000"},
		{"POST", files(journal + "/state.json")}, {"GET", files("/etc")}, {"POST", files("/etc/passwd")},
		{"GET", files("/var/lib/garm-capacity/not-a-uuid/state.json")},
		{"POST", instance + "/files?path=/etc/garm-capacity/jit"},
		{"POST", strings.ReplaceAll(files(protectedboot.JITPath), "%2F", "%2f")},
		{"POST", files(protectedboot.JITPath) + "&path=%2Fetc%2Fpasswd"},
		{"POST", files(protectedboot.JITPath) + "&project=default"},
		{"POST", files(protectedboot.JITPath) + "&"},
	}
	for _, set := range []struct {
		cases   [][2]string
		allowed bool
	}{{allowed, true}, {denied, false}} {
		for _, tc := range set.cases {
			t.Run(tc[0]+" "+tc[1], func(t *testing.T) {
				r, err := http.NewRequest(tc[0], "http://native.invalid"+tc[1], nil)
				if err != nil {
					t.Fatal(err)
				}
				if got := capsuleAdminRequestAllowed(r); got != set.allowed {
					t.Fatalf("allowed=%v, want %v", got, set.allowed)
				}
			})
		}
	}
}

func TestCapsuleAdminRequestRejectsTransportAliases(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
	}{
		{"HTTPS", func(r *http.Request) { r.URL.Scheme = "https" }},
		{"alternate host", func(r *http.Request) { r.URL.Host = "native.invalid:80" }},
		{"alternate host header", func(r *http.Request) { r.Host = "other.invalid" }},
		{"userinfo", func(r *http.Request) { r.URL.User = url.User("admin") }},
		{"opaque target", func(r *http.Request) { r.URL.Opaque = "//native.invalid/1.0/cluster" }},
		{"fragment", func(r *http.Request) { r.URL.Fragment = "new" }},
		{"request URI", func(r *http.Request) { r.RequestURI = "/1.0/cluster" }},
		{"connection upgrade", func(r *http.Request) { r.Header["cOnNeCtIoN"] = []string{"Upgrade"} }},
		{"upgrade", func(r *http.Request) { r.Header["uPgRaDe"] = []string{"websocket"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := http.NewRequest(http.MethodGet, "http://native.invalid/1.0", nil)
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(r)
			if capsuleAdminRequestAllowed(r) {
				t.Fatal("accepted altered native transport")
			}
		})
	}
}
