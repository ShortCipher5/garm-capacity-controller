//go:build linux

package managedgarm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedlaunch"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
)

func dormantTopologyFixture() (Specification, [3]container) {
	s, c := topologyFixture()
	s.RequireUnpublishedIngress, s.GuardedDirStagedGateway = true, true
	for i := range c {
		f := false
		c[i].HostConfig.PublishAllPorts = &f
		// Allocate the anonymous NetworkSettings type without restating it.
		_ = json.Unmarshal([]byte(`{"NetworkSettings":{"Ports":{},"Networks":{}}}`), &c[i])
	}
	c[1].Config.Cmd = managedlaunch.GatewayCommand(true)
	c[1].Args = c[1].Config.Cmd[1:]
	c[1].State.Running = false
	c[1].State.Pid = 0
	c[1].State.Status = "exited"
	return s, c
}

func TestPostTerminalDormantTopologyKeepsGenericStrict(t *testing.T) {
	s, c := dormantTopologyFixture()
	if validateContainers(s, c) == nil || validateContainerStates(s, c, [3]bool{true, false, true}) != nil {
		t.Fatal("generic bypass or dormant topology rejected")
	}
	for name, mutate := range map[string]func(*[3]container){
		"live-candidate":  func(c *[3]container) { c[1].State.Running = true; c[1].State.Pid = 111; c[1].State.Status = "running" },
		"wrong-image":     func(c *[3]container) { c[1].Image = c[0].Image },
		"wrong-command":   func(c *[3]container) { c[1].Args = nil },
		"wrong-namespace": func(c *[3]container) { c[2].HostConfig.NetworkMode = "host" },
		"stopped-stock":   func(c *[3]container) { c[0].State.Running = false; c[0].State.Pid = 0 },
		"stopped-ingress": func(c *[3]container) { c[2].State.Running = false; c[2].State.Pid = 0 },
		"restarter":       func(c *[3]container) { c[1].State.Restarting = true },
		"wrong-db-mount":  func(c *[3]container) { c[0].Mounts[0].Source = "/other/db" },
	} {
		t.Run(name, func(t *testing.T) {
			s, c := dormantTopologyFixture()
			mutate(&c)
			if validateContainerStates(s, c, [3]bool{true, false, true}) == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestPostTerminalDormantExactContainerInventory(t *testing.T) {
	ids := [4]string{"stock", "candidate", "ingress", "retired"}
	if !exactDormantRows(ids[:], []string{"ingress", "stock"}, ids) {
		t.Fatal("valid")
	}
	for _, bad := range [][]string{{"stock", "candidate", "ingress"}, {"stock", "candidate", "ingress", "extra"}, {"stock", "stock", "ingress", "retired"}, {"stock", "candidate", "ingress", "retired", "extra"}} {
		if exactDormantRows(bad, []string{"stock", "ingress"}, ids) {
			t.Fatal("bad inventory")
		}
	}
	for _, bad := range [][]string{{"stock"}, {"stock", "candidate"}, {"stock", "ingress", "retired"}, {"stock", "stock"}} {
		if exactDormantRows(ids[:], bad, ids) {
			t.Fatal("bad live")
		}
	}
}

func TestPostTerminalDormantReadOnlyExchange(t *testing.T) {
	pools := [2]string{"poolA", "poolB"}
	for _, tc := range []struct {
		auth                        bool
		method, path                string
		token, body, complete, want bool
	}{
		{false, "POST", "/api/v1/auth/login", false, true, false, true},
		{false, "GET", "/api/v1/controller", true, false, false, true},
		{false, "POST", "/api/v1/first-run", false, true, false, false},
		{true, "GET", "/api/v1/instances", true, false, true, true},
		{true, "GET", "/api/v1/pools/poolA", true, false, true, true},
		{true, "GET", "/api/v1/pools/poolB", true, false, true, true},
		{true, "GET", "/api/v1/pools/other", true, false, true, false},
		{true, "GET", "/api/v1/instances", true, false, false, false},
		{true, "GET", "/api/v1/instances", false, false, true, false},
		{true, "POST", "/api/v1/auth/login", false, true, false, false},
		{true, "PUT", "/api/v1/pools/poolA", true, true, false, false},
		{true, "POST", "/api/v1/pools/poolA", true, true, true, false},
		{true, "GET", "/api/v1/jobs", true, false, true, false},
	} {
		if dormantExchangeAllowed(tc.auth, pools, tc.method, tc.path, tc.token, tc.body, tc.complete) != tc.want {
			t.Errorf("wrong result for %s %s", tc.method, tc.path)
		}
	}
}

func dormantPayloadFixture() (managedsource.DormantScope, [2]dormantScopeRoute, [][]byte) {
	routes := [2]dormantScopeRoute{
		{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc", "a"},
		{"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "dddddddd-dddd-4ddd-8ddd-dddddddddddd", "b"},
	}
	scope := managedsource.DormantScope{Pools: []string{routes[0].Pool, routes[1].Pool}, Repositories: []string{routes[0].Repository, routes[1].Repository}, Providers: []string{"a", "b"}}
	pools := [][]byte{}
	for _, r := range routes {
		pools = append(pools, []byte(fmt.Sprintf(`{"id":%q,"repo_id":%q,"provider_name":%q,"flavor":"small","image":"stock","os_type":"linux","os_arch":"amd64","max_runners":1}`, r.Pool, r.Repository, r.Provider)))
	}
	return scope, routes, pools
}

func TestPostTerminalDormantEmptyStockProjection(t *testing.T) {
	s, r, p := dormantPayloadFixture()
	if _, e := dormantPayload(s, r, []byte("[]"), p); e != nil {
		t.Fatal(e)
	}
	for _, raw := range []string{"null", "{}", "[{}]", "[ ] {}", "[null]"} {
		if _, e := dormantPayload(s, r, []byte(raw), p); e == nil {
			t.Fatal("nonempty/malformed stock")
		}
	}
	for _, field := range []string{`"enabled":true,`, `"min_idle_runners":1,`, `"max_runners":2,`} {
		q := [][]byte{[]byte("{" + field + string(p[0][1:])), p[1]}
		if _, e := dormantPayload(s, r, []byte("[]"), q); e == nil {
			t.Fatal("unsafe pool")
		}
	}
	q := [][]byte{[]byte(strings.ReplaceAll(string(p[0]), r[0].Repository, r[1].Repository)), p[1]}
	if _, e := dormantPayload(s, r, []byte("[]"), q); e == nil {
		t.Fatal("wrong mapping")
	}
	if dormantCollectionHeaders(http.Header{"Link": []string{"next"}}) {
		t.Fatal("pagination")
	}
}

func TestPostTerminalDormantHandlerOnlyReadRoute(t *testing.T) {
	s, r, p := dormantPayloadFixture()
	cert := &x509.Certificate{Raw: []byte("reader"), RawSubjectPublicKeyInfo: []byte("reader-key")}
	a := dormantAuthority{scope: s, routes: r, config: PostTerminalDormantReaderConfig{ReaderLeaf: hashBytes(cert.Raw), ServerSPKI: hashBytes([]byte("server-key"))}}
	a.receipt.Generation.ControllerUUID = "controller"
	called := 0
	h := dormantReaderHandler(a, func(ctx context.Context, exe string, pools []string) ([]byte, [][]byte, error) {
		called++
		return []byte("[]"), p, nil
	}, func() string { return "source" }, func() string { return "controller" })
	do := func(method, path string, authenticated bool) int {
		req := httptest.NewRequest(method, path, nil)
		if authenticated {
			req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code == 200 && (rr.Header().Get(managedsource.SourceHeader) != "source" || rr.Header().Get(managedsource.ControllerHeader) != "controller") {
			t.Fatal("source identity headers")
		}
		return rr.Code
	}
	path := managedsource.DormantInventoryPath
	if do("GET", path, true) != 200 || called != 1 {
		t.Fatal("valid read")
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if do(method, path, true) != 403 {
			t.Fatal("mutation")
		}
	}
	for _, wrong := range []string{"/api/v1/pools", "/api/v1/jobs", "/v1/managed/settings", "/v1/managed/source", path + "?anything=1"} {
		if do("GET", wrong, true) != 403 {
			t.Fatal("other route")
		}
	}
	if do("GET", path, false) != 403 || called != 1 {
		t.Fatal("unauthenticated")
	}
}

func TestPostTerminalDormantGenerationBindsStoppedHistory(t *testing.T) {
	a := dormantAuthority{}
	a.config.ServerSPKI = strings.Repeat("a", 64)
	a.receipt.Plan.Candidate.GarmID = "stock"
	a.receipt.Generation.ControllerUUID = "controller"
	o := dormantStockObservation{topology: Observation{namespace: "net", garmPID: 11, namespaceIno: 42, containerPIDs: [3]int{11, 0, 12}, containerStarts: [3]uint64{21, 0, 22}}, firewall: strings.Repeat("f", 64), configDevice: 1, configInode: 2}
	g, e := dormantReaderGeneration(a, o)
	if e != nil || !digest.MatchString(g) {
		t.Fatal("generation")
	}
	o.gatewayStops[0].State.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if h, e := dormantReaderGeneration(a, o); e != nil || h == g {
		t.Fatal("stopped history")
	}
	o.topology.containerPIDs[1] = 13
	if _, e := dormantReaderGeneration(a, o); e == nil {
		t.Fatal("fake gateway")
	}
	stock, controller, spki := "stock", "controller", strings.Repeat("a", 64)
	source := hashBytes([]byte("managed-stock-settings/v1\x00" + stock + "\x00" + controller))
	expected := hashBytes([]byte("managed-stock-source/v1\x00https://127.0.0.1:9445\x00" + spki + "\x00" + source + "\x00" + controller))
	if dormantSourceIdentity(stock, controller, spki) != expected || dormantSourceIdentity("other", controller, spki) == expected || dormantSourceIdentity(stock, controller, strings.Repeat("b", 64)) == expected {
		t.Fatal("source identity")
	}
}

func TestPostTerminalDormantBootPinAndFirewallTransition(t *testing.T) {
	a := dormantAuthority{}
	o := dormantStockObservation{topology: Observation{namespace: "net", garmPID: 11, namespaceIno: 42, containerPIDs: [3]int{11, 0, 12}, containerStarts: [3]uint64{21, 0, 22}}, firewall: strings.Repeat("f", 64), configDevice: 1, configInode: 2}
	reader, e := dormantReaderGeneration(a, o)
	if e != nil {
		t.Fatal(e)
	}
	boot, e := dormantBootPin(a, o)
	if e != nil || boot == reader {
		t.Fatal("interchangeable generation")
	}
	o2 := o
	o2.firewall = strings.Repeat("e", 64)
	if !sameDormantTopology(o, o2) {
		t.Fatal("firewall-only transition changed topology")
	}
	if next, e := dormantBootPin(a, o2); e != nil || next == boot {
		t.Fatal("ruleset not bound")
	}
	o2.topology.containerStarts[2]++
	if sameDormantTopology(o, o2) {
		t.Fatal("restarted peer")
	}
	o2 = o
	o2.gatewayStops[0].State.FinishedAt = "changed"
	if sameDormantTopology(o, o2) {
		t.Fatal("restarted gateway")
	}
	o2 = o
	o2.configInode++
	if sameDormantTopology(o, o2) {
		t.Fatal("changed config dir")
	}
	if !noDormantGatewayListener("header\n 0: 0100007F:24E5 remote 0A\n") ||
		noDormantGatewayListener("header\n 0: 0100007F:24E3 remote 0A\n") ||
		noDormantGatewayListener("header\n 0: 0100007F:24E4 remote 0A\n") {
		t.Fatal("gateway socket")
	}
}

// Reproduce kernel recycling the numeric namespace inode after both old
// retained containers stopped. No historical PID or namespace number alone
// authorizes a reader; the current unique process epochs are still pinned.
func TestPostTerminalDormantRecycledNamespace(t *testing.T) {
	old := initialControllerURLGeneration{Namespace: "net:[42]", NamespaceDev: 4, NamespaceInode: 42, PIDs: [3]int{10, 11, 12}, Starts: [3]uint64{100, 101, 102}}
	fresh := Observation{namespace: old.Namespace, namespaceDev: old.NamespaceDev, namespaceIno: old.NamespaceInode, garmPID: 20, processStart: 200, containerPIDs: [3]int{20, 0, 22}, containerStarts: [3]uint64{200, 0, 202}}
	absent := func(int) (uint64, error) { return 0, os.ErrNotExist }
	reused := func(pid int) (uint64, error) { return uint64(pid + 300), nil }
	for _, read := range []func(int) (uint64, error){absent, reused} {
		if !freshDormantPeerGenerations(old, fresh, "net:[1]", read) {
			t.Fatal("fresh process epochs with recycled nsfs denied")
		}
	}
	for i := range old.PIDs {
		for _, read := range []func(int) (uint64, error){
			func(pid int) (uint64, error) {
				if pid == old.PIDs[i] {
					return old.Starts[i], nil
				}
				return absent(pid)
			},
			func(pid int) (uint64, error) {
				if pid == old.PIDs[i] {
					return old.Starts[i] - 1, nil
				}
				return absent(pid)
			},
			func(pid int) (uint64, error) {
				if pid == old.PIDs[i] {
					return 0, os.ErrPermission
				}
				return absent(pid)
			},
		} {
			if freshDormantPeerGenerations(old, fresh, "net:[1]", read) {
				t.Fatal("live, older or uncertain historical peer accepted")
			}
		}
	}
	for _, mutate := range []func(*Observation){
		func(o *Observation) { o.containerStarts[0] = old.Starts[0] },
		func(o *Observation) { o.containerStarts[0] = old.Starts[0] + 1 }, // newer own role, not newer than all historical peers
		func(o *Observation) { o.containerStarts[2] = old.Starts[2] },
		func(o *Observation) { o.containerPIDs[2] = o.containerPIDs[0] },
		func(o *Observation) { o.containerPIDs[1] = old.PIDs[1] },
		func(o *Observation) { o.namespace = "net:[1]" },
		func(o *Observation) { o.namespaceIno = 0 },
	} {
		v := fresh
		mutate(&v)
		if freshDormantPeerGenerations(old, v, "net:[1]", absent) {
			t.Fatal("wrong or replayed current generation accepted")
		}
	}
	a := dormantAuthority{}
	a.receipt.Generation = old
	o := dormantStockObservation{topology: fresh, firewall: strings.Repeat("f", 64), configDevice: 1, configInode: 2}
	pin, e := dormantBootPin(a, o)
	if e != nil {
		t.Fatal(e)
	}
	v := o
	v.topology.containerStarts[0]++
	newPin, e := dormantBootPin(a, v)
	if e != nil || pin == newPin || sameDormantTopology(o, v) {
		t.Fatal("old boot pin survived new process epoch")
	}
}
