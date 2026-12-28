//go:build linux

package managedgarm

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testPassthroughSpec() Specification {
	h := func(c string) string { return strings.Repeat(c, 64) }
	return Specification{RequireUnpublishedIngress: true, GuardedDirStagedGateway: true, GarmID: h("a"), ControllerID: h("b"), IngressID: h("c"), GarmImage: "sha256:" + h("d"), ControllerImage: "sha256:" + h("e"), IngressImage: "sha256:" + h("f"), GarmServerFingerprint: h("1"), DockerSocket: "/run/docker.sock", AdminSecretDirectory: "/etc/private"}
}
func TestPrivatePassthroughScope(t *testing.T) {
	c := PrivatePassthroughConfig{Boundary: testPassthroughSpec(), Mode: "stock-loopback", Listen: "127.0.0.1:9445", Peer: "127.0.0.1"}
	if c.validate() != nil {
		t.Fatal("canonical scope rejected")
	}
	for _, f := range []func(*PrivatePassthroughConfig){
		func(c *PrivatePassthroughConfig) { c.Listen = "0.0.0.0:9445" },
		func(c *PrivatePassthroughConfig) { c.Peer = "127.0.0.2" },
		func(c *PrivatePassthroughConfig) { c.Writer = "127.0.0.1:9998" },
		func(c *PrivatePassthroughConfig) { c.Boundary.RequireUnpublishedIngress = false },
	} {
		bad := c
		f(&bad)
		if bad.validate() == nil {
			t.Fatal("bad scope admitted")
		}
	}
	c.Mode = "stock-peer"
	c.Listen = "172.31.254.2:19445"
	c.Peer = "172.31.254.1"
	if c.validate() != nil {
		t.Fatal("peer scope rejected")
	}
	c.Peer = "169.254.250.1"
	if c.validate() == nil {
		t.Fatal("link local accepted")
	}
	c.Mode = "gateway-writer"
	c.Listen = "172.20.0.1:19440"
	c.Peer = "172.20.0.2"
	c.Writer = "172.31.254.2:9440"
	c.WriterPID = 42
	c.WriterExecutableSHA256 = strings.Repeat("a", 64)
	if c.validate() != nil {
		t.Fatal("writer route rejected")
	}
	c.Writer = "172.31.254.2:9998"
	if c.validate() == nil {
		t.Fatal("admin port accepted")
	}
}
func TestPrivatePassthroughGeneration(t *testing.T) {
	a := Observation{namespace: "net:[42]", garmPID: 42, processStart: 123, namespaceDev: 4, namespaceIno: 42, containerPIDs: [3]int{42, 43, 44}, containerStarts: [3]uint64{123, 124, 125}}
	if !samePassthroughGeneration(a, a) {
		t.Fatal("same generation denied")
	}
	b := a
	b.processStart++
	if samePassthroughGeneration(a, b) {
		t.Fatal("PID reuse admitted")
	}
	b = a
	b.containerStarts[1]++
	if samePassthroughGeneration(a, b) {
		t.Fatal("controller in-place restart admitted")
	}
	b = a
	b.containerStarts[2]++
	if samePassthroughGeneration(a, b) {
		t.Fatal("ingress in-place restart admitted")
	}
	b = a
	b.namespaceIno++
	if samePassthroughGeneration(a, b) {
		t.Fatal("network replacement admitted")
	}
}
func TestPrivatePassthroughClosesOnDrift(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	var drift atomic.Bool
	var dials atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- servePrivatePassthrough(ctx, l, "127.0.0.1", func(context.Context) (Observation, error) {
			if drift.Load() {
				return Observation{}, ErrBoundary
			}
			return Observation{}, nil
		}, func(context.Context, Observation) (net.Conn, error) {
			dials.Add(1)
			x, y := net.Pipe()
			go func() { defer y.Close(); _, _ = io.Copy(y, y) }()
			return x, nil
		})
	}()
	c, e := net.Dial("tcp4", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e = c.Write([]byte("abc")); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 3)
	if _, e = io.ReadFull(c, b); e != nil || string(b) != "abc" {
		t.Fatalf("byte passthrough %q %v", b, e)
	}
	drift.Store(true)
	select {
	case e := <-done:
		if e != ErrBoundary {
			t.Fatal(e)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("generation drift did not stop")
	}
	if _, e = c.Read(b); e == nil {
		t.Fatal("old connection remained")
	}
	if dials.Load() != 1 {
		t.Fatal("unexpected retry")
	}
}

func TestPrivatePassthroughRejectsPostDialDrift(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	var dialed atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	upstream := make(chan int, 1)
	go func() {
		done <- servePrivatePassthrough(ctx, l, "127.0.0.1", func(context.Context) (Observation, error) {
			if dialed.Load() {
				return Observation{}, ErrBoundary
			}
			return Observation{}, nil
		}, func(context.Context, Observation) (net.Conn, error) {
			x, y := net.Pipe()
			go func() { defer y.Close(); b := make([]byte, 32); n, _ := y.Read(b); upstream <- n }()
			dialed.Store(true)
			return x, nil
		})
	}()
	c, e := net.Dial("tcp4", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write([]byte("must not cross"))
	select {
	case n := <-upstream:
		if n != 0 {
			t.Fatal("bytes crossed failed post-dial check")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("upstream not closed")
	}
	select {
	case e := <-done:
		if e != ErrBoundary {
			t.Fatal(e)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("listener did not stop")
	}
}
func TestPrivatePassthroughGenerationPinChanges(t *testing.T) {
	a := Observation{namespace: "net:[42]", garmPID: 42, processStart: 123, namespaceDev: 4, namespaceIno: 42, containerPIDs: [3]int{42, 43, 44}, containerStarts: [3]uint64{123, 124, 125}}
	first, e := passthroughGeneration(a)
	if e != nil {
		t.Fatal(e)
	}
	a.containerStarts[1]++
	second, e := passthroughGeneration(a)
	if e != nil || first == second {
		t.Fatal("restart did not change generation digest")
	}
}

func TestPrivatePassthroughWriterRouteClosed(t *testing.T) {
	c := PrivatePassthroughConfig{Boundary: testPassthroughSpec(), Mode: "gateway-writer", Listen: "172.20.0.1:19440", Peer: "172.20.0.2", Writer: "172.31.254.2:9440", WriterPID: 2147483647, WriterExecutableSHA256: strings.Repeat("a", 64)}
	if c.validate() != nil {
		t.Fatal("test fixture is not valid configuration")
	}
	if pin, e := ObservePrivatePassthroughGeneration(context.Background(), c); e != ErrBoundary || pin != "" {
		t.Fatal("unproved writer generation observed")
	}
	c.ExpectedGeneration = strings.Repeat("a", 64)
	if e := ServePrivatePassthrough(context.Background(), c); e != ErrBoundary {
		t.Fatal("unproved writer generation admitted")
	}
}

func TestPrivatePassthroughWrongSource(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	var dialed atomic.Bool
	go func() {
		done <- servePrivatePassthrough(ctx, l, "127.0.0.1", func(context.Context) (Observation, error) { return Observation{}, nil }, func(context.Context, Observation) (net.Conn, error) { dialed.Store(true); return nil, ErrBoundary })
	}()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}, Timeout: time.Second}
	c, e := d.Dial("tcp4", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	_, e = c.Read(b[:])
	if e == nil {
		t.Fatal("wrong source not rejected")
	}
	if dialed.Load() {
		t.Fatal("wrong source reached upstream")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("listener not closed")
	}
}

func newIngressPassthroughTestConfig() PrivatePassthroughConfig {
	return PrivatePassthroughConfig{
		Boundary: testPassthroughSpec(), Mode: "stock-ingress-loopback",
		Listen: "127.0.0.1:18443", Peer: "127.0.0.1",
		ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Hour).Format(time.RFC3339),
	}
}

func TestStockIngressPassthroughScope(t *testing.T) {
	c := newIngressPassthroughTestConfig()
	if c.validate() != nil || c.namespaceTarget() != "127.0.0.1:8443" {
		t.Fatal("valid ingress loopback route refused")
	}
	for _, change := range []func(*PrivatePassthroughConfig){
		func(c *PrivatePassthroughConfig) { c.Listen = "0.0.0.0:18443" },
		func(c *PrivatePassthroughConfig) { c.Listen = "127.0.0.1:9445" },
		func(c *PrivatePassthroughConfig) { c.Peer = "127.0.0.2" },
		func(c *PrivatePassthroughConfig) { c.Writer = "127.0.0.1:9998" },
		func(c *PrivatePassthroughConfig) { c.WriterPID = 7 },
		func(c *PrivatePassthroughConfig) { c.WriterExecutableSHA256 = strings.Repeat("a", 64) },
		func(c *PrivatePassthroughConfig) { c.ExpiresAt = "" },
		func(c *PrivatePassthroughConfig) { c.ExpiresAt = "2099-01-01T00:00:00Z" },
		func(c *PrivatePassthroughConfig) { c.ExpiresAt = "2000-01-01T00:00:00Z" },
		func(c *PrivatePassthroughConfig) { c.ExpiresAt = strings.TrimSuffix(c.ExpiresAt, "Z") + "+00:00" },
		func(c *PrivatePassthroughConfig) { c.ExpiresAt = strings.TrimSuffix(c.ExpiresAt, "Z") + ".0Z" },
		func(c *PrivatePassthroughConfig) { c.Boundary.RequireUnpublishedIngress = false },
		func(c *PrivatePassthroughConfig) { c.Boundary.GuardedDirStagedGateway = false },
	} {
		bad := c
		change(&bad)
		if bad.validate() == nil {
			t.Fatal("bad ingress scope admitted")
		}
	}
	c.Mode, c.Listen, c.Peer = "stock-ingress-peer", "172.31.254.2:18443", "172.31.254.1"
	if c.validate() != nil || c.namespaceTarget() != "127.0.0.1:8443" {
		t.Fatal("valid ingress private peer refused")
	}
	for _, change := range []func(*PrivatePassthroughConfig){
		func(c *PrivatePassthroughConfig) { c.Listen = "172.31.254.2:19445" },
		func(c *PrivatePassthroughConfig) { c.Listen = "8.8.8.8:18443" },
		func(c *PrivatePassthroughConfig) { c.Peer = "8.8.8.8" },
		func(c *PrivatePassthroughConfig) { c.Peer = "169.254.250.1" },
		func(c *PrivatePassthroughConfig) { c.Peer = "172.31.254.2" },
		func(c *PrivatePassthroughConfig) { c.Peer = "::ffff:172.31.254.1" },
	} {
		bad := c
		change(&bad)
		if bad.validate() == nil {
			t.Fatal("bad private ingress peer admitted")
		}
	}
	for _, old := range []PrivatePassthroughConfig{
		{Boundary: c.Boundary, Mode: "stock-loopback", Listen: "127.0.0.1:9445", Peer: "127.0.0.1"},
		{Boundary: c.Boundary, Mode: "stock-peer", Listen: "172.31.254.2:19445", Peer: "172.31.254.1"},
		{Boundary: c.Boundary, Mode: "gateway-writer", Listen: "172.20.0.1:19440", Peer: "172.20.0.2", Writer: "172.31.254.2:9440", WriterPID: 42, WriterExecutableSHA256: strings.Repeat("a", 64)},
	} {
		if old.validate() != nil {
			t.Fatal("legacy scope changed")
		}
		if old.Mode != "gateway-writer" && old.namespaceTarget() != "127.0.0.1:9445" {
			t.Fatal("legacy destination changed")
		}
		old.ExpiresAt = c.ExpiresAt
		if old.validate() == nil {
			t.Fatal("legacy expiry silently ignored")
		}
	}
}

func TestStockIngressPassthroughGenerationBindsRoute(t *testing.T) {
	o := Observation{namespace: "net:[42]", garmPID: 42, processStart: 123, namespaceDev: 4, namespaceIno: 42, containerPIDs: [3]int{42, 43, 44}, containerStarts: [3]uint64{123, 124, 125}}
	c := newIngressPassthroughTestConfig()
	stock, e := passthroughGeneration(o)
	if e != nil {
		t.Fatal(e)
	}
	pin, e := combinedPassthroughGeneration(o, c)
	if e != nil || pin == stock {
		t.Fatal("unbound ingress pin")
	}
	changed := c
	changed.ExpiresAt = time.Now().UTC().Truncate(time.Second).Add(2 * time.Hour).Format(time.RFC3339)
	p, e := combinedPassthroughGeneration(o, changed)
	if e != nil || p == pin {
		t.Fatal("expiry not pinned")
	}
	changed.Mode, changed.Listen, changed.Peer = "stock-ingress-peer", "172.31.254.2:18443", "172.31.254.1"
	p, e = combinedPassthroughGeneration(o, changed)
	if e != nil || p == pin {
		t.Fatal("route not pinned")
	}
	for _, mutate := range []func(*PrivatePassthroughConfig){
		func(c *PrivatePassthroughConfig) { c.Listen = "172.31.254.3:18443" },
		func(c *PrivatePassthroughConfig) { c.Peer = "172.31.254.4" },
	} {
		alt := changed
		mutate(&alt)
		other, e := combinedPassthroughGeneration(o, alt)
		if e != nil || other == p {
			t.Fatal("peer/listener not pinned")
		}
	}
	for _, mutate := range []func(*PrivatePassthroughConfig){
		func(c *PrivatePassthroughConfig) { c.Boundary.GarmServerFingerprint = strings.Repeat("2", 64) },
		func(c *PrivatePassthroughConfig) { c.Boundary.DockerSocket = "/run/another.sock" },
		func(c *PrivatePassthroughConfig) { c.Boundary.AdminSecretDirectory = "/etc/another-private" },
		func(c *PrivatePassthroughConfig) { c.Boundary.GarmImage = "sha256:" + strings.Repeat("9", 64) },
	} {
		alt := c
		mutate(&alt)
		other, e := combinedPassthroughGeneration(o, alt)
		if e != nil || other == pin {
			t.Fatal("static boundary field not pinned")
		}
	}
	// Filling in the reviewer pin must not alter its own preimage.
	alt := c
	alt.ExpectedGeneration = pin
	self, e := combinedPassthroughGeneration(o, alt)
	if e != nil || self != pin {
		t.Fatal("self-referential pin")
	}
	o.containerStarts[2]++
	p, e = combinedPassthroughGeneration(o, c)
	if e != nil || p == pin {
		t.Fatal("ingress restart did not revoke pin")
	}
}

func TestStockIngressPassthroughDeadlineClosesActiveConnection(t *testing.T) {
	c := newIngressPassthroughTestConfig()
	expires := time.Now().UTC().Truncate(time.Second).Add(2 * time.Second)
	c.ExpiresAt = expires.Format(time.RFC3339)
	ctx, stop, e := privatePassthroughContext(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	defer stop()
	if d, ok := ctx.Deadline(); !ok || !d.Equal(expires) {
		t.Fatal("expiry not a hard deadline")
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	done := make(chan error, 1)
	go func() {
		done <- servePrivatePassthrough(ctx, l, c.Peer, func(context.Context) (Observation, error) { return Observation{}, nil }, func(context.Context, Observation) (net.Conn, error) {
			x, y := net.Pipe()
			go func() { defer y.Close(); _, _ = io.Copy(y, y) }()
			return x, nil
		})
	}()
	conn, e := net.Dial("tcp4", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, e = conn.Write([]byte("abc")); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 3)
	if _, e = io.ReadFull(conn, b); e != nil || string(b) != "abc" {
		t.Fatal("initial connection refused")
	}
	select {
	case e = <-done:
		if e != nil || ctx.Err() != context.DeadlineExceeded {
			t.Fatalf("unexpected shutdown %v / %v", e, ctx.Err())
		}
	case <-time.After(4 * time.Second):
		t.Fatal("listener not closed at expiry")
	}
	if _, e = conn.Read(b); e == nil {
		t.Fatal("active connection survived deadline")
	}
	if next, e := net.DialTimeout("tcp4", l.Addr().String(), time.Second); e == nil {
		next.Close()
		t.Fatal("expired listener accepted new connection")
	}
	if _, _, e := privatePassthroughContext(context.Background(), c); e == nil {
		t.Fatal("expired configuration revived")
	}
}

// Exercise the actual inner namespace dispatch gate, not merely the outer
// route selector. The injected terminal dispatch avoids setns privileges in
// a unit test; installed qualification must still dial through the real FD.
func TestStockIngressNamespaceDispatchAuthority(t *testing.T) {
	f, err := os.Open("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ctx := context.Background()
	calls := 0
	dispatch := func(got context.Context, ns *os.File, addr string) (net.Conn, error) {
		calls++
		if got != ctx || ns != f {
			t.Fatal("dispatch replaced pinned inputs")
		}
		if addr != stockIngressNamespaceTarget && addr != "127.0.0.1:9998" && addr != "127.0.0.1:9443" && addr != "127.0.0.1:9445" {
			t.Fatal("unexpected dial route")
		}
		return nil, nil
	}
	for _, tc := range []struct {
		address          string
		ingress, allowed bool
	}{
		{"127.0.0.1:8443", true, true},
		{"127.0.0.1:8443", false, false},
		{"127.0.0.1:9998", true, false},
		{"127.0.0.1:9443", true, false},
		{"127.0.0.1:9445", true, false},
		{"127.0.0.1:9998", false, true},
		{"127.0.0.1:9443", false, true},
		{"127.0.0.1:9445", false, true},
		{"0.0.0.0:8443", true, false},
		{"127.0.0.2:8443", true, false},
		{"172.31.252.2:8443", true, false},
		{"127.0.0.1:80", true, false},
	} {
		before := calls
		_, err = dialScopedNamespaceAddress(ctx, f, tc.address, tc.ingress, dispatch)
		if tc.allowed {
			if err != nil || calls != before+1 {
				t.Fatalf("fixed route rejected: %+v / %v", tc, err)
			}
		} else if err != ErrBoundary || calls != before {
			t.Fatalf("wrong route dispatched: %+v / %v", tc, err)
		}
	}
	// The exported-to-package legacy entry point must not enter the real
	// locked-thread dial for 8443, even with a genuine namespace descriptor.
	if conn, err := dialNamespaceAddress(ctx, f, stockIngressNamespaceTarget); err != ErrBoundary || conn != nil {
		t.Fatal("legacy entry acquired ingress authority")
	}
}
