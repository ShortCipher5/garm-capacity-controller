//go:build linux

package managedgarm

import (
	"context"
	"io"
	"net"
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
