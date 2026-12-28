//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLiteralSplitListeners(t *testing.T) {
	c := config{PublicListen: "8.8.8.8:443", PrivateListen: "172.31.249.1:19447"}
	if _, _, e := listenPair(c); e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{"0.0.0.0:443", "127.0.0.1:443", "10.54.20.1:443", "8.8.8.8:8443", "example.com:443", "[::]:443", "100.64.1.1:443"} {
		q := c
		q.PublicListen = v
		if _, _, e := listenPair(q); e == nil {
			t.Fatalf("accepted public %s", v)
		}
	}
	for _, v := range []string{"0.0.0.0:19447", "127.0.0.1:19447", "8.8.8.8:19447", "172.31.249.1:0", "example.com:19447"} {
		q := c
		q.PrivateListen = v
		if _, _, e := listenPair(q); e == nil {
			t.Fatalf("accepted private %s", v)
		}
	}
}
func TestRootControlledPathBoundaries(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret")
	if e := os.WriteFile(p, []byte("fake"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := readRootFile(p, 64); e == nil {
		t.Fatal("world-writable or non-root ancestor accepted")
	}
	if _, e := readRootFile("relative", 64); e == nil {
		t.Fatal("relative accepted")
	}
}
func TestStockPeerTLSRequiresExactLeafAndLoopbackSAN(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer s.Close()
	c := s.Certificate()
	now := time.Now()
	trust, e := stockTLS(c, now, now.Add(time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	if trust.InsecureSkipVerify || trust.ServerName != "127.0.0.1" || trust.MinVersion < tls.VersionTLS13 {
		t.Fatal("weak trust")
	}
	if e = trust.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}}); e != nil {
		t.Fatal(e)
	}
	other := *c
	other.Raw = []byte("other-leaf")
	if e = trust.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{&other}}); e == nil {
		t.Fatal("mismatched leaf accepted")
	}
	if e = trust.VerifyConnection(tls.ConnectionState{}); e == nil {
		t.Fatal("missing peer accepted")
	}
	if _, e = stockTLS(c, now, c.NotAfter.Add(time.Second)); e == nil {
		t.Fatal("authorization outlives cert")
	}
	wrong := *c
	wrong.IPAddresses = nil
	if _, e = stockTLS(&wrong, now, now.Add(time.Hour)); e == nil {
		t.Fatal("wrong SAN")
	}
}
func TestSplitListenersCloseAtCancellation(t *testing.T) {
	// Both TLS listeners operate in the actual test network, but only on local
	// ephemeral addresses. No production or pilot network is contacted.
	f := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	conf := f.TLS.Clone()
	f.Close()
	one, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	two, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		one.Close()
		t.Fatal(e)
	}
	defer one.Close()
	defer two.Close()
	a := &http.Server{TLSConfig: conf.Clone(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201) })}
	b := &http.Server{TLSConfig: conf.Clone(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(202) })}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveBoth(ctx, a, one, b, two) }()
	for _, s := range []struct {
		l      net.Listener
		status int
	}{{one, 201}, {two, 202}} {
		resp, e := f.Client().Get("https://" + s.l.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if resp.StatusCode != s.status {
			t.Fatal("listener cross-routing")
		}
	}
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("listeners did not stop")
	}
	for _, l := range []net.Listener{one, two} {
		conn, e := net.DialTimeout("tcp", l.Addr().String(), time.Second)
		if e == nil {
			conn.Close()
			t.Fatal("listener still open")
		}
	}
}
