//go:build linux

// capacity-pilot-ingress serves the explicitly authorized disposable pilot
// only. No production deployment or automatic credential activation exists.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/pilotingress"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type scopeConfig struct {
	ID         int64
	Owner      string
	Name       string
	SecretFile string
}
type config struct {
	Controller           string
	PublicListen         string
	PublicCertificate    string
	PublicKey            string
	PrivateListen        string
	PrivateCertificate   string
	PrivateKey           string
	PrivateCA            string
	PrivateCAFingerprint string
	PrivatePeers         []string
	Upstream             string
	StockCertificate     string
	StockFingerprint     string
	Scopes               []scopeConfig
	Pending              bool
	ExpiresAt            string
}

func publicIPv4(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, b := range []string{"0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"} {
		if netip.MustParsePrefix(b).Contains(a) {
			return false
		}
	}
	return true
}

func listenPair(c config) (netip.AddrPort, netip.AddrPort, error) {
	a, e := netip.ParseAddrPort(c.PublicListen)
	b, ee := netip.ParseAddrPort(c.PrivateListen)
	if e != nil || ee != nil || a.String() != c.PublicListen || b.String() != c.PrivateListen ||
		!publicIPv4(a.Addr()) || a.Port() != 443 || !b.Addr().Is4() || !b.Addr().IsPrivate() || b.Port() == 0 ||
		a == b {
		return netip.AddrPort{}, netip.AddrPort{}, pilotingress.ErrConfiguration
	}
	return a, b, nil
}

// securefiles.Read prevents final symlink and requires owner-only files. In
// this root-operated pilot additionally require absolute paths and root-owned,
// non-writable real ancestors, rejecting aliases or symbolic directories.
func readRootFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, pilotingress.ErrConfiguration
	}
	for d := filepath.Dir(path); ; d = filepath.Dir(d) {
		f, e := os.Lstat(d)
		if e != nil || !f.IsDir() || f.Mode().Perm()&0022 != 0 {
			return nil, pilotingress.ErrConfiguration
		}
		st, ok := f.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return nil, pilotingress.ErrConfiguration
		}
		if d == "/" {
			break
		}
	}
	return securefiles.Read(path, limit)
}

func readPinnedCert(path, pin string) (*x509.Certificate, error) {
	raw, e := readRootFile(path, 1<<20)
	if e != nil {
		return nil, pilotingress.ErrConfiguration
	}
	p, rest := pem.Decode(raw)
	if p == nil || p.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, pilotingress.ErrConfiguration
	}
	sum := sha256.Sum256(p.Bytes)
	if pin != hex.EncodeToString(sum[:]) {
		return nil, pilotingress.ErrConfiguration
	}
	x, e := x509.ParseCertificate(p.Bytes)
	if e != nil {
		return nil, pilotingress.ErrConfiguration
	}
	return x, nil
}

func loadServerTLS(certPath, keyPath, host string, roots *x509.CertPool, now, expires time.Time) (*tls.Config, error) {
	raw, e := readRootFile(certPath, 1<<20)
	if e != nil {
		return nil, pilotingress.ErrConfiguration
	}
	key, e := readRootFile(keyPath, 1<<20)
	if e != nil {
		return nil, pilotingress.ErrConfiguration
	}
	defer clear(key)
	p, e := tls.X509KeyPair(raw, key)
	if e != nil || len(p.Certificate) == 0 {
		return nil, pilotingress.ErrConfiguration
	}
	leaf, e := x509.ParseCertificate(p.Certificate[0])
	if e != nil || leaf.VerifyHostname(host) != nil || expires.After(leaf.NotAfter) {
		return nil, pilotingress.ErrConfiguration
	}
	intermediate := x509.NewCertPool()
	for _, der := range p.Certificate[1:] {
		x, e := x509.ParseCertificate(der)
		if e != nil {
			return nil, pilotingress.ErrConfiguration
		}
		intermediate.AddCert(x)
	}
	// Public uses system roots. Private uses only the independently pinned
	// CA. Verify at the final instant as well to cover the full pilot lifetime.
	for _, t := range []time.Time{now, expires} {
		if _, e = leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediate, CurrentTime: t}); e != nil {
			return nil, pilotingress.ErrConfiguration
		}
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{p}, NextProtos: []string{"http/1.1"}}, nil
}

func loadStockTLS(path, pin string, now, expires time.Time) (*tls.Config, error) {
	c, e := readPinnedCert(path, pin)
	if e != nil {
		return nil, pilotingress.ErrConfiguration
	}
	return stockTLS(c, now, expires)
}

func stockTLS(c *x509.Certificate, now, expires time.Time) (*tls.Config, error) {
	if c == nil || c.VerifyHostname("127.0.0.1") != nil || now.Before(c.NotBefore) || expires.After(c.NotAfter) {
		return nil, pilotingress.ErrConfiguration
	}
	roots := x509.NewCertPool()
	roots.AddCert(c)
	sum := sha256.Sum256(c.Raw)
	return &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "127.0.0.1",
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 {
				return pilotingress.ErrConfiguration
			}
			got := sha256.Sum256(s.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(got[:], sum[:]) != 1 {
				return pilotingress.ErrConfiguration
			}
			return nil
		},
	}, nil
}

func run(ctx context.Context, args []string) error {
	if len(args) != 2 || args[0] != "--allow-disposable-pilot-ingress" || os.Geteuid() != 0 || ctx.Err() != nil {
		return pilotingress.ErrConfiguration
	}
	raw, e := readRootFile(args[1], 32<<10)
	if e != nil || !pilotingress.UniqueJSONObject(raw) {
		return pilotingress.ErrConfiguration
	}
	var c config
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		return pilotingress.ErrConfiguration
	}
	now := time.Now()
	exp, e := time.Parse(time.RFC3339, c.ExpiresAt)
	if e != nil || exp.UTC().Format(time.RFC3339) != c.ExpiresAt || !strings.HasSuffix(c.ExpiresAt, "Z") || !pilotingress.ValidExpiry(now, exp) {
		return pilotingress.ErrConfiguration
	}
	// Do not infer pending from partially installed credentials. Explicit
	// Pending:true requires both SecretFile paths empty.
	if len(c.Scopes) != 2 || len(c.PrivatePeers) < 1 || len(c.PrivatePeers) > 4 {
		return pilotingress.ErrConfiguration
	}
	a, b, e := listenPair(c)
	if e != nil {
		return e
	}
	p := pilotingress.Config{Controller: c.Controller, Pending: c.Pending, ExpiresAt: exp}
	seenFiles := map[string]bool{}
	for _, s := range c.Scopes {
		x := pilotingress.Scope{ID: s.ID, Owner: s.Owner, Name: s.Name}
		if c.Pending {
			if s.SecretFile != "" {
				return pilotingress.ErrConfiguration
			}
		} else {
			if seenFiles[s.SecretFile] {
				return pilotingress.ErrConfiguration
			}
			seenFiles[s.SecretFile] = true
			x.Secret, e = readRootFile(s.SecretFile, 64)
			if e != nil {
				return pilotingress.ErrConfiguration
			}
			defer clear(x.Secret)
		}
		p.Scopes = append(p.Scopes, x)
	}
	for _, raw := range c.PrivatePeers {
		v, e := netip.ParseAddr(raw)
		if e != nil || v.String() != raw {
			return pilotingress.ErrConfiguration
		}
		p.PrivatePeers = append(p.PrivatePeers, v)
	}
	ca, e := readPinnedCert(c.PrivateCA, c.PrivateCAFingerprint)
	if e != nil || !ca.IsCA {
		return pilotingress.ErrConfiguration
	}
	privateRoots := x509.NewCertPool()
	privateRoots.AddCert(ca)
	pubTLS, e := loadServerTLS(c.PublicCertificate, c.PublicKey, a.Addr().String(), nil, now, exp)
	if e != nil {
		return e
	}
	privTLS, e := loadServerTLS(c.PrivateCertificate, c.PrivateKey, b.Addr().String(), privateRoots, now, exp)
	if e != nil {
		return e
	}
	upTLS, e := loadStockTLS(c.StockCertificate, c.StockFingerprint, now, exp)
	if e != nil {
		return e
	}
	pub, priv, e := pilotingress.New(p, c.Upstream, upTLS)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithDeadline(ctx, exp)
	defer cancel()
	if ctx.Err() != nil {
		return pilotingress.ErrConfiguration
	}
	l1, e := net.Listen("tcp4", a.String())
	if e != nil {
		return pilotingress.ErrConfiguration
	}
	defer l1.Close()
	l2, e := net.Listen("tcp4", b.String())
	if e != nil {
		return pilotingress.ErrConfiguration
	}
	defer l2.Close()
	mk := func(addr string, h http.Handler, t *tls.Config) *http.Server {
		return &http.Server{Addr: addr, Handler: h, TLSConfig: t, BaseContext: func(net.Listener) context.Context { return ctx },
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 35 * time.Second,
			IdleTimeout: 15 * time.Second, MaxHeaderBytes: 16384, ErrorLog: log.New(io.Discard, "", 0), TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	}
	return serveBoth(ctx, mk(a.String(), pub, pubTLS), l1, mk(b.String(), priv, privTLS), l2)
}

// Either unexpected listener loss closes both. Expiry/cancellation closes all
// connections immediately; no grace period extends authorization.
func serveBoth(ctx context.Context, a *http.Server, l1 net.Listener, b *http.Server, l2 net.Listener) error {
	done := make(chan error, 2)
	go func() { done <- a.ServeTLS(l1, "", "") }()
	go func() { done <- b.ServeTLS(l2, "", "") }()
	select {
	case <-ctx.Done():
		_ = a.Close()
		_ = b.Close()
		e1, e2 := <-done, <-done
		if !errors.Is(e1, http.ErrServerClosed) || !errors.Is(e2, http.ErrServerClosed) {
			return pilotingress.ErrConfiguration
		}
		return nil
	case <-done:
		_ = a.Close()
		_ = b.Close()
		<-done
		return pilotingress.ErrConfiguration
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if run(ctx, os.Args[1:]) != nil {
		fmt.Fprintln(os.Stderr, "disposable pilot ingress unavailable")
		os.Exit(1)
	}
}
