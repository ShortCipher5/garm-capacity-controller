//go:build linux

package managedgarm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const stockGitHubTarget = "api.github.com:443"
const stockGitHubHost = "api.github.com"

// StockEgressConfig is a disposable-site-only transport. The root supervisor
// independently observes the private source, exact kernel output restriction,
// and managed process generation before the listener will accept connections.
// DestinationIPv4 is a reviewed public DNS answer and not client selectable.
type StockEgressConfig struct {
	Boundary           Specification `json:"boundary"`
	Listen             string        `json:"listen"`
	Peer               string        `json:"peer"`
	BridgeCIDR         string        `json:"bridge_cidr"`
	DestinationIPv4    string        `json:"destination_ipv4"`
	ExpectedGeneration string        `json:"expected_generation,omitempty"`
	NetworkID          string        `json:"network_id"`
	WriterEndpoint     string        `json:"writer_endpoint,omitempty"`
	OwnerAEndpoint     string        `json:"owner_a_endpoint,omitempty"`
	OwnerBEndpoint     string        `json:"owner_b_endpoint,omitempty"`
	IngressPeer        string        `json:"ingress_peer,omitempty"`
	ExpiresAt          string        `json:"expires_at"`
}

func (c StockEgressConfig) validate() error {
	return c.validateAt(time.Now().UTC())
}

func (c StockEgressConfig) validateAt(at time.Time) error {
	l, e := netip.ParseAddrPort(c.Listen)
	p, pe := netip.ParseAddr(c.Peer)
	b, be := netip.ParsePrefix(c.BridgeCIDR)
	d, de := netip.ParseAddr(c.DestinationIPv4)
	if !digest.MatchString(c.NetworkID) || !c.validEssentialRoutes() || !c.validExpiry(at) || e != nil || pe != nil || be != nil || de != nil || l.String() != c.Listen || p.String() != c.Peer || b.String() != c.BridgeCIDR || d.String() != c.DestinationIPv4 || !l.Addr().Is4() || !p.Is4() || !b.Addr().Is4() || !l.Addr().IsPrivate() || !p.IsPrivate() || !b.Addr().IsPrivate() || !b.Contains(l.Addr()) || !b.Contains(p) || b != b.Masked() || b.Bits() < 24 || b.Bits() > 30 || l.Port() == 0 || p == l.Addr() || !stockPublicIPv4(d) || !validSpec(c.Boundary) || !c.Boundary.RequireUnpublishedIngress || !c.Boundary.GuardedDirStagedGateway {
		return ErrBoundary
	}
	// Neither end can be the subnet/network or directed broadcast address.
	ip := b.Addr().As4()
	h := l.Addr().As4()
	g := p.As4()
	n := binary.BigEndian.Uint32(ip[:])
	last := n + uint32((uint64(1)<<uint(32-b.Bits()))-1)
	if binary.BigEndian.Uint32(h[:]) == n || binary.BigEndian.Uint32(h[:]) == last || binary.BigEndian.Uint32(g[:]) == n || binary.BigEndian.Uint32(g[:]) == last {
		return ErrBoundary
	}
	return nil
}

// Optional routes are independently approved literal site endpoints, not
// reusable network ranges. Initial staged gateway has none. The existing
// writer passthrough is on the host bridge at 19440; owner relays are 19443/19444.
func (c StockEgressConfig) validEssentialRoutes() bool {
	proxy, e := netip.ParseAddrPort(c.Listen)
	if e != nil {
		return false
	}
	seen := map[string]bool{c.Listen: true}
	for _, role := range []struct {
		address string
		port    uint16
		writer  bool
	}{{c.WriterEndpoint, 19440, true}, {c.OwnerAEndpoint, 19443, true}, {c.OwnerBEndpoint, 19444, true}} {
		if role.address == "" {
			continue
		}
		a, e := netip.ParseAddrPort(role.address)
		if e != nil || a.String() != role.address || !a.Addr().Is4() || !a.Addr().IsPrivate() || a.Addr().String() == c.Peer || a.Port() != role.port || seen[role.address] || (role.writer && a.Addr() != proxy.Addr()) {
			return false
		}
		seen[role.address] = true
	}
	if c.IngressPeer != "" {
		a, e := netip.ParseAddr(c.IngressPeer)
		if e != nil || a.String() != c.IngressPeer || !a.Is4() || !a.IsPrivate() || a.String() == c.Peer || a != proxy.Addr() {
			return false
		}
	}
	return true
}
func (c StockEgressConfig) expiry() (time.Time, error) {
	v, e := time.Parse(time.RFC3339, c.ExpiresAt)
	if e != nil || v.UTC().Format(time.RFC3339) != c.ExpiresAt {
		return time.Time{}, ErrBoundary
	}
	return v.UTC(), nil
}
func (c StockEgressConfig) validExpiry(now time.Time) bool {
	v, e := c.expiry()
	return e == nil && now.Before(v) && v.Sub(now) <= 24*time.Hour
}

func stockPublicIPv4(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, cidr := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"} {
		if netip.MustParsePrefix(cidr).Contains(a) {
			return false
		}
	}
	return true
}

// ObserveStockEgressGeneration never grants execution authority. It binds the
// actual managed namespace generation plus independently inspected exact kernel
// policy and the fixed source/site/destination to one review pin.
func ObserveStockEgressGeneration(ctx context.Context, c StockEgressConfig) (string, error) {
	if ctx == nil || c.validate() != nil {
		return "", ErrBoundary
	}
	o, e := Observe(ctx, c.Boundary)
	if e != nil {
		return "", ErrBoundary
	}
	return stockEgressGeneration(ctx, c, o)
}
func stockEgressGeneration(ctx context.Context, c StockEgressConfig, o Observation) (string, error) {
	generation, e := passthroughGeneration(o)
	if e != nil {
		return "", ErrBoundary
	}
	evidence, e := observeStockEgressPolicy(ctx, c, o)
	if e != nil {
		return "", ErrBoundary
	}
	after, e := Observe(ctx, c.Boundary)
	if e != nil || !samePassthroughGeneration(o, after) {
		return "", ErrBoundary
	}
	c.ExpectedGeneration = ""
	approved, _ := json.Marshal(c)
	return fmt.Sprintf("%x", sha256.Sum256([]byte("stock-egress/v2\x00"+generation+"\x00"+evidence+"\x00"+string(approved)+"\x00"+stockGitHubTarget))), nil
}

// ServeStockEgress requires a fresh, independently approved observation. No
// credentials, TLS termination, destination selector, or guest forwarding.
func ServeStockEgress(ctx context.Context, c StockEgressConfig, configPath string) error {
	if ctx == nil || c.validate() != nil || !digest.MatchString(c.ExpectedGeneration) || ValidateSupervisorFilePath(configPath) != nil {
		return ErrBoundary
	}
	expiry, _ := c.expiry()
	ctx, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	initialConfig, e := readStockEgressConfig(configPath, c)
	if e != nil {
		return ErrBoundary
	}
	check := func(ctx context.Context) error {
		raw, e := readStockEgressConfig(configPath, c)
		if e != nil || !bytes.Equal(raw, initialConfig) {
			return ErrBoundary
		}
		bounded, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		actual, e := ObserveStockEgressGeneration(bounded, c)
		if e != nil || actual != c.ExpectedGeneration {
			return ErrBoundary
		}
		return nil
	}
	// New invocations must not resurrect an old generation after a durable
	// transition claim, including a crash before the nft replacement. Keep the
	// startup lock through bind; the incumbent's periodic monitor deliberately
	// does not check the claim, so intentional pidfd stop remains ordered.
	lock, e := stockEgressStartupLock(c.Boundary.AdminSecretDirectory)
	if e != nil {
		return ErrBoundary
	}
	defer func() {
		if lock != nil {
			lock.Close()
		}
	}()
	if stockEgressClaimAbsent(c.Boundary.AdminSecretDirectory, c.ExpectedGeneration) != nil || check(ctx) != nil {
		return ErrBoundary
	}
	l, e := (&net.ListenConfig{}).Listen(ctx, "tcp4", c.Listen)
	if e != nil {
		return ErrBoundary
	}
	defer l.Close()
	if stockEgressClaimAbsent(c.Boundary.AdminSecretDirectory, c.ExpectedGeneration) != nil {
		return ErrBoundary
	}
	if lock.Close() != nil {
		return ErrBoundary
	}
	lock = nil
	dial := func(ctx context.Context) (net.Conn, error) {
		// Resolve only the single fixed hostname; all answers must be public and
		// the reviewed literal must still be present. Dial the literal without a
		// second DNS lookup or route chosen by the CONNECT request.
		answers, e := net.DefaultResolver.LookupNetIP(ctx, "ip4", stockGitHubHost)
		if e != nil {
			return nil, ErrBoundary
		}
		approved := netip.MustParseAddr(c.DestinationIPv4)
		found := false
		if len(answers) == 0 || len(answers) > 32 {
			return nil, ErrBoundary
		}
		for _, a := range answers {
			if !stockPublicIPv4(a.Unmap()) {
				return nil, ErrBoundary
			}
			found = found || a.Unmap() == approved
		}
		if !found {
			return nil, ErrBoundary
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", netip.AddrPortFrom(approved, 443).String())
	}
	return serveStockEgress(ctx, l, c.Peer, check, func(in net.Conn) error { return verifyStockEgressPeer(ctx, c, in) }, dial)
}

func strictStockConnect(r *bufio.Reader) error {
	line, e := r.ReadSlice('\n')
	if e != nil || string(line) != "CONNECT "+stockGitHubTarget+" HTTP/1.1\r\n" {
		return ErrBoundary
	}
	host := false
	agent := false
	total := len(line)
	for i := 0; i < 8; i++ {
		line, e = r.ReadSlice('\n')
		total += len(line)
		if e != nil || total > 8192 || !strings.HasSuffix(string(line), "\r\n") {
			return ErrBoundary
		}
		s := strings.TrimSuffix(string(line), "\r\n")
		if s == "" {
			if host {
				return nil
			}
			return ErrBoundary
		}
		if s == "Host: "+stockGitHubTarget && !host {
			host = true
			continue
		}
		// Go's CONNECT client sends a User-Agent; accept it only as bounded
		// printable metadata, never transmit these headers upstream.
		if strings.HasPrefix(s, "User-Agent: ") && !agent && len(s) <= 256 {
			for _, ch := range s {
				if ch < 32 || ch > 126 {
					return ErrBoundary
				}
			}
			agent = true
			continue
		}
		return ErrBoundary
	}
	return ErrBoundary
}

// Only the exact unencrypted TLS ClientHello SNI is inspected. No TLS session
// is terminated. Fail closed on malformed/fragmented/ECH hellos or any second
// server_name. Stock Go ClientHello fits in a single bounded handshake record.
func readStockClientHello(r io.Reader) ([]byte, error) {
	h := make([]byte, 5)
	if _, e := io.ReadFull(r, h); e != nil || h[0] != 22 || h[1] != 3 || h[2] < 1 || h[2] > 3 {
		return nil, ErrBoundary
	}
	n := int(binary.BigEndian.Uint16(h[3:]))
	if n < 4 || n > 16384 {
		return nil, ErrBoundary
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(r, b); e != nil {
		return nil, ErrBoundary
	}
	if b[0] != 1 || int(b[1])<<16|int(b[2])<<8|int(b[3]) != n-4 || !stockClientHelloSNI(b[4:]) {
		return nil, ErrBoundary
	}
	return append(h, b...), nil
}
func stockClientHelloSNI(b []byte) bool {
	// legacy version and random, session id vector, cipher-suite vector,
	// compression vector, extensions vector.
	if len(b) < 35 || b[0] != 3 {
		return false
	}
	b = b[34:]
	take := func(width int) ([]byte, bool) {
		if len(b) < width {
			return nil, false
		}
		n := int(b[0])
		if width == 2 {
			n = int(binary.BigEndian.Uint16(b[:2]))
		}
		b = b[width:]
		if len(b) < n {
			return nil, false
		}
		v := b[:n]
		b = b[n:]
		return v, true
	}
	if v, ok := take(1); !ok || len(v) > 32 {
		return false
	}
	if v, ok := take(2); !ok || len(v) < 2 || len(v)%2 != 0 {
		return false
	}
	if v, ok := take(1); !ok || len(v) == 0 {
		return false
	}
	exts, ok := take(2)
	if !ok || len(b) != 0 {
		return false
	}
	seen := false
	types := map[uint16]bool{}
	for len(exts) > 0 {
		if len(exts) < 4 {
			return false
		}
		kind := binary.BigEndian.Uint16(exts)
		n := int(binary.BigEndian.Uint16(exts[2:]))
		exts = exts[4:]
		if len(exts) < n || types[kind] || kind == 0xfe0d {
			return false
		}
		types[kind] = true
		v := exts[:n]
		exts = exts[n:]
		if kind != 0 {
			continue
		}
		if seen || len(v) < 5 || int(binary.BigEndian.Uint16(v)) != len(v)-2 || v[2] != 0 || int(binary.BigEndian.Uint16(v[3:])) != len(v)-5 || string(v[5:]) != stockGitHubHost {
			return false
		}
		seen = true
	}
	return seen
}

func serveStockEgress(parent context.Context, l net.Listener, peer string, check func(context.Context) error, verifyPeer func(net.Conn) error, dial func(context.Context) (net.Conn, error)) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var wg sync.WaitGroup
	var once sync.Once
	failed := make(chan struct{})
	fail := func() { once.Do(func() { close(failed); cancel(); l.Close() }) }
	defer func() { cancel(); l.Close(); wg.Wait() }()
	wg.Go(func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				l.Close()
				return
			case <-t.C:
				if check(ctx) != nil {
					fail()
					return
				}
			}
		}
	})
	slots := make(chan struct{}, 4)
	for {
		in, e := l.Accept()
		if e != nil {
			select {
			case <-failed:
				return ErrBoundary
			default:
			}
			if parent.Err() != nil {
				return nil
			}
			return ErrBoundary
		}
		a, ok := in.RemoteAddr().(*net.TCPAddr)
		if !ok || a.IP.String() != peer || verifyPeer(in) != nil {
			in.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			in.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-slots; in.Close() }()
			turn, stop := context.WithTimeout(ctx, 90*time.Second)
			defer stop()
			stopIn := context.AfterFunc(turn, func() { in.Close() })
			defer stopIn()
			if in.SetDeadline(time.Now().Add(10*time.Second)) != nil {
				return
			}
			if check(turn) != nil {
				fail()
				return
			}
			r := bufio.NewReaderSize(in, 4096)
			if strictStockConnect(r) != nil {
				return
			}
			if _, e := io.WriteString(in, "HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
				return
			}
			hello, e := readStockClientHello(r)
			if e != nil {
				return
			}
			if check(turn) != nil {
				fail()
				return
			}
			if verifyPeer(in) != nil {
				return
			}
			out, e := dial(turn)
			if e != nil {
				return
			}
			defer out.Close()
			stopOut := context.AfterFunc(turn, func() { out.Close() })
			defer stopOut()
			if check(turn) != nil {
				fail()
				return
			}
			dead, _ := turn.Deadline()
			if in.SetDeadline(dead) != nil || out.SetDeadline(dead) != nil {
				return
			}
			if _, e = out.Write(hello); e != nil {
				return
			}
			// Hard per-direction byte ceilings and cancellation, including active
			// tunnels on generation drift. No payload logging.
			done := make(chan struct{}, 2)
			pump := func(dst net.Conn, src io.Reader) {
				defer func() { done <- struct{}{} }()
				n, e := io.Copy(dst, io.LimitReader(src, 32<<20))
				if e != nil || n >= 32<<20 {
					in.Close()
					out.Close()
					return
				}
				if tcp, ok := dst.(*net.TCPConn); ok {
					tcp.CloseWrite()
				} else {
					dst.Close()
				}
			}
			go pump(out, r)
			go pump(in, out)
			<-done
			<-done
		})
	}
}
