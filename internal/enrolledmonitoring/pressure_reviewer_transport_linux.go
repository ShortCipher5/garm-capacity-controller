package enrolledmonitoring

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"
)

const (
	PressureEnrollmentReviewPath = "/v1/pressure-review/enrollment"
	PressureObserverReviewPath   = "/v1/pressure-review/observer"
)

// PressureReviewerTransport is deployment-reviewed static input for one role.
// Address must be a canonical loopback or RFC 1918 IPv4 endpoint. ServerName
// is only the TLS
// reference identity and never a network destination. The private key remains
// caller-owned. This version takes a standard Ed25519 private key and copies
// it at construction; no external signing callback can outlive the deadline.
// RootCertificatesDER must contain reviewed DER CA certificates. They are
// copied and parsed into an empty pool, never a caller's callbacks or system roots.
type PressureReviewerTransport struct {
	Address, ServerName    string
	ServerSPKI, ClientSPKI string
	RootCertificatesDER    [][]byte
	ClientCertificate      tls.Certificate
}

type pressureReviewerEndpoint struct {
	address, serverName string
	serverPin           [32]byte
	roots               *x509.CertPool
	cert                tls.Certificate
}

// NewPressureReviewerReaders prepares one pair for this exact projection and
// its real in-progress coordinator challenge. No credentials are discovered,
// no connection is made at construction, and transport policy is not signer
// or host provenance. Each reviewer server must require and check its own
// authorized client certificate; the projection still validates both
// independent evidence signatures under its existing time contract.
func NewPressureReviewerReaders(p *Projection, enrollment, observer PressureReviewerTransport) (PressureReplyReader, PressureReplyReader, error) {
	if p == nil || !validPressureObserver(p.config.Observer, p.config.Enrollment) ||
		enrollment.Address == observer.Address {
		return nil, nil, ErrUnavailable
	}
	used := map[string]bool{}
	for _, v := range []string{
		p.config.Enrollment.DaemonSPKISHA256, p.config.Enrollment.IncusClientSPKISHA256,
		p.config.Observer.ServerSPKISHA256, p.config.Observer.ClientSPKISHA256,
		reviewerSPKI(p.enrollmentKey), reviewerSPKI(p.observerKey),
		enrollment.ServerSPKI, enrollment.ClientSPKI, observer.ServerSPKI, observer.ClientSPKI,
	} {
		if !digest(v) || used[v] {
			return nil, nil, ErrUnavailable
		}
		used[v] = true
	}
	e, ok := preparePressureReviewerEndpoint(enrollment)
	if !ok {
		return nil, nil, ErrUnavailable
	}
	o, ok := preparePressureReviewerEndpoint(observer)
	if !ok {
		return nil, nil, ErrUnavailable
	}
	return e.reader(p, EnrollmentReviewer, PressureEnrollmentReviewPath),
		o.reader(p, ObserverReviewer, PressureObserverReviewPath), nil
}

func reviewerSPKI(key any) string {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return ""
	}
	hash := sha256.Sum256(der)
	return hex.EncodeToString(hash[:])
}

func preparePressureReviewerEndpoint(c PressureReviewerTransport) (pressureReviewerEndpoint, bool) {
	var none pressureReviewerEndpoint
	endpoint, err := netip.ParseAddrPort(c.Address)
	ip := endpoint.Addr()
	if err != nil || endpoint.String() != c.Address || endpoint.Port() == 0 || ip.Is4In6() || ip.Zone() != "" ||
		!privatePressureReviewerAddress(ip) || !validReviewerServerName(c.ServerName) ||
		len(c.ClientCertificate.Certificate) == 0 || len(c.ClientCertificate.Certificate) > 8 {
		return none, false
	}
	roots := pressureReviewerRoots(c.RootCertificatesDER)
	if roots == nil {
		return none, false
	}
	var cert tls.Certificate
	for _, raw := range c.ClientCertificate.Certificate {
		if len(raw) == 0 || len(raw) > 16<<10 {
			return none, false
		}
		cert.Certificate = append(cert.Certificate, bytes.Clone(raw))
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	private, ok := c.ClientCertificate.PrivateKey.(ed25519.PrivateKey)
	if err != nil || !ok || len(private) != ed25519.PrivateKeySize {
		return none, false
	}
	private = ed25519.PrivateKey(bytes.Clone(private))
	if !bytes.Equal(private, ed25519.NewKeyFromSeed(private.Seed())) {
		return none, false
	}
	cert.PrivateKey = private
	actual := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	key := reviewerSPKI(private.Public())
	if c.ClientSPKI != hex.EncodeToString(actual[:]) || key != c.ClientSPKI {
		return none, false
	}
	var server [32]byte
	if n, err := hex.Decode(server[:], []byte(c.ServerSPKI)); err != nil || n != len(server) {
		return none, false
	}
	cert.Leaf = leaf
	return pressureReviewerEndpoint{c.Address, c.ServerName, server, roots, cert}, true
}

// DNS and public endpoints are intentionally out of scope. Restrict IPv4 to
// RFC 1918 plus loopback, and IPv6 to loopback. Overlay/CGNAT ranges, ULA,
// link-local and alternative address encodings require separate review.
func privatePressureReviewerAddress(ip netip.Addr) bool {
	return ip.IsValid() && ip.Zone() == "" && !ip.Is4In6() && (ip.IsLoopback() || (ip.Is4() && ip.IsPrivate()))
}

// Bound parse work and own the data behind every parsed certificate. AddCert
// has no verification callback; AddCertWithConstraint and system roots cannot
// enter this private client through its input type.
func pressureReviewerRoots(anchors [][]byte) *x509.CertPool {
	const maxCABytes = 16 << 10
	const maxTotalCABytes = 64 << 10
	if len(anchors) == 0 || len(anchors) > 8 {
		return nil
	}
	roots := x509.NewCertPool()
	seen := make(map[[32]byte]bool, len(anchors))
	total := 0
	for _, raw := range anchors {
		if len(raw) == 0 || len(raw) > maxCABytes || len(raw) > maxTotalCABytes-total {
			return nil
		}
		total += len(raw)
		cert, err := x509.ParseCertificate(bytes.Clone(raw))
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil
		}
		hash := sha256.Sum256(cert.Raw)
		if seen[hash] {
			return nil
		}
		seen[hash] = true
		roots.AddCert(cert)
	}
	return roots
}

// The TLS name is strictly a DNS/IP reference name: never a URL, socket
// selector, host header injection, or alternate destination.
func validReviewerServerName(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == "" && !a.Is4In6() && a.String() == s
	}
	if len(s) < 1 || len(s) > 253 {
		return false
	}
	label := 0
	for i := range len(s) {
		c := s[i]
		switch {
		case c == '.':
			if label == 0 || s[i-1] == '-' {
				return false
			}
			label = 0
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' && label != 0:
			label++
			if label > 63 {
				return false
			}
		default:
			return false
		}
	}
	return label != 0 && s[len(s)-1] != '-'
}

func (p *Projection) currentPressureReviewerChallenge(ctx context.Context, c Challenge) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	// No remote read or callback runs under this lock. now() retains its
	// existing monotonic rollback checks and can withdraw an invalid attempt.
	at, ok := p.now()
	return ok && ctx.Err() == nil && beforeDeadline(ctx, at) && at.Before(c.Expires) &&
		p.pressureReviewAttempt != nil && sameChallenge(p.pressureReviewAttempt.challenge, c) &&
		sameChallenge(p.pending, c)
}

func (e pressureReviewerEndpoint) reader(p *Projection, role ReviewRole, path string) PressureReplyReader {
	return func(ctx context.Context, c Challenge) ([]byte, error) {
		if ctx == nil || ctx.Err() != nil {
			return nil, ErrUnavailable
		}
		deadline, set := ctx.Deadline()
		now := time.Now()
		if !set || !now.Before(deadline) || !now.Before(c.Expires) {
			return nil, ErrUnavailable
		}
		deadline = minTime(deadline, minTime(c.Expires, now.Add(pressureReviewAttemptBudget)))
		ctx, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		if !p.currentPressureReviewerChallenge(ctx, c) {
			return nil, ErrUnavailable
		}
		request, err := encodePressureReviewRequest(role, c)
		if err != nil {
			return nil, ErrUnavailable
		}

		trust := &tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			RootCAs: e.roots, ServerName: e.serverName,
			SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"},
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
					return ErrUnavailable
				}
				actual := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
				if subtle.ConstantTimeCompare(actual[:], e.serverPin[:]) != 1 {
					return ErrUnavailable
				}
				return nil
			},
		}
		// One fresh authenticated exchange. No ambient proxy, DNS, redirect,
		// automatic decompression, HTTP/2, or reconnect through idle reuse.
		transport := &http.Transport{
			DisableKeepAlives: true, DisableCompression: true, TLSClientConfig: trust,
			TLSNextProto:           make(map[string]func(string, *tls.Conn) http.RoundTripper),
			MaxResponseHeaderBytes: 4096,
			DialContext:            func(context.Context, string, string) (net.Conn, error) { return nil, ErrUnavailable },
			DialTLSContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
				// Go can detach a transport dial's context from the HTTP
				// request. Inherit the exact bounded caller even then.
				if network != "tcp" || address != e.address || dialCtx.Err() != nil || !p.currentPressureReviewerChallenge(ctx, c) {
					return nil, ErrUnavailable
				}
				conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
				if err != nil {
					return nil, ErrUnavailable
				}
				// Own the underlying socket through this exact context,
				// even if the HTTP transport is awaiting application data.
				context.AfterFunc(ctx, func() { _ = conn.Close() })
				tlsConfig := trust.Clone()
				offered := false // same goroutine as the fresh handshake
				tlsConfig.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
					if ctx.Err() != nil || cri.SupportsCertificate(&e.cert) != nil {
						return nil, ErrUnavailable
					}
					offered = true
					return &e.cert, nil
				}
				secured := tls.Client(conn, tlsConfig)
				if secured.HandshakeContext(ctx) != nil || !offered || !p.currentPressureReviewerChallenge(ctx, c) {
					_ = conn.Close()
					return nil, ErrUnavailable
				}
				// By returning the stream only here, a misconfigured
				// server that never requests the client cert receives
				// no challenge body. Enforcing cert acceptance on that
				// server remains an independent deployment requirement.
				return secured, nil
			},
		}
		defer transport.CloseIdleConnections()
		client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+e.address+path, bytes.NewReader(request))
		if err != nil {
			return nil, ErrUnavailable
		}
		// Avoid transport retries; this application challenge is one attempt.
		req.GetBody = nil
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		res, err := client.Do(req)
		if err != nil {
			return nil, ErrUnavailable
		}
		defer res.Body.Close()
		kinds := res.Header.Values("Content-Type")
		if res.StatusCode != http.StatusOK || res.TLS == nil ||
			len(kinds) != 1 || kinds[0] != "application/json" || len(res.Header.Values("Content-Encoding")) != 0 ||
			res.ContentLength > MaxPressureReviewReplyBytes {
			return nil, ErrUnavailable
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, MaxPressureReviewReplyBytes+1))
		if err != nil || len(raw) == 0 || len(raw) > MaxPressureReviewReplyBytes ||
			!p.currentPressureReviewerChallenge(ctx, c) {
			return nil, ErrUnavailable
		}
		// The exact coordinator validates framing and both signed claims.
		return raw, nil
	}
}
