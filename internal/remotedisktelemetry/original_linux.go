package remotedisktelemetry

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/diskallocation"
)

var errOriginalReader = errors.New("reviewed original disk allocation receipt unavailable")

// originalReader fetches the original allocation disk receipt for one
// independently configured host and reservation over one pinned mTLS peer.
// It is private and disconnected from production startup: nothing
// constructs it yet, and it opens no listener, discovers no route and
// performs no mutation. A returned receipt is a well-formed authenticated
// projection only — not proof of custody, authorization or freshness
// beyond this single exchange; the caller owns every placement decision.
type originalReader struct {
	endpoint    string
	address     string
	host, key   string
	serverKey   [32]byte
	incusKey    [32]byte
	reviewUntil time.Time
	trust       *tls.Config
	client      tls.Certificate
	inFlight    *atomic.Bool
}

// originalReaderRoles must come from an independently reviewed route.
// The three background pins are not discovered from the receipt or TLS peer.
type originalReaderRoles struct {
	incus, sender, display [32]byte
	expires                time.Time
}

func (roles originalReaderRoles) distinct(server, client [32]byte) bool {
	seen := make(map[[32]byte]struct{}, 5)
	for _, key := range [][32]byte{server, client, roles.incus, roles.sender, roles.display} {
		if key == ([32]byte{}) {
			return false
		}
		if _, duplicate := seen[key]; duplicate {
			return false
		}
		seen[key] = struct{}{}
	}
	return true
}

// newOriginalReader freezes existing reviewed trust and performs no
// network I/O. Origin, SPKI pin, host, reservation and TLS material must
// be supplied independently of any observation or request; the pin must
// differ from the client role key, which ownHTTPReaderTrust enforces.
func newOriginalReader(origin, pin, host, reservation string, trust HTTPClientTrust, roles originalReaderRoles) (*originalReader, error) {
	u, ok := reviewedHTTPOrigin(origin)
	if !ok || u.Path != "" || !validOriginalName(host) ||
		!diskallocation.Hash(reservation) || !diskallocation.Hash(pin) {
		return nil, errOriginalReader
	}
	var serverKey [32]byte
	if _, err := hex.Decode(serverKey[:], []byte(pin)); err != nil {
		return nil, errOriginalReader
	}
	now := time.Now().UTC()
	if !roles.distinct(serverKey, trust.ClientKeySHA256) || !now.Before(roles.expires) {
		return nil, errOriginalReader
	}
	t, client, err := ownHTTPReaderTrust(trust, u.Hostname(), serverKey, now)
	if err != nil {
		return nil, errOriginalReader
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	u.Path = diskallocation.Path
	return &originalReader{
		endpoint: u.String(), address: net.JoinHostPort(u.Hostname(), port),
		host: host, key: reservation, serverKey: serverKey,
		incusKey: roles.incus, reviewUntil: roles.expires.UTC(),
		trust: t, client: client, inFlight: &atomic.Bool{},
	}, nil
}

// singleTransport mirrors HTTPReader.singleTransport: one fresh pinned
// handshake per attempt, no proxy, pooling, redirect or replay, and the
// socket deadline pinned to the verified chain cutoff.
func (r *originalReader) singleTransport(readCtx context.Context, bounds originalReadBounds, peerCutoff *atomic.Pointer[httpPeerCutoff]) *http.Transport {
	var dialed atomic.Bool
	return &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
		ResponseHeaderTimeout: 5 * time.Second, MaxResponseHeaderBytes: 8 << 10,
		DialTLSContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
			current := func() bool {
				now := time.Now()
				return dialCtx.Err() == nil && readCtx.Err() == nil && bounds.current(now, now.UTC())
			}
			if network != "tcp" || address != r.address || !current() || !dialed.CompareAndSwap(false, true) {
				return nil, errOriginalReader
			}
			ctx, cancel := context.WithTimeout(readCtx, 5*time.Second)
			defer cancel()
			stopDial := context.AfterFunc(dialCtx, cancel)
			defer stopDial()
			var selected atomic.Bool
			trust := r.trust.Clone()
			trust.GetClientCertificate = func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if req == nil || !current() || ctx.Err() != nil || !httpRoleTime(r.client.Leaf, time.Now().UTC()) ||
					req.SupportsCertificate(&r.client) != nil || !selected.CompareAndSwap(false, true) {
					return nil, errOriginalReader
				}
				return &r.client, nil
			}
			dialer := tls.Dialer{Config: trust, NetDialer: &net.Dialer{Timeout: 5 * time.Second}}
			conn, err := dialer.DialContext(ctx, network, address)
			if err != nil {
				return nil, errOriginalReader
			}
			// No HTTP bytes go to a server-auth-only peer. Capture selection
			// on this completed handshake, not a previous or pooled dial.
			tlsConn, ok := conn.(*tls.Conn)
			if !ok || !selected.Load() || !current() || ctx.Err() != nil {
				_ = conn.Close()
				return nil, errOriginalReader
			}
			state := tlsConn.ConnectionState()
			handshake := time.Now()
			chain, verified := chooseHTTPPeerChain(&state, handshake.UTC())
			cutoff := projectHTTPPeerCutoff(chain, bounds.started, handshake)
			if !verified || !cutoff.current(handshake, handshake.UTC()) ||
				conn.SetDeadline(earlier(bounds.elapsed, cutoff.elapsed)) != nil || !current() {
				_ = conn.Close()
				return nil, errOriginalReader
			}
			peerCutoff.Store(&cutoff)
			return conn, nil
		},
	}
}

// Retain the original parent context and immutable wall bounds in addition
// to the projected elapsed deadline. A local clock step or delayed async
// cancellation must not extend the attempt or an underlying lease.
type originalReadBounds struct {
	parent                      context.Context
	started, elapsed, wallUntil time.Time
	clientLeaf                  *x509.Certificate
}

func newOriginalReadBounds(ctx context.Context, started, reviewUntil time.Time, leaf *x509.Certificate) (originalReadBounds, bool) {
	var none originalReadBounds
	if ctx == nil || ctx.Err() != nil || !httpRoleTime(leaf, started.UTC()) {
		return none, false
	}
	lease, ok := ctx.Deadline()
	if !ok {
		return none, false
	}
	wall := earlier(earlier(lease.UTC(), reviewUntil.UTC()), leaf.NotAfter.UTC())
	wallElapsed := started.Add(wall.Sub(started.Round(0)))
	elapsed := earlier(earlier(started.Add(maxAttempt), started.Add(lease.Sub(started))), wallElapsed)
	bounds := originalReadBounds{parent: ctx, started: started, elapsed: elapsed, wallUntil: wall, clientLeaf: leaf}
	return bounds, bounds.current(started, started.UTC())
}

func (b originalReadBounds) current(elapsed, wall time.Time) bool {
	return b.parent != nil && b.parent.Err() == nil && elapsed.Before(b.elapsed) &&
		wall.Before(b.wallUntil) && httpRoleTime(b.clientLeaf, wall)
}

func (b originalReadBounds) accepts(peer *tls.ConnectionState, cutoff *httpPeerCutoff, elapsed, wall time.Time) bool {
	return b.current(elapsed, wall) && cutoff.current(elapsed, wall) && cutoff.chain.currentIn(peer, wall)
}

// read makes one authenticated exchange only. That response does not
// establish installed allocation custody or continuous lease renewal.
func (r *originalReader) read(ctx context.Context) (diskallocation.Receipt, error) {
	return r.readWithCompletionSample(ctx, func() (time.Time, time.Time) {
		now := time.Now()
		return now, now.UTC()
	})
}

// Tests may override only the final comparison sample, never transport clocks.
func (r *originalReader) readWithCompletionSample(ctx context.Context, sample func() (time.Time, time.Time)) (diskallocation.Receipt, error) {
	var none diskallocation.Receipt
	if r == nil || r.inFlight == nil || r.trust == nil || ctx == nil || ctx.Err() != nil ||
		!r.inFlight.CompareAndSwap(false, true) {
		return none, errOriginalReader
	}
	defer r.inFlight.Store(false)
	bounds, current := newOriginalReadBounds(ctx, time.Now(), r.reviewUntil, r.client.Leaf)
	if !current {
		return none, errOriginalReader
	}
	ctx, stop := context.WithDeadline(ctx, bounds.elapsed)
	defer stop()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return none, errOriginalReader
	}
	n := hex.EncodeToString(nonce[:])
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.endpoint, nil)
	if err != nil {
		return none, errOriginalReader
	}
	req.Header.Set("X-Disk-Proof-Nonce", n)
	req.Header.Set("Cache-Control", "no-store")
	// Check every limit explicitly before dispatch; an armed timer is a
	// backstop, never the proof that the attempt is still current.
	now := time.Now()
	if ctx.Err() != nil || !bounds.current(now, now.UTC()) {
		return none, errOriginalReader
	}
	var peerCutoff atomic.Pointer[httpPeerCutoff]
	transport := r.singleTransport(ctx, bounds, &peerCutoff)
	defer transport.CloseIdleConnections()
	res, err := transport.RoundTrip(req)
	if err != nil {
		return none, errOriginalReader
	}
	defer res.Body.Close()
	ct := res.Header.Values("Content-Type")
	if res.StatusCode != http.StatusOK || len(ct) != 1 || ct[0] != "application/json" ||
		len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > diskallocation.MaxBody ||
		len(res.Header.Values("X-Disk-Proof-Nonce")) != 1 || res.Header.Get("X-Disk-Proof-Nonce") != n ||
		res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || len(res.TLS.PeerCertificates) == 0 {
		return none, errOriginalReader
	}
	if sha256.Sum256(res.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != r.serverKey {
		return none, errOriginalReader
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, diskallocation.MaxBody+1))
	if err != nil || len(raw) > diskallocation.MaxBody || ctx.Err() != nil {
		return none, errOriginalReader
	}
	out, ok := diskallocation.Parse(raw, r.host, r.key)
	// A buffered response can finish at or after the socket deadline:
	// re-check every limit after the body is read, on the monotonic
	// clock for lease and elapsed cutoff and on wall time for the
	// certificates, without relying on cancellation having arrived.
	elapsed, wall := sample()
	if !ok || out.ServerSPKI != hex.EncodeToString(r.incusKey[:]) || ctx.Err() != nil ||
		!bounds.accepts(res.TLS, peerCutoff.Load(), elapsed, wall) {
		return none, errOriginalReader
	}
	return out, nil
}

func validOriginalName(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i, r := range s {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && !(r == '-' && i > 0) {
			return false
		}
	}
	return true
}
