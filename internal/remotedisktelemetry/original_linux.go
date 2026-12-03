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
	endpoint  string
	address   string
	host, key string
	serverKey [32]byte
	trust     *tls.Config
	client    tls.Certificate
	inFlight  *atomic.Bool
}

// newOriginalReader freezes existing reviewed trust and performs no
// network I/O. Origin, SPKI pin, host, reservation and TLS material must
// be supplied independently of any observation or request; the pin must
// differ from the client role key, which ownHTTPReaderTrust enforces.
func newOriginalReader(origin, pin, host, reservation string, trust HTTPClientTrust) (*originalReader, error) {
	u, ok := reviewedHTTPOrigin(origin)
	if !ok || u.Path != "" || !validOriginalName(host) ||
		!diskallocation.Hash(reservation) || !diskallocation.Hash(pin) {
		return nil, errOriginalReader
	}
	var serverKey [32]byte
	if _, err := hex.Decode(serverKey[:], []byte(pin)); err != nil {
		return nil, errOriginalReader
	}
	t, client, err := ownHTTPReaderTrust(trust, u.Hostname(), serverKey, time.Now().UTC())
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
		trust: t, client: client, inFlight: &atomic.Bool{},
	}, nil
}

// singleTransport mirrors HTTPReader.singleTransport: one fresh pinned
// handshake per attempt, no proxy, pooling, redirect or replay, and the
// socket deadline pinned to the verified chain cutoff.
func (r *originalReader) singleTransport(readCtx context.Context, absolute time.Time) *http.Transport {
	var dialed atomic.Bool
	return &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
		ResponseHeaderTimeout: 5 * time.Second, MaxResponseHeaderBytes: 8 << 10,
		DialTLSContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
			current := func() bool {
				return dialCtx.Err() == nil && readCtx.Err() == nil && time.Now().UTC().Before(absolute)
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
			until, verified := httpVerifiedPeerUntil(&state, time.Now().UTC())
			if !verified || conn.SetDeadline(earlier(absolute, until)) != nil || !current() {
				_ = conn.Close()
				return nil, errOriginalReader
			}
			return conn, nil
		},
	}
}

// originalLeaseCurrent reports whether the caller's lease deadline is
// still ahead, comparing the monotonic readings the deadline and
// time.Now carry where the clock supports it. It never relies on
// cancellation having arrived.
func originalLeaseCurrent(ctx context.Context) bool {
	end, ok := ctx.Deadline()
	return ok && ctx.Err() == nil && time.Now().Before(end)
}

// originalResultCurrent re-validates a fully read receipt against every
// limit: the caller lease and the elapsed attempt cutoff on the
// monotonic clock, then certificate validity on wall time against the
// same verified connection. Cancellation alone is never the proof.
func originalResultCurrent(ctx context.Context, elapsed time.Time, leaf *x509.Certificate, peer *tls.ConnectionState, finished time.Time) bool {
	if ctx == nil || !originalLeaseCurrent(ctx) || !finished.Before(elapsed) ||
		!httpRoleTime(leaf, finished.UTC()) {
		return false
	}
	_, verified := httpVerifiedPeerUntil(peer, finished.UTC())
	return verified
}

// read makes at most one receipt request. The caller's context must carry
// the lease as a deadline; the attempt cutoff is the earliest of that
// lease, the elapsed attempt limit and the client leaf expiry. Elapsed
// limits stay on the monotonic clock the deadlines carry, certificate
// validity stays on wall time, every limit is checked explicitly before
// dispatch and again before returning, and a late or expired result is
// rejected without relying on cancellation having arrived.
func (r *originalReader) read(ctx context.Context) (diskallocation.Receipt, error) {
	var none diskallocation.Receipt
	if r == nil || r.inFlight == nil || r.trust == nil || ctx == nil || ctx.Err() != nil ||
		!localLeaseCurrent(ctx) || !originalLeaseCurrent(ctx) || !r.inFlight.CompareAndSwap(false, true) {
		return none, errOriginalReader
	}
	defer r.inFlight.Store(false)
	lease, _ := ctx.Deadline()
	started := time.Now()
	// The per-attempt cutoff keeps the monotonic reading the caller's
	// deadline carries, so a wall-clock step cannot stretch it.
	elapsed := earlier(lease, started.Add(maxAttempt))
	if !started.Before(elapsed) || !httpRoleTime(r.client.Leaf, started.UTC()) {
		return none, errOriginalReader
	}
	// Arming timers and sockets may mix in the wall-only certificate
	// expiry; the explicit checks below never depend on it.
	absolute := earlier(elapsed, r.client.Leaf.NotAfter)
	ctx, stop := context.WithDeadline(ctx, absolute)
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
	if !originalLeaseCurrent(ctx) || !time.Now().Before(elapsed) || !httpRoleTime(r.client.Leaf, time.Now().UTC()) {
		return none, errOriginalReader
	}
	transport := r.singleTransport(ctx, absolute)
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
	if !ok || !originalResultCurrent(ctx, elapsed, r.client.Leaf, res.TLS, time.Now()) {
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
