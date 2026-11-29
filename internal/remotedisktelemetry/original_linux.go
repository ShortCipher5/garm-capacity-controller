package remotedisktelemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/diskallocation"
)

func qualifiedLocalRoot(raw []byte, r *diskallocation.Receipt) bool {
	if r == nil {
		return incusCustodyRoot(raw)
	} // isolated hosted qualification, no installed fallback.
	root, ok := incusCustodyObject(raw, "api_version", "auth", "environment")
	if !ok || !incusCustodyStringIs(root, "api_version", "1.0") || !incusCustodyStringIs(root, "auth", "trusted") {
		return false
	}
	e, ok := incusCustodyObject(root["environment"], "server_clustered", "server_name", "server_version", "certificate", "certificate_fingerprint")
	if !ok || !bytes.Equal(bytes.TrimSpace(e["server_clustered"]), []byte("false")) || r.Version != "6.0.4" || !incusCustodyStringIs(e, "server_version", r.Version) || !incusCustodyStringIs(e, "server_name", r.Server) {
		return false
	}
	data, ok := incusCustodyString(e, "certificate")
	if !ok || len(data) > 16384 {
		return false
	}
	block, tail := pem.Decode([]byte(data))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(tail)) != 0 {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	key := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	leaf := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(key[:]) == r.ServerSPKI && incusCustodyStringIs(e, "certificate_fingerprint", hex.EncodeToString(leaf[:]))
}
func localOriginalInstance(raw []byte, r diskallocation.Receipt) bool {
	f, ok := incusCustodyObject(raw, "name", "project", "created_at", "config", "expanded_config", "status_code")
	if !ok || !incusCustodyStringIs(f, "name", r.Instance) || !incusCustodyStringIs(f, "project", r.Project) || !bytes.Equal(bytes.TrimSpace(f["status_code"]), []byte("103")) {
		return false
	}
	var born time.Time
	if json.Unmarshal(f["created_at"], &born) != nil || !r.Created.Equal(born) || born.IsZero() {
		return false
	}
	for _, k := range []string{"config", "expanded_config"} {
		x, ok := incusCustodyObject(f[k], "volatile.uuid", "volatile.uuid.generation", "user.garm-capacity.reservation")
		if !ok || !incusCustodyStringIs(x, "volatile.uuid", r.UUID) || !incusCustodyStringIs(x, "volatile.uuid.generation", r.Generation) || !incusCustodyStringIs(x, "user.garm-capacity.reservation", r.Reservation) {
			return false
		}
	}
	return true
}

type originalReader struct {
	url       string
	peer      authenticatedHTTPPeer
	host, key string
	serverKey [32]byte
	clientKey [32]byte
}

func newOriginalReader(origin, pin, host, key string, trust *tls.Config) (*originalReader, bool) {
	u, ok := reviewedHTTPOrigin(origin)
	if !ok || u.Path != "" || !incusCustodyName(host) || !diskallocation.Hash(key) || !diskallocation.Hash(pin) ||
		trust == nil || len(trust.Certificates) != 1 ||
		len(trust.Certificates[0].Certificate) == 0 || len(trust.Certificates[0].Certificate[0]) > 16<<10 {
		return nil, false
	}
	leaf, e := x509.ParseCertificate(trust.Certificates[0].Certificate[0])
	if e != nil {
		return nil, false
	}
	var serverKey [32]byte
	_, _ = hex.Decode(serverKey[:], []byte(pin)) // Hash above verifies the canonical, nonzero pin.
	clientKey := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	cfg, client, err := ownHTTPReaderTrust(HTTPClientTrust{TLS: trust, ClientKeySHA256: clientKey}, u.Hostname(), serverKey, time.Now().UTC())
	if err != nil {
		return nil, false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	u.Path = diskallocation.Path
	return &originalReader{
		url: u.String(), host: host, key: key, serverKey: serverKey, clientKey: clientKey,
		peer: authenticatedHTTPPeer{address: net.JoinHostPort(u.Hostname(), port), trust: cfg, client: client},
	}, true
}

// A different certificate with the same public key is the same identity. The
// daemon, sender, display reader, private gateway and allocation reader must
// each own a different key; don't send HTTP or credentials if roles coincide.
func (r *originalReader) distinctFromReview(review localReview) bool {
	if r == nil {
		return false
	}
	var incusKey [32]byte
	if !diskallocation.Hash(review.scope.HostFingerprint) {
		return false
	}
	_, _ = hex.Decode(incusKey[:], []byte(review.scope.HostFingerprint))
	seen := map[[32]byte]bool{}
	for _, pin := range [][32]byte{r.serverKey, r.clientKey, incusKey, review.serverKey, review.clientKey} {
		if pin == ([32]byte{}) || seen[pin] {
			return false
		}
		seen[pin] = true
	}
	return true
}

func (r *originalReader) read(ctx context.Context) (diskallocation.Receipt, bool) {
	var none diskallocation.Receipt
	if r == nil || r.peer.trust == nil || ctx == nil || !localLeaseCurrent(ctx) ||
		!httpRoleTime(r.peer.client.Leaf, time.Now().UTC()) {
		return none, false
	}
	deadline, _ := ctx.Deadline()
	deadline = earlier(deadline, r.peer.client.Leaf.NotAfter)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return none, false
	}
	n := hex.EncodeToString(nonce[:])
	req, e := http.NewRequestWithContext(ctx, "GET", r.url, nil)
	if e != nil {
		return none, false
	}
	req.Header.Set("X-Disk-Proof-Nonce", n)
	req.Header.Set("Cache-Control", "no-store")
	// The per-attempt transport pins the server and requires client
	// certificate selection on this fresh TLS handshake before sending HTTP.
	transport := r.peer.singleTransport(ctx, deadline)
	defer transport.CloseIdleConnections()
	resp, e := transport.RoundTrip(req)
	if e != nil {
		return none, false
	}
	defer resp.Body.Close()
	ct := resp.Header.Values("Content-Type")
	if resp.StatusCode != http.StatusOK || len(ct) != 1 || ct[0] != "application/json" ||
		len(resp.Header.Values("Content-Encoding")) != 0 || resp.ContentLength > 4096 ||
		len(resp.Header.Values("X-Disk-Proof-Nonce")) != 1 || resp.Header.Get("X-Disk-Proof-Nonce") != n ||
		resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || len(resp.TLS.PeerCertificates) == 0 ||
		sha256.Sum256(resp.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != r.serverKey {
		return none, false
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 4097))
	var v diskallocation.Receipt
	if e != nil || len(b) > 4096 || json.Unmarshal(b, &v) != nil {
		return none, false
	}
	canonical, _ := json.Marshal(v)
	if !bytes.Equal(b, append(canonical, '\n')) || v.Host != r.host || v.Reservation != r.key || !custodyUUID(v.Operation) || !custodyUUID(v.StockInstance) || !custodyUUID(v.UUID) || !custodyUUID(v.Generation) || !custodyUUID(v.Controller) || !custodyUUID(v.Pool) || !incusCustodyName(v.Project) || !incusCustodyName(v.Instance) || !incusCustodyName(v.Server) || !diskallocation.Hash(v.ServerSPKI) || v.Version != "6.0.4" || v.Created.IsZero() || !localLeaseCurrent(ctx) {
		return none, false
	}
	return v, true
}
