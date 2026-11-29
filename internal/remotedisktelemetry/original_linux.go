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
	"github.com/ShortCipher5/garm-capacity-controller/internal/diskallocation"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"io"
	"net/http"
	"net/url"
	"time"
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
	client    *http.Client
	host, key string
}

func newOriginalReader(origin, pin, host, key string, trust *tls.Config) (*originalReader, bool) {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawFragment != "" || u.String() != origin || !incusCustodyName(host) || !diskallocation.Hash(key) {
		return nil, false
	}
	cfg, e := securefiles.WithServerKeyPin(trust, pin)
	if e != nil {
		return nil, false
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	return &originalReader{origin + diskallocation.Path, &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, host, key}, true
}
func (r *originalReader) read(ctx context.Context) (diskallocation.Receipt, bool) {
	var none diskallocation.Receipt
	if r == nil || !localLeaseCurrent(ctx) {
		return none, false
	}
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
	resp, e := r.client.Do(req)
	if e != nil {
		return none, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" || len(resp.Header.Values("X-Disk-Proof-Nonce")) != 1 || resp.Header.Get("X-Disk-Proof-Nonce") != n {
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
