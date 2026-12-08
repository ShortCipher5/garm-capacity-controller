package writeranchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const route = "/v1/writer-checkpoint"
const challengeHeader = "X-Garm-Writer-Checkpoint-Challenge"
const maxReply = 2048

type response struct {
	Protocol  string  `json:"protocol"`
	Binding   Binding `json:"binding"`
	Challenge string  `json:"challenge"`
	Head      Head    `json:"head"`
}

type ClientConfig struct {
	Endpoint            string  `json:"endpoint"`
	Binding             Binding `json:"binding"`
	CustodianSPKISHA256 string  `json:"custodian_spki_sha256"`
	ExpectedEpoch       uint64  `json:"expected_epoch"`
}

// Client authenticates one independently reviewed endpoint and scope. Neither
// network responses nor a restored writer journal may select a newer epoch.
type Client struct {
	conf      ClientConfig
	clientKey string
	http      *http.Client
}

// CheckpointKey identifies the public key of one static TLS role.
func CheckpointKey(leaf *x509.Certificate) string {
	if leaf == nil || len(leaf.RawSubjectPublicKeyInfo) == 0 {
		return ""
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func verifiedLeaf(s *tls.ConnectionState) *x509.Certificate {
	if s == nil || s.Version != tls.VersionTLS13 || len(s.PeerCertificates) == 0 || s.PeerCertificates[0] == nil || len(s.VerifiedChains) == 0 || len(s.VerifiedChains[0]) == 0 || s.VerifiedChains[0][0] == nil || !s.PeerCertificates[0].Equal(s.VerifiedChains[0][0]) {
		return nil
	}
	return s.PeerCertificates[0]
}

func keyEqual(want, actual string) bool {
	return subtle.ConstantTimeCompare([]byte(want), []byte(actual)) == 1
}

// No callbacks may select an alternate identity. No tickets/resumption: each
// socket authenticates both reviewed roles against a separately loaded CA.
func freezeTLS(in *tls.Config) (*tls.Config, string, error) {
	if in == nil || in.InsecureSkipVerify || in.RootCAs == nil || len(in.Certificates) != 1 ||
		in.VerifyConnection != nil || in.VerifyPeerCertificate != nil || in.GetCertificate != nil ||
		in.GetClientCertificate != nil || in.GetConfigForClient != nil || len(in.NameToCertificate) != 0 || in.KeyLogWriter != nil ||
		in.Time != nil || in.Rand != nil || in.ServerName != "" {
		return nil, "", ErrUnavailable
	}
	cert := in.Certificates[0]
	if len(cert.Certificate) == 0 || len(cert.Certificate) > 8 || cert.PrivateKey == nil {
		return nil, "", ErrUnavailable
	}
	chain := make([][]byte, len(cert.Certificate))
	for i, der := range cert.Certificate {
		if len(der) == 0 || len(der) > 32768 {
			return nil, "", ErrUnavailable
		}
		chain[i] = bytes.Clone(der)
	}
	leaf, e := x509.ParseCertificate(chain[0])
	if e != nil {
		return nil, "", ErrUnavailable
	}
	cert.Certificate = chain
	cert.Leaf = leaf
	cert.OCSPStaple = nil
	cert.SignedCertificateTimestamps = nil
	cert.SupportedSignatureAlgorithms = append([]tls.SignatureScheme(nil), cert.SupportedSignatureAlgorithms...)
	fixed := &tls.Config{RootCAs: in.RootCAs.Clone(), Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, SessionTicketsDisabled: true}
	return fixed, CheckpointKey(leaf), nil
}

var overlayIPv4 = netip.MustParsePrefix("100.64.0.0/10")

func literalHostPort(value string) bool {
	host, pr, e := net.SplitHostPort(value)
	if e != nil {
		return false
	}
	ip, e := netip.ParseAddr(host)
	if e != nil || ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() || !(ip.IsLoopback() || ip.IsPrivate() || overlayIPv4.Contains(ip)) {
		return false
	}
	port, e := strconv.Atoi(pr)
	return e == nil && port > 0 && port <= 65535 && value == net.JoinHostPort(ip.String(), strconv.Itoa(port))
}

func NewClient(conf ClientConfig, trust *tls.Config) (*Client, error) {
	if conf.ExpectedEpoch == 0 || conf.ExpectedEpoch > maxEpoch {
		return nil, ErrUnavailable
	}
	return newPinnedClient(conf, trust)
}

func newPinnedClient(conf ClientConfig, trust *tls.Config) (*Client, error) {
	u, e := url.Parse(conf.Endpoint)
	if e != nil || u.Scheme != "https" || !literalHostPort(u.Host) || conf.Endpoint != "https://"+u.Host ||
		!conf.Binding.valid() || !digest(conf.CustodianSPKISHA256) {
		return nil, ErrUnavailable
	}
	fixed, clientKey, e := freezeTLS(trust)
	if e != nil || keyEqual(conf.CustodianSPKISHA256, clientKey) {
		return nil, ErrUnavailable
	}
	pinned, e := securefiles.WithServerKeyPin(fixed, conf.CustodianSPKISHA256)
	if e != nil {
		return nil, ErrUnavailable
	}
	tr := &http.Transport{TLSClientConfig: pinned, DisableKeepAlives: true, DisableCompression: true, DialContext: (&net.Dialer{Timeout: operationBudget}).DialContext,
		TLSHandshakeTimeout: operationBudget, ResponseHeaderTimeout: operationBudget, MaxResponseHeaderBytes: 4096}
	return &Client{conf: conf, clientKey: clientKey, http: &http.Client{Transport: tr, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// SeparateRoleKeys rejects reusing either custodian transport role as a
// local GARM, controller, source-inspector or settings proxy role.
func (c *Client) SeparateRoleKeys(local ...*x509.Certificate) bool {
	if c == nil {
		return false
	}
	for _, leaf := range local {
		d := CheckpointKey(leaf)
		if !digest(d) || keyEqual(d, c.clientKey) || keyEqual(d, c.conf.CustodianSPKISHA256) {
			return false
		}
	}
	return true
}

// Verify obtains an exact, one-shot challenge-bound fresh read of the
// configured independent head. This does not hold a lease across subsequent
// activity. The original local journal is checked separately by its owner.
func (c *Client) Verify(ctx context.Context, lineage, checkpoint string) error {
	if c == nil || c.http == nil || !digest(checkpoint) || lineage != c.conf.Binding.Lineage {
		return ErrConflict
	}
	ctx, cancel, alive := cut(ctx)
	defer cancel()
	if !alive() {
		return ErrUnavailable
	}
	var nonce [32]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return ErrUnavailable
	}
	challenge := hex.EncodeToString(nonce[:])
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, c.conf.Endpoint+route, nil)
	if e != nil {
		return ErrUnavailable
	}
	req.Header.Set(challengeHeader, challenge)
	req.Header.Set("Accept", "application/json")
	if !alive() {
		return ErrUnavailable
	}
	res, e := c.http.Do(req)
	if e != nil {
		return ErrUnavailable
	}
	defer res.Body.Close()
	if !alive() || !keyEqual(c.conf.CustodianSPKISHA256, CheckpointKey(verifiedLeaf(res.TLS))) {
		return ErrUnavailable
	}
	if res.StatusCode == http.StatusConflict {
		return ErrHeld
	}
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" || res.ContentLength > maxReply {
		return ErrUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, maxReply+1))
	var got response
	if e != nil || len(raw) > maxReply || json.Unmarshal(raw, &got) != nil {
		return ErrUnavailable
	}
	canonical, e := json.Marshal(got)
	if e != nil || !bytes.Equal(canonical, raw) || got.Protocol != Protocol || got.Binding != c.conf.Binding ||
		got.Challenge != challenge || !got.Head.valid() || got.Head.Epoch != c.conf.ExpectedEpoch || got.Head.CheckpointSHA256 != checkpoint {
		return ErrConflict
	}
	if !alive() {
		return ErrUnavailable
	}
	return nil
}

// NewReaderServer exposes exactly one authenticated read and requires a store
// opened in SQLite read-only/query-only mode. There are no remote advances.
func NewReaderServer(address string, s *Store, trust *tls.Config, readerKey string) (*http.Server, error) {
	if !literalHostPort(address) || s == nil || s.writable || !digest(readerKey) {
		return nil, ErrUnavailable
	}
	fixed, serverKey, e := freezeTLS(trust)
	if e != nil || keyEqual(readerKey, serverKey) {
		return nil, ErrUnavailable
	}
	fixed.ClientAuth = tls.RequireAndVerifyClientCert
	fixed.ClientCAs = fixed.RootCAs
	fixed.VerifyConnection = func(st tls.ConnectionState) error {
		if !keyEqual(readerKey, CheckpointKey(verifiedLeaf(&st))) {
			return ErrUnavailable
		}
		return nil
	}
	server := &http.Server{Addr: address, TLSConfig: fixed, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: operationBudget,
		WriteTimeout: operationBudget + time.Second, IdleTimeout: 3 * time.Second, MaxHeaderBytes: 4096}
	server.SetKeepAlivesEnabled(false)
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		challenges := r.Header.Values(challengeHeader)
		if r.Method != http.MethodGet || r.URL.Path != route || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.IsAbs() ||
			r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(challenges) != 1 || !digest(challenges[0]) ||
			!keyEqual(readerKey, CheckpointKey(verifiedLeaf(r.TLS))) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ctx, cancel, alive := cut(r.Context())
		defer cancel()
		head, e := s.Published(ctx)
		if e == ErrHeld {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if e != nil || !alive() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		payload, e := json.Marshal(response{Protocol: Protocol, Binding: s.binding, Challenge: challenges[0], Head: head})
		if e != nil || !alive() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	})
	return server, nil
}

const operationBudget = budget
