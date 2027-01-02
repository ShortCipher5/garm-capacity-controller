// Package managedsource binds read provenance to a verified private supervisor.
// It does not grant capacity or mutation authority.
package managedsource

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const DormantInventoryPath = "/v1/managed/dormant-inventory"
const DormantRecoveryNonceHeader = "X-Capacity-Dormant-Recovery-Nonce"
const DormantGenerationHeader = "X-Capacity-Dormant-Generation"
const SiteAssignmentsPath = "/v1/managed/site-assignments"
const SiteGuardHeader = "X-Capacity-Site-Guard"
const SiteEpochHeader = "X-Capacity-Site-Epoch"
const SiteCollectorHeader = "X-Capacity-Site-Collector"

const SourceHeader = "X-Capacity-Source-ID"
const ControllerHeader = "X-Capacity-Controller-ID"

var ErrSource = errors.New("managed source unavailable or changed")

type Client struct {
	mu                                      sync.Mutex
	base, pin, controller, identity, source string
	revoked                                 bool
	transport                               *http.Transport
}

func New(endpoint, pin, controller string, trust *tls.Config) (*Client, error) {
	return NewWithServerName(endpoint, pin, controller, "", trust)
}

// NewWithServerName retains the required loopback dial and permits only an
// explicitly enrolled literal DNS SAN as an additional TLS identity.
func NewWithServerName(endpoint, pin, controller, serverName string, trust *tls.Config) (*Client, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() || !uuid(controller) || trust == nil || len(trust.Certificates) != 1 || trust.VerifyConnection != nil || trust.VerifyPeerCertificate != nil || trust.GetClientCertificate != nil || (trust.MaxVersion != 0 && trust.MaxVersion < tls.VersionTLS13) {
		return nil, ErrSource
	}
	t, e := securefiles.WithServerKeyPin(trust, pin)
	if e != nil {
		return nil, ErrSource
	}
	t.MinVersion = tls.VersionTLS13
	t.KeyLogWriter = nil
	t.ServerName = u.Hostname()
	if serverName != "" {
		if !literalDNSName(serverName) || (trust.ServerName != "" && trust.ServerName != serverName) {
			return nil, ErrSource
		}
		t.ServerName = serverName
		prior := t.VerifyConnection
		t.VerifyConnection = func(state tls.ConnectionState) error {
			if err := prior(state); err != nil {
				return ErrSource
			}
			for _, san := range state.PeerCertificates[0].DNSNames {
				if strings.EqualFold(san, serverName) {
					return nil
				}
			}
			return ErrSource
		}
	}
	return &Client{base: strings.TrimSuffix(u.String(), "/"), pin: pin, controller: controller, transport: &http.Transport{TLSClientConfig: t, Proxy: nil, DisableKeepAlives: true, ResponseHeaderTimeout: 10 * time.Second}}, nil
}

func literalDNSName(s string) bool {
	if len(s) > 253 || net.ParseIP(s) != nil {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c == '-' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
				return false
			}
		}
	}
	return true
}
func (c *Client) Identity() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revoked {
		return ""
	}
	return c.identity
}
func (c *Client) ControllerID() string  { return c.controller }
func (c *Client) CloseIdleConnections() { c.transport.CloseIdleConnections() }
func (c *Client) RoundTrip(r *http.Request) (*http.Response, error) {
	if r == nil || r.URL == nil || r.Method != http.MethodGet || r.Body != nil || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.Fragment != "" || r.URL.User != nil || r.URL.Scheme+"://"+r.URL.Host != c.base || !readPath(r.URL.Path) {
		return nil, ErrSource
	}
	c.mu.Lock()
	blocked := c.revoked
	c.mu.Unlock()
	if blocked {
		return nil, ErrSource
	}
	q := r.Clone(r.Context())
	q.Header = r.Header.Clone()
	q.Header.Del("Authorization")
	q.Header.Del(SourceHeader)
	q.Header.Del(ControllerHeader)
	res, e := c.transport.RoundTrip(q)
	if e != nil {
		return nil, e
	}
	if res.StatusCode != http.StatusOK {
		return res, nil
	}
	if e = c.verifySource(res); e != nil {
		res.Body.Close()
		return nil, e
	}
	return res, nil
}
func (c *Client) verifySource(res *http.Response) error {
	source := res.Header.Get(SourceHeader)
	controller := res.Header.Get(ControllerHeader)
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, e := hex.DecodeString(source)
	if c.revoked || e != nil || len(raw) != 32 || hex.EncodeToString(raw) != source || len(res.Header.Values(SourceHeader)) != 1 || len(res.Header.Values(ControllerHeader)) != 1 || controller != c.controller || (c.source != "" && c.source != source) {
		c.revoked = true
		return ErrSource
	}
	c.source = source
	digest := sha256.Sum256([]byte("managed-stock-source/v1\x00" + c.base + "\x00" + c.pin + "\x00" + source + "\x00" + controller))
	c.identity = hex.EncodeToString(digest[:])
	return nil
}
func readPath(p string) bool {
	if p == SourcePath || p == SiteAssignmentsPath || p == DormantInventoryPath {
		return true
	}
	if p == "/api/v1/instances" || p == "/api/v1/pools" || p == "/api/v1/jobs" {
		return true
	}
	return strings.HasPrefix(p, "/api/v1/pools/") && uuid(strings.TrimPrefix(p, "/api/v1/pools/"))
}
func uuid(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
