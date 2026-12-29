package dircustody

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

const bodyLimit = 16384

func exactTLS(conf *tls.Config) (*tls.Config, string) {
	if conf == nil || conf.InsecureSkipVerify || conf.RootCAs == nil || len(conf.Certificates) != 1 || len(conf.Certificates[0].Certificate) == 0 {
		return nil, ""
	}
	cert, err := x509.ParseCertificate(conf.Certificates[0].Certificate[0])
	if err != nil {
		return nil, ""
	}
	return &tls.Config{Certificates: conf.Certificates, RootCAs: conf.RootCAs.Clone(), MinVersion: tls.VersionTLS13,
		SessionTicketsDisabled: true, MaxVersion: tls.VersionTLS13}, writeranchor.CheckpointKey(cert)
}

func addressOK(address string) bool {
	host, port, err := net.SplitHostPort(address)
	n, portErr := strconv.ParseUint(port, 10, 16)
	ip := net.ParseIP(host)
	return err == nil && portErr == nil && n > 0 && ip != nil && ip.IsLoopback() && strconv.FormatUint(n, 10) == port
}

// CommissionedAddressOK accepts legacy loopback routes by default. A private
// route must be explicitly commissioned as this exact canonical IPv4 RFC1918
// address and port. The opt-in is not valid for loopback, DNS, mapped IPv6,
// wildcards, public addresses or alternate address spellings.
func CommissionedAddressOK(address, commissioned string) bool {
	if commissioned == "" {
		return addressOK(address)
	}
	if address != commissioned {
		return false
	}
	ap, err := netip.ParseAddrPort(address)
	return err == nil && ap.IsValid() && ap.Port() != 0 && ap.Addr().Is4() &&
		ap.Addr().IsPrivate() && ap.String() == address
}

// CommissionedEndpointOK validates a direct HTTPS endpoint without userinfo,
// path, query or fragment. The commissioned address is not a URL.
func CommissionedEndpointOK(endpoint, commissioned string) bool {
	dest, err := url.Parse(endpoint)
	return err == nil && dest.Scheme == "https" &&
		endpoint == "https://"+dest.Host && CommissionedAddressOK(dest.Host, commissioned)
}

func verifiedKey(s *tls.ConnectionState) string {
	if s == nil || s.Version != tls.VersionTLS13 || len(s.PeerCertificates) == 0 || len(s.VerifiedChains) == 0 ||
		len(s.VerifiedChains[0]) == 0 || !s.VerifiedChains[0][0].Equal(s.PeerCertificates[0]) {
		return ""
	}
	return writeranchor.CheckpointKey(s.PeerCertificates[0])
}

func exactJSON(r io.Reader, target any) bool {
	raw, err := io.ReadAll(io.LimitReader(r, bodyLimit+1))
	return err == nil && len(raw) <= bodyLimit && json.Unmarshal(raw, target) == nil && bytes.Equal(raw, canonical(target))
}

func NewServer(address string, conf *tls.Config, c *Custodian, owner, reader string, leaseOnly ...string) (*http.Server, error) {
	return NewInventoryAwareServer(address, conf, c, owner, reader, "", leaseOnly...)
}
func NewInventoryAwareServer(address string, conf *tls.Config, c *Custodian, owner, reader, inventory string, leaseOnly ...string) (*http.Server, error) {
	return NewCommissionedInventoryAwareServer(address, "", conf, c, owner, reader, inventory, leaseOnly...)
}

// NewCommissionedInventoryAwareServer is the explicit private-route entry
// point. All existing role pinning and mTLS restrictions apply unchanged.
func NewCommissionedInventoryAwareServer(address, commissioned string, conf *tls.Config, c *Custodian, owner, reader, inventory string, leaseOnly ...string) (*http.Server, error) {
	pinned, own := exactTLS(conf)
	if inventory != "" && (!validHash(inventory) || inventory == own || inventory == owner || inventory == reader) {
		return nil, ErrHeld
	}
	if !CommissionedAddressOK(address, commissioned) || pinned == nil || c == nil || !validHash(owner) || !validHash(reader) || own == owner || own == reader || owner == reader {
		return nil, ErrHeld
	}
	if commissioned != "" {
		ap, _ := netip.ParseAddrPort(commissioned)
		leaf, err := x509.ParseCertificate(pinned.Certificates[0].Certificate[0])
		if err != nil || leaf.VerifyHostname(ap.Addr().String()) != nil {
			return nil, ErrHeld
		}
	}
	lease := ""
	if len(leaseOnly) > 1 {
		return nil, ErrHeld
	}
	if len(leaseOnly) == 1 {
		lease = leaseOnly[0]
		if lease != "" && (!validHash(lease) || lease == own || lease == owner || lease == reader || lease == inventory) {
			return nil, ErrHeld
		}
	}
	pinned.ClientCAs, pinned.ClientAuth = pinned.RootCAs, tls.RequireAndVerifyClientCert
	pinned.VerifyConnection = func(state tls.ConnectionState) error {
		if key := verifiedKey(&state); key == owner || key == reader || inventory != "" && key == inventory || lease != "" && key == lease {
			return nil
		}
		return ErrHeld
	}
	s := &http.Server{Addr: address, TLSConfig: pinned, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 4 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 4096}
	s.SetKeepAlivesEnabled(false)
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost || r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
			r.ContentLength <= 0 || r.ContentLength > bodyLimit || len(r.TransferEncoding) != 0 || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 9*time.Second)
		defer cancel()
		key := verifiedKey(r.TLS)
		if inventory != "" && key == inventory && r.URL.Path != "/v1/status" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var response any
		var err error
		switch r.URL.Path {
		case "/v1/lease":
			var req LeaseRequest
			if (key == owner || lease != "" && key == lease) && exactJSON(r.Body, &req) {
				response, err = c.lease(ctx, req)
			}
		case "/v1/retire":
			var req RetireRequest
			if key == owner && exactJSON(r.Body, &req) {
				response, err = struct{}{}, c.retire(ctx, req)
			}
		case "/v1/retirement-state":
			var req RetirementStateRequest
			if key == owner && exactJSON(r.Body, &req) {
				response, err = c.retirementState(ctx, req)
			}
		case "/v1/status":
			var req struct{}
			if (key == reader || inventory != "" && key == inventory) && exactJSON(r.Body, &req) {
				response, err = c.Status(ctx)
			}
		case "/v1/receipt", "/v1/recover", "/v1/checkpoint":
			var req RetainedReceiptRequest
			if key == reader && exactJSON(r.Body, &req) {
				switch r.URL.Path {
				case "/v1/receipt":
					response, err = c.receipt(ctx, req)
				case "/v1/checkpoint":
					response, err = c.checkpoint(ctx, req)
				case "/v1/recover":
					response, err = struct{}{}, c.recover(ctx, req)
				}
			}
		}
		if response == nil || err != nil || ctx.Err() != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(canonical(response))
	})
	return s, nil
}

type Client struct {
	endpoint string
	http     *http.Client
}

func NewClient(endpoint, serverKey string, conf *tls.Config) (*Client, error) {
	return NewCommissionedClient(endpoint, "", serverKey, conf)
}

// NewCommissionedClient connects to a single explicitly commissioned literal
// address using exact server SPKI, CA/hostname verification and TLS 1.3.
func NewCommissionedClient(endpoint, commissioned, serverKey string, conf *tls.Config) (*Client, error) {
	pinned, own := exactTLS(conf)
	if !CommissionedEndpointOK(endpoint, commissioned) ||
		pinned == nil || !validHash(serverKey) || serverKey == own {
		return nil, ErrHeld
	}
	pinned.VerifyConnection = func(state tls.ConnectionState) error {
		if verifiedKey(&state) != serverKey {
			return ErrHeld
		}
		return nil
	}
	transport := &http.Transport{TLSClientConfig: pinned, DisableKeepAlives: true, TLSHandshakeTimeout: 2 * time.Second}
	return &Client{endpoint: endpoint, http: &http.Client{Transport: transport, Timeout: 12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *Client) post(ctx context.Context, route string, request, response any) error {
	if c == nil || c.http == nil || ctx == nil || ctx.Err() != nil {
		return ErrHeld
	}
	raw := canonical(request)
	if len(raw) == 0 || len(raw) > bodyLimit {
		return ErrHeld
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+route, bytes.NewReader(raw))
	if err != nil {
		return ErrHeld
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return ErrHeld
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" ||
		!exactJSON(resp.Body, response) || ctx.Err() != nil {
		return ErrHeld
	}
	return nil
}

func (c *Client) Lease(ctx context.Context, req LeaseRequest) (LeaseReply, error) {
	var out LeaseReply
	err := c.post(ctx, "/v1/lease", req, &out)
	return out, err
}

func (c *Client) Retire(ctx context.Context, req RetireRequest) error {
	return c.post(ctx, "/v1/retire", req, &struct{}{})
}

// RetirementState requests the exact independently retained phase. Only a
// ready or classified busy response permits submitting a retirement request.
func (c *Client) RetirementState(ctx context.Context, req RetirementStateRequest) (RetirementState, error) {
	var out retirementStateReply
	if err := c.post(ctx, "/v1/retirement-state", req, &out); err != nil {
		return "", err
	}
	switch out.State {
	case RetirementReady, RetirementBusy, RetirementPending, RetirementDone:
		return out.State, nil
	default:
		return "", ErrHeld
	}
}

func (c *Client) Receipt(ctx context.Context, req RetainedReceiptRequest) (nativeidentity.DirStorageRetirementEnvelope, error) {
	var out nativeidentity.DirStorageRetirementEnvelope
	err := c.post(ctx, "/v1/receipt", req, &out)
	return out, err
}

func (c *Client) Recover(ctx context.Context, req RetainedReceiptRequest) error {
	return c.post(ctx, "/v1/recover", req, &struct{}{})
}

// Checkpoint independently asks the custodian to verify its retained anchor.
// Neither the caller nor a retirement envelope supplies the returned head.
func (c *Client) Checkpoint(ctx context.Context, req RetainedReceiptRequest) (writeranchor.Head, error) {
	var result writeranchor.Head
	if err := c.post(ctx, "/v1/checkpoint", req, &result); err != nil || result.Epoch == 0 || !validHash(result.CheckpointSHA256) {
		return writeranchor.Head{}, ErrHeld
	}
	return result, nil
}

// Status reads the custodian's durable lifecycle state and any hold diagnostics.
func (c *Client) Status(ctx context.Context) (StatusReport, error) {
	var result StatusReport
	if err := c.post(ctx, "/v1/status", struct{}{}, &result); err != nil {
		return StatusReport{}, ErrHeld
	}
	return result, nil
}
