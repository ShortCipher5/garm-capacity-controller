package incusapi

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// StockTLSWitness is evidence from a single fresh request to a pinned Incus
// daemon. It is not a roster, host attestation or authorization to mutate.
type StockTLSWitness struct {
	identity   PhysicalServerIdentity
	clientSPKI string
}

func (w StockTLSWitness) PhysicalIdentity() PhysicalServerIdentity { return w.identity }
func (w StockTLSWitness) ClientKeyFingerprint() string             { return w.clientSPKI }

// WitnessStockTLS requires the live retained owner and its ledger-verified
// physical identity. The owner must cancel ctx when its lease is withdrawn;
// ownerCurrent must be a nonblocking, concurrency-safe current-owner check.
// This opens only one direct connection and reads only the trusted Incus root.
func (c *Client) WitnessStockTLS(ctx context.Context, durable PhysicalServerIdentity, ownerCurrent func() bool) (StockTLSWitness, error) {
	if c == nil || ctx == nil || ownerCurrent == nil || c.stockCredential == nil ||
		c.observer || c.pin == nil || !durable.Valid() {
		return StockTLSWitness{}, ErrConfiguration
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	current := func() bool { return ctx.Err() == nil && ownerCurrent() && ctx.Err() == nil }
	if !current() {
		return StockTLSWitness{}, ErrUnsupported
	}
	pin := c.pin.observed.Load()
	selected := c.pin.transport.selected.Load()
	if pin == nil || *pin != durable || selected == nil || selected.TLSClientConfig == nil ||
		selected.Proxy != nil || selected.DialTLSContext != nil || selected.DialTLS != nil {
		return StockTLSWitness{}, ErrUnsupported
	}
	cfg := selected.TLSClientConfig.Clone()
	if cfg.InsecureSkipVerify || cfg.RootCAs == nil || cfg.VerifyConnection == nil ||
		cfg.GetClientCertificate != nil || len(cfg.Certificates) != 1 {
		return StockTLSWitness{}, ErrUnsupported
	}
	pair := &cfg.Certificates[0]
	if len(pair.Certificate) == 0 {
		return StockTLSWitness{}, ErrConfiguration
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return StockTLSWitness{}, ErrConfiguration
	}
	selectedSPKI := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if selectedSPKI != c.stockCredential.spki {
		return StockTLSWitness{}, ErrUnsupported
	}
	var used atomic.Bool
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.SessionTicketsDisabled = true
	cfg.ClientSessionCache = nil
	cfg.NextProtos = []string{"http/1.1"}
	cfg.GetClientCertificate = func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if !current() || req.SupportsCertificate(pair) != nil || !used.CompareAndSwap(false, true) {
			return nil, ErrUnsupported
		}
		return pair, nil
	}
	var dialed atomic.Bool
	transport := &http.Transport{
		TLSClientConfig: cfg, DisableKeepAlives: true, DisableCompression: true,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			if !current() || !dialed.CompareAndSwap(false, true) {
				return nil, ErrUnsupported
			}
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dialCtx, network, addr)
		},
	}
	defer transport.CloseIdleConnections()
	probe := *c
	probe.http = &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	identity, err := probe.physicalIdentityBeforeSource(ctx, current)
	if err != nil {
		return StockTLSWitness{}, err
	}
	if identity != durable || !used.Load() || !current() {
		return StockTLSWitness{}, ErrUnsupported
	}
	return StockTLSWitness{identity: identity, clientSPKI: fmt.Sprintf("%x", selectedSPKI)}, nil
}
