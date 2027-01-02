//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/netip"
	"reflect"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

// Compared with the native plan before the independent review signs the
// physical readback, and again before enrolled activation. No private key
// or HTTP request is involved.
type metadataCallbackObservation struct {
	LeafDER_SHA256, IssuerDER_SHA256, LeafSPKI_SHA256, IssuerSPKI_SHA256 string
}

func metadataCallbackExpected(p admission.DIRRenewalPlan, cfg postTerminalIngressConfig) (*metadataCallbackObservation, error) {
	successor, e := p.MetadataCallbackSuccessor()
	if e != nil {
		return nil, ErrBoundary
	}
	if successor == nil {
		return nil, nil
	}
	pin := successor.Pin
	if cfg.PrivateCertificate != successor.LeafPath || cfg.PrivateCA != successor.IssuerPath || cfg.PrivateCAFingerprint != pin.InstalledCA {
		return nil, ErrBoundary
	}
	return &metadataCallbackObservation{LeafDER_SHA256: pin.Installed, IssuerDER_SHA256: pin.InstalledCA,
		LeafSPKI_SHA256: pin.LeafKey, IssuerSPKI_SHA256: pin.InstalledCAKey}, nil
}

func readMetadataCallbackCert(path string) (*x509.Certificate, error) {
	raw, e := postTerminalPublicRead(path, 64<<10)
	block, rest := pem.Decode(raw)
	if e != nil || block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
		!bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) ||
		bytes.Count(raw, []byte("-----BEGIN ")) != 1 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrBoundary
	}
	return x509.ParseCertificate(block.Bytes)
}

func observeMetadataCallback(ctx context.Context, p admission.DIRRenewalPlan, cfg postTerminalIngressConfig, now time.Time) (*metadataCallbackObservation, error) {
	expected, e := metadataCallbackExpected(p, cfg)
	if e != nil || expected == nil {
		return expected, e
	}
	endpoint, e := netip.ParseAddrPort(cfg.PrivateListen)
	if e != nil || !endpoint.Addr().Is4() || !endpoint.Addr().IsPrivate() || endpoint.String() != cfg.PrivateListen ||
		endpoint.Port() == 0 || p.PostTerminalValidThrough == nil || !p.PostTerminalValidThrough.After(now) {
		return nil, ErrBoundary
	}
	read := func() (*x509.Certificate, *x509.Certificate, bool) {
		leaf, le := readMetadataCallbackCert(cfg.PrivateCertificate)
		root, re := readMetadataCallbackCert(cfg.PrivateCA)
		if le != nil || re != nil || leaf.IsCA || !root.IsCA || root.CheckSignatureFrom(root) != nil ||
			hashBytes(leaf.Raw) != expected.LeafDER_SHA256 || hashBytes(root.Raw) != expected.IssuerDER_SHA256 ||
			hashBytes(leaf.RawSubjectPublicKeyInfo) != expected.LeafSPKI_SHA256 || hashBytes(root.RawSubjectPublicKeyInfo) != expected.IssuerSPKI_SHA256 ||
			!leaf.NotAfter.After(*p.PostTerminalValidThrough) || !root.NotAfter.After(*p.PostTerminalValidThrough) {
			return nil, nil, false
		}
		roots := x509.NewCertPool()
		roots.AddCert(root)
		for _, at := range []time.Time{now, *p.PostTerminalValidThrough} {
			chains, e := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: endpoint.Addr().String(), CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			if e != nil || len(chains) != 1 || len(chains[0]) != 2 || !chains[0][1].Equal(root) {
				return nil, nil, false
			}
		}
		return leaf, root, true
	}
	leaf, root, ok := read()
	if !ok {
		return nil, ErrBoundary
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	dial := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: endpoint.Addr().String(),
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 || len(state.VerifiedChains) != 1 || len(state.VerifiedChains[0]) != 2 ||
				!state.PeerCertificates[0].Equal(leaf) || !state.VerifiedChains[0][1].Equal(root) {
				return ErrBoundary
			}
			return nil
		},
	}}
	conn, e := dial.DialContext(ctx, "tcp4", endpoint.String())
	if e != nil {
		return nil, ErrBoundary
	}
	conn.Close() // No HTTP request or state change.
	if l, r, ok := read(); !ok || !l.Equal(leaf) || !r.Equal(root) {
		return nil, ErrBoundary
	}
	return expected, nil
}

func validPhysicalMetadataCallback(observation *metadataCallbackObservation, p admission.DIRRenewalPlan, config []byte) bool {
	var cfg postTerminalIngressConfig
	// Configuration has already passed postTerminalIngressLease and its
	// strict pinned old/current transition. Only inspect this exact copy.
	if gatewayrpc.Decode(bytes.NewReader(config), &cfg) != nil {
		return false
	}
	expected, e := metadataCallbackExpected(p, cfg)
	return e == nil && reflect.DeepEqual(observation, expected)
}
