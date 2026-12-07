//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const tier2ZFSWitnessPath = "/internal/v1/tier2/storage-witness"
const tier2ZFSWitnessMaxBytes = 32 << 10

// tier2ZFSWitnessConfig configures an authoritative read-only storage witness
// ONLY on sites where a separately reviewed active-only no-load kernel/provider
// source is supported. Stock OpenZFS sites omit this and stay on passive/manual
// reporting without inferring physical identity from names.
type tier2ZFSWitnessConfig struct {
	Endpoint        string               `json:"endpoint"`
	ServerName      string               `json:"server_name"`
	ServerKeySHA256 string               `json:"server_key_sha256"`
	TLS             securefiles.TLSFiles `json:"tls"`
	PublicKeyFile   string               `json:"public_key_file"`
	PublicKeySHA256 string               `json:"public_key_sha256"`
	ExpiresAt       time.Time            `json:"expires_at"`
}

func newTier2ZFSWitness(entry incusSetupEntry) (*incussetup.Tier2StorageWitness, incussetup.Tier2StorageIntent, error) {
	if entry.ZFSWitness == nil {
		return nil, incussetup.Tier2StorageIntent{}, nil
	}
	w := *entry.ZFSWitness
	if entry.StoragePreflightDriver != "zfs" || entry.CleanBaseline != nil ||
		entry.ZFSProbeReceiptFile != "" || entry.ZFSProbeReceiptSHA256 != "" ||
		entry.BridgeEvidence != nil || entry.BridgeApplyConfigFile != "" {
		return nil, incussetup.Tier2StorageIntent{}, adminview.ErrConfiguration
	}
	intent := incussetup.Tier2StorageIntent{Driver: "zfs"}
	if entry.StorageIntent != nil {
		intent = *entry.StorageIntent
		if intent.Driver != "zfs" || !intent.Valid() {
			return nil, incussetup.Tier2StorageIntent{}, adminview.ErrConfiguration
		}
	}
	u, err := url.Parse(w.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, incussetup.Tier2StorageIntent{}, adminview.ErrConfiguration
	}
	host, port, err := net.SplitHostPort(u.Host)
	ip, ipErr := netip.ParseAddr(host)
	if err != nil || ipErr != nil || !ip.IsLoopback() || ip.Zone() != "" || port == "" ||
		!incusMonitorTLSName.MatchString(w.ServerName) ||
		!observerDashboardTLSPeerPin(w.ServerKeySHA256) || !observerDashboardTLSPeerPin(w.PublicKeySHA256) ||
		w.ExpiresAt.IsZero() || len(w.PublicKeyFile) > 4096 || !filepath.IsAbs(w.PublicKeyFile) ||
		filepath.Clean(w.PublicKeyFile) != w.PublicKeyFile {
		return nil, incussetup.Tier2StorageIntent{}, adminview.ErrConfiguration
	}
	rawKey, err := securefiles.Read(w.PublicKeyFile, ed25519.PublicKeySize)
	if err != nil || len(rawKey) != ed25519.PublicKeySize {
		return nil, incussetup.Tier2StorageIntent{}, adminview.ErrConfiguration
	}
	keySum := sha256.Sum256(rawKey)
	if hex.EncodeToString(keySum[:]) != w.PublicKeySHA256 || bytes.Equal(rawKey, make([]byte, ed25519.PublicKeySize)) {
		return nil, incussetup.Tier2StorageIntent{}, adminview.ErrConfiguration
	}
	baseTLS, err := securefiles.LoadTLS(w.TLS)
	if err != nil || baseTLS.RootCAs == nil || len(baseTLS.Certificates) != 1 {
		return nil, incussetup.Tier2StorageIntent{}, adminview.ErrConfiguration
	}
	pinnedTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ServerName:   w.ServerName,
		RootCAs:      baseTLS.RootCAs.Clone(),
		Certificates: []tls.Certificate{baseTLS.Certificates[0]},
		NextProtos:   []string{"http/1.1"},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || state.DidResume {
				return incussetup.ErrTier2StorageObservation
			}
			sum := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if hex.EncodeToString(sum[:]) != w.ServerKeySHA256 {
				return incussetup.ErrTier2StorageObservation
			}
			return nil
		},
	}
	targetAddr := u.Host
	endpoint := "https://" + targetAddr + tier2ZFSWitnessPath
	witness := &incussetup.Tier2StorageWitness{
		PublicKey: ed25519.PublicKey(bytes.Clone(rawKey)),
		ExpiresAt: w.ExpiresAt,
		Observe: func(ctx context.Context, ch incussetup.Tier2StorageChallenge) ([]byte, error) {
			if ctx == nil || ctx.Err() != nil {
				return nil, incussetup.ErrTier2StorageObservation
			}
			payload, err := json.Marshal(ch)
			if err != nil {
				return nil, incussetup.ErrTier2StorageObservation
			}
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			dialer := &net.Dialer{Timeout: 4 * time.Second}
			transport := &http.Transport{
				TLSClientConfig:        pinnedTLS,
				Protocols:              protocols,
				DisableCompression:     true,
				DisableKeepAlives:      true,
				MaxResponseHeaderBytes: 4096,
				DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
					if network != "tcp" || addr != targetAddr || dctx.Err() != nil {
						return nil, incussetup.ErrTier2StorageObservation
					}
					return dialer.DialContext(dctx, network, addr)
				},
			}
			defer transport.CloseIdleConnections()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
			if err != nil {
				return nil, incussetup.ErrTier2StorageObservation
			}
			req.Header.Set("Content-Type", "application/json")
			req.Close = true
			resp, err := transport.RoundTrip(req)
			if err != nil {
				return nil, incussetup.ErrTier2StorageObservation
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
				return nil, incussetup.ErrTier2StorageObservation
			}
			raw, err := io.ReadAll(io.LimitReader(resp.Body, tier2ZFSWitnessMaxBytes+1))
			if err != nil || len(raw) == 0 || len(raw) > tier2ZFSWitnessMaxBytes {
				return nil, incussetup.ErrTier2StorageObservation
			}
			return raw, nil
		},
	}
	return witness, intent, nil
}
