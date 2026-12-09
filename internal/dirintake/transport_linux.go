//go:build linux

package dirintake

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

const (
	RouteCloseAndSettle = "/v1/intake/close-and-settle"
	RouteVerifyClosed   = "/v1/intake/verify-closed"
)

type AuthorityRequest struct {
	Target                admission.GuardedDirDrainTarget `json:"target"`
	LocalSettlementSHA256 string                          `json:"local_settlement_sha256,omitempty"`
	Challenge             string                          `json:"challenge"`
}

// AuthorityBackend is implemented by a separately commissioned intake-closure
// authority service.
type AuthorityBackend interface {
	CloseAndSettle(ctx context.Context, req AuthorityRequest) (DirIntakeFenceEnvelope, error)
	VerifyClosed(ctx context.Context, req AuthorityRequest) (DirIntakeFenceEnvelope, error)
}

func exactTLS(conf *tls.Config) (*tls.Config, string) {
	if conf == nil || conf.InsecureSkipVerify || conf.RootCAs == nil || len(conf.Certificates) != 1 || len(conf.Certificates[0].Certificate) == 0 {
		return nil, ""
	}
	cert, err := x509.ParseCertificate(conf.Certificates[0].Certificate[0])
	if err != nil {
		return nil, ""
	}
	return &tls.Config{
		Certificates:           append([]tls.Certificate(nil), conf.Certificates...),
		RootCAs:                conf.RootCAs.Clone(),
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}, writeranchor.CheckpointKey(cert)
}

func verifiedPeerKey(state *tls.ConnectionState) string {
	if state == nil || state.Version != tls.VersionTLS13 || len(state.PeerCertificates) == 0 ||
		len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 ||
		!state.VerifiedChains[0][0].Equal(state.PeerCertificates[0]) {
		return ""
	}
	return writeranchor.CheckpointKey(state.PeerCertificates[0])
}

func validAuthorityAddr(address string) bool {
	host, port, err := net.SplitHostPort(address)
	n, pErr := strconv.ParseUint(port, 10, 16)
	ip := net.ParseIP(host)
	return err == nil && pErr == nil && n > 0 && ip != nil && (ip.IsLoopback() || ip.IsPrivate()) && strconv.FormatUint(n, 10) == port
}

// NewAuthorityServer exposes the commissioned runner intake-closure authority
// over mTLS 1.3 with distinct pinned owner (close-and-settle + verify) and
// writer/reader (verify-only) client SPKI identities.
func NewAuthorityServer(address string, conf *tls.Config, backend AuthorityBackend, ownerSPKI, readerSPKI string) (*http.Server, error) {
	pinned, own := exactTLS(conf)
	if !validAuthorityAddr(address) || pinned == nil || backend == nil ||
		!validHex32(ownerSPKI) || !validHex32(readerSPKI) ||
		own == ownerSPKI || own == readerSPKI || ownerSPKI == readerSPKI {
		return nil, ErrIntakeAuthorityUnavailable
	}
	pinned.ClientCAs = pinned.RootCAs
	pinned.ClientAuth = tls.RequireAndVerifyClientCert
	pinned.VerifyConnection = func(state tls.ConnectionState) error {
		key := verifiedPeerKey(&state)
		if key == ownerSPKI || key == readerSPKI {
			return nil
		}
		return ErrIntakeAuthorityUnavailable
	}
	srv := &http.Server{
		Addr:              address,
		TLSConfig:         pinned,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       2 * time.Second,
		MaxHeaderBytes:    4096,
	}
	srv.SetKeepAlivesEnabled(false)
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.RawPath != "" ||
			r.Header.Get("Content-Type") != "application/json" || r.ContentLength <= 0 || r.ContentLength > maxFenceBodyBytes {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxFenceBodyBytes+1))
		if err != nil || len(raw) > maxFenceBodyBytes {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req AuthorityRequest
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || !validDrainTarget(req.Target) || !validHex32(req.Challenge) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		peer := verifiedPeerKey(r.TLS)
		var resp DirIntakeFenceEnvelope
		switch r.URL.Path {
		case RouteCloseAndSettle:
			if peer != ownerSPKI {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			resp, err = backend.CloseAndSettle(r.Context(), req)
		case RouteVerifyClosed:
			if peer != ownerSPKI && peer != readerSPKI {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			resp, err = backend.VerifyClosed(r.Context(), req)
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err != nil || r.Context().Err() != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		out, err := json.Marshal(resp)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	})
	return srv, nil
}

// AuthorityClient is a pinned mTLS 1.3 client for an independently
// commissioned intake-closure authority.
type AuthorityClient struct {
	endpoint string
	pubKey   ed25519.PublicKey
	http     *http.Client
}

func NewAuthorityClient(endpoint, serverSPKI string, trust *tls.Config, pubKey ed25519.PublicKey) (*AuthorityClient, error) {
	u, err := url.Parse(endpoint)
	pinned, own := exactTLS(trust)
	if err != nil || u.Scheme != "https" || u.String() != "https://"+u.Host || !validAuthorityAddr(u.Host) ||
		pinned == nil || !validHex32(serverSPKI) || serverSPKI == own || len(pubKey) != ed25519.PublicKeySize {
		return nil, ErrIntakeAuthorityUnavailable
	}
	pinned.VerifyConnection = func(state tls.ConnectionState) error {
		if verifiedPeerKey(&state) != serverSPKI {
			return ErrIntakeAuthorityUnavailable
		}
		return nil
	}
	transport := &http.Transport{
		TLSClientConfig:     pinned,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 2 * time.Second,
	}
	return &AuthorityClient{
		endpoint: u.String(),
		pubKey:   append(ed25519.PublicKey(nil), pubKey...),
		http: &http.Client{
			Transport: transport,
			Timeout:   10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *AuthorityClient) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *AuthorityClient) call(ctx context.Context, route string, target admission.GuardedDirDrainTarget, localSettlementSHA string) (VerifiedFence, error) {
	if c == nil || c.http == nil || ctx == nil || ctx.Err() != nil {
		return VerifiedFence{}, ErrIntakeAuthorityUnavailable
	}
	challenge, err := randomChallenge()
	if err != nil {
		return VerifiedFence{}, err
	}
	reqBody, err := json.Marshal(AuthorityRequest{
		Target:                target,
		LocalSettlementSHA256: localSettlementSHA,
		Challenge:             challenge,
	})
	if err != nil || len(reqBody) > maxFenceBodyBytes {
		return VerifiedFence{}, ErrIntakeAuthorityUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+route, bytes.NewReader(reqBody))
	if err != nil {
		return VerifiedFence{}, ErrIntakeAuthorityUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return VerifiedFence{}, ErrIntakeAuthorityUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
		return VerifiedFence{}, ErrIntakePending
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFenceBodyBytes+1))
	if err != nil || len(raw) > maxFenceBodyBytes || ctx.Err() != nil {
		return VerifiedFence{}, ErrIntakeAuthorityUnavailable
	}
	return VerifyDirIntakeFence(raw, c.pubKey, target, localSettlementSHA, challenge, time.Now().UTC())
}

func (c *AuthorityClient) CloseAndSettle(ctx context.Context, target admission.GuardedDirDrainTarget, localSettlementSHA string) (VerifiedFence, error) {
	return c.call(ctx, RouteCloseAndSettle, target, localSettlementSHA)
}

func (c *AuthorityClient) VerifyClosed(ctx context.Context, target admission.GuardedDirDrainTarget, localSettlementSHA string) (VerifiedFence, error) {
	return c.call(ctx, RouteVerifyClosed, target, localSettlementSHA)
}
