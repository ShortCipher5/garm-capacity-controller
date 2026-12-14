//go:build linux

package dirintake

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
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
	RouteCommission     = "/v1/intake/commission"
	RouteReadCommission = "/v1/intake/read-commission"
)

// AuthorityRoles defines pinned mTLS 1.3 client SPKI identities for the intake
// authority service. CommissionerSPKI (optional; defaults to OwnerSPKI when
// empty) authorizes pre-START stock CREATE broker commissioning.
type AuthorityRoles struct {
	OwnerSPKI        string
	ReaderSPKI       string
	CommissionerSPKI string
}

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

// TLSServerPin returns the local configured certificate's SPKI pin.
func TLSServerPin(conf *tls.Config) string {
	_, pin := exactTLS(conf)
	return pin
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
	return NewAuthorityServerWithRoles(address, conf, backend, AuthorityRoles{
		OwnerSPKI:        ownerSPKI,
		ReaderSPKI:       readerSPKI,
		CommissionerSPKI: ownerSPKI,
	})
}

// NewAuthorityServerWithRoles exposes the intake authority with an optional
// dedicated writer/commissioner SPKI identity for stock CREATE commissioning.
func NewAuthorityServerWithRoles(address string, conf *tls.Config, backend AuthorityBackend, roles AuthorityRoles) (*http.Server, error) {
	pinned, own := exactTLS(conf)
	ownerSPKI := roles.OwnerSPKI
	readerSPKI := roles.ReaderSPKI
	commSPKI := roles.CommissionerSPKI
	if commSPKI == "" {
		commSPKI = ownerSPKI
	}
	if !validAuthorityAddr(address) || pinned == nil || backend == nil ||
		!validHex32(ownerSPKI) || !validHex32(readerSPKI) || !validHex32(commSPKI) ||
		own == ownerSPKI || own == readerSPKI || own == commSPKI || ownerSPKI == readerSPKI {
		return nil, ErrIntakeAuthorityUnavailable
	}
	pinned.ClientCAs = pinned.RootCAs
	pinned.ClientAuth = tls.RequireAndVerifyClientCert
	pinned.VerifyConnection = func(state tls.ConnectionState) error {
		key := verifiedPeerKey(&state)
		if key == ownerSPKI || key == readerSPKI || key == commSPKI {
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
		peer := verifiedPeerKey(r.TLS)

		// Handle stock CREATE broker commissioning & readback routes.
		if r.URL.Path == RouteCommission || r.URL.Path == RouteReadCommission {
			comm, ok := backend.(BrokerCommissioner)
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var creq CommissionRequest
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if dec.Decode(&creq) != nil || dec.Decode(new(any)) != io.EOF || !creq.Valid() {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var rcpt CommissionReceipt
			if r.URL.Path == RouteCommission {
				if peer != commSPKI {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				rcpt, err = comm.Commission(r.Context(), creq)
			} else {
				if peer != commSPKI && peer != ownerSPKI && peer != readerSPKI {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				rcpt, err = comm.ReadCommission(r.Context(), creq)
			}
			if err != nil || r.Context().Err() != nil {
				w.WriteHeader(http.StatusConflict)
				return
			}
			out, err := json.Marshal(rcpt)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(out)
			return
		}

		var req AuthorityRequest
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || !validDrainTarget(req.Target) || !validHex32(req.Challenge) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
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
	endpoint            string
	pubKey              ed25519.PublicKey
	http                *http.Client
	continuity          []ContinuityPin
	prospectiveGuardian string
}

func NewAuthorityClient(endpoint, serverSPKI string, trust *tls.Config, pubKey ed25519.PublicKey, continuity ...ContinuityPin) (*AuthorityClient, error) {
	u, err := url.Parse(endpoint)
	pinned, own := exactTLS(trust)
	if err != nil || u.Scheme != "https" || u.String() != "https://"+u.Host || !validAuthorityAddr(u.Host) ||
		pinned == nil || !validHex32(serverSPKI) || serverSPKI == own || len(pubKey) != ed25519.PublicKeySize {
		return nil, ErrIntakeAuthorityUnavailable
	}
	if len(continuity) > 1 || len(continuity) == 1 && (!continuity[0].Valid() || continuity[0].PublicKeyHex == hex.EncodeToString(pubKey)) {
		return nil, ErrContinuityBroken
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
		endpoint:   u.String(),
		pubKey:     append(ed25519.PublicKey(nil), pubKey...),
		continuity: append([]ContinuityPin(nil), continuity...),
		http: &http.Client{
			Transport: transport,
			Timeout:   10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// NewProspectiveAuthorityClient pins only the guardian key while a lane has
// no allocation. No intake requests are allowed until the generation's exact
// continuity pin is supplied by the guarded lane enrollment.
func NewProspectiveAuthorityClient(endpoint, serverSPKI string, trust *tls.Config, pubKey ed25519.PublicKey, guardian string) (*AuthorityClient, error) {
	p := ContinuityPin{PublicKeyHex: guardian}
	if p.publicKey() == nil || guardian == hex.EncodeToString(pubKey) {
		return nil, ErrContinuityBroken
	}
	c, err := NewAuthorityClient(endpoint, serverSPKI, trust, pubKey)
	if err != nil {
		return nil, err
	}
	c.prospectiveGuardian = guardian
	return c, nil
}

func (c *AuthorityClient) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *AuthorityClient) call(ctx context.Context, route string, target admission.GuardedDirDrainTarget, localSettlementSHA string) (VerifiedFence, error) {
	if c == nil || c.prospectiveGuardian != "" || c.http == nil || ctx == nil || ctx.Err() != nil {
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
	return VerifyDirIntakeFence(raw, c.pubKey, target, localSettlementSHA, challenge, time.Now().UTC(), c.continuity...)
}

func (c *AuthorityClient) CloseAndSettle(ctx context.Context, target admission.GuardedDirDrainTarget, localSettlementSHA string) (VerifiedFence, error) {
	return c.call(ctx, RouteCloseAndSettle, target, localSettlementSHA)
}

func (c *AuthorityClient) VerifyClosed(ctx context.Context, target admission.GuardedDirDrainTarget, localSettlementSHA string) (VerifiedFence, error) {
	return c.call(ctx, RouteVerifyClosed, target, localSettlementSHA)
}

func (c *AuthorityClient) callCommission(ctx context.Context, route string, creq CommissionRequest) (CommissionReceipt, error) {
	if c == nil || c.prospectiveGuardian != "" || c.http == nil || ctx == nil || ctx.Err() != nil || !creq.Valid() {
		return CommissionReceipt{}, ErrIntakeAuthorityUnavailable
	}
	reqBody, err := json.Marshal(creq)
	if err != nil || len(reqBody) > maxFenceBodyBytes {
		return CommissionReceipt{}, ErrIntakeAuthorityUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+route, bytes.NewReader(reqBody))
	if err != nil {
		return CommissionReceipt{}, ErrIntakeAuthorityUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return CommissionReceipt{}, ErrIntakeAuthorityUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
		return CommissionReceipt{}, ErrIntakeConflict
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFenceBodyBytes+1))
	if err != nil || len(raw) > maxFenceBodyBytes || ctx.Err() != nil {
		return CommissionReceipt{}, ErrIntakeAuthorityUnavailable
	}
	var rcpt CommissionReceipt
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&rcpt) != nil || dec.Decode(new(any)) != io.EOF {
		return CommissionReceipt{}, ErrIntakeConflict
	}
	if err := VerifyCommissionReceipt(rcpt, c.pubKey, creq); err != nil {
		return CommissionReceipt{}, err
	}
	return rcpt, nil
}

func (c *AuthorityClient) Commission(ctx context.Context, creq CommissionRequest) (CommissionReceipt, error) {
	return c.callCommission(ctx, RouteCommission, creq)
}

func (c *AuthorityClient) ReadCommission(ctx context.Context, creq CommissionRequest) (CommissionReceipt, error) {
	return c.callCommission(ctx, RouteReadCommission, creq)
}

var _ BrokerCommissioner = (*AuthorityClient)(nil)
