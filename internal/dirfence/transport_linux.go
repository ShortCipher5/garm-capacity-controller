//go:build linux

package dirfence

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

const (
	RouteVerifyCurrent   = "/v1/fence/verify-current"
	RouteCurrent         = "/v1/fence/current"
	RouteAcquireDispatch = "/v1/fence/acquire-dispatch"
	RouteRenewDispatch   = "/v1/fence/renew-dispatch"
	RouteReleaseDispatch = "/v1/fence/release-dispatch"
	RoutePromote         = "/v1/fence/promote"
)

type VerifyRequest struct {
	Allocation nativeidentity.DirAllocation `json:"allocation"`
}

type VerifyResponse struct {
	AllocationSHA256 string            `json:"allocation_sha256"`
	Head             writeranchor.Head `json:"head"`
}

type RenewRequest struct {
	HoldID     string                       `json:"hold_id"`
	Allocation nativeidentity.DirAllocation `json:"allocation"`
}

type ReleaseRequest struct {
	HoldID string `json:"hold_id"`
}

type PromoteRequest struct {
	PreviousAllocationSHA string                       `json:"previous_allocation_sha256"`
	Next                  nativeidentity.DirAllocation `json:"next"`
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

func validAddr(address string) bool {
	host, port, err := net.SplitHostPort(address)
	n, pErr := strconv.ParseUint(port, 10, 16)
	ip := net.ParseIP(host)
	return err == nil && pErr == nil && n > 0 && ip != nil && (ip.IsLoopback() || ip.IsPrivate()) && strconv.FormatUint(n, 10) == port
}

// ServerRoles pins three distinct client SPKI SHA-256 roles:
//   - OwnerSPKI: VerifyCurrent, AcquireDispatch, RenewDispatch, ReleaseDispatch
//   - ReaderSPKI: VerifyCurrent, Current, and an optional hold on the exact commissioned first request
//   - PromoterSPKI: Promote, Current (operator / commissioning promotion)
type ServerRoles struct {
	WriterEnrollmentRequestKey string
	AdditionalReaders          []string
	OwnerSPKI                  string
	ReaderSPKI                 string
	PromoterSPKI               string
}

func NewServer(address string, conf *tls.Config, svc *Service, roles ServerRoles) (*http.Server, error) {
	pinned, own := exactTLS(conf)
	if !validAddr(address) || pinned == nil || svc == nil ||
		(roles.WriterEnrollmentRequestKey != "" && !validHex32(roles.WriterEnrollmentRequestKey)) ||
		!validHex32(roles.OwnerSPKI) || !validHex32(roles.ReaderSPKI) || !validHex32(roles.PromoterSPKI) ||
		own == roles.OwnerSPKI || own == roles.ReaderSPKI || own == roles.PromoterSPKI ||
		roles.OwnerSPKI == roles.ReaderSPKI || roles.OwnerSPKI == roles.PromoterSPKI || roles.ReaderSPKI == roles.PromoterSPKI {
		return nil, ErrUnavailable
	}
	readers := map[string]bool{roles.ReaderSPKI: true}
	if len(roles.AdditionalReaders) > 16 {
		return nil, ErrUnavailable
	}
	for _, key := range roles.AdditionalReaders {
		if !validHex32(key) || key == own || key == roles.OwnerSPKI || key == roles.PromoterSPKI || readers[key] {
			return nil, ErrUnavailable
		}
		readers[key] = true
	}
	pinned.ClientCAs = pinned.RootCAs
	pinned.ClientAuth = tls.RequireAndVerifyClientCert
	pinned.VerifyConnection = func(state tls.ConnectionState) error {
		key := verifiedPeerKey(&state)
		if key == roles.OwnerSPKI || readers[key] || key == roles.PromoterSPKI {
			return nil
		}
		return ErrUnavailable
	}
	srv := &http.Server{
		Addr:              address,
		TLSConfig:         pinned,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       2 * time.Second,
		MaxHeaderBytes:    4096,
	}
	srv.SetKeepAlivesEnabled(false)
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.RawPath != "" ||
			r.Header.Get("Content-Type") != "application/json" || r.ContentLength < 0 || r.ContentLength > maxRecordBytes {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxRecordBytes+1))
		if err != nil || len(raw) > maxRecordBytes {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		decode := func(dst any) bool {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			return dec.Decode(dst) == nil && dec.Decode(new(any)) == io.EOF
		}
		peer := verifiedPeerKey(r.TLS)
		enrollmentPeer := peer == roles.ReaderSPKI && roles.WriterEnrollmentRequestKey != ""
		var out any
		switch r.URL.Path {
		case RouteCurrent:
			if !readers[peer] && peer != roles.PromoterSPKI && peer != roles.OwnerSPKI {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			var empty struct{}
			if !decode(&empty) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			out, err = svc.Current(r.Context())
		case RouteVerifyCurrent:
			if peer != roles.OwnerSPKI && !readers[peer] {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			var req VerifyRequest
			if !decode(&req) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var head writeranchor.Head
			head, err = svc.VerifyCurrent(r.Context(), req.Allocation)
			if err == nil {
				out = VerifyResponse{AllocationSHA256: req.Allocation.Digest(), Head: head}
			}
		case RouteAcquireDispatch:
			if peer != roles.OwnerSPKI && !enrollmentPeer {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			var req VerifyRequest
			if !decode(&req) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if enrollmentPeer && req.Allocation.RequestKey != roles.WriterEnrollmentRequestKey {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			out, err = svc.acquireDispatch(r.Context(), peer, req.Allocation)
		case RouteRenewDispatch:
			if peer != roles.OwnerSPKI && !enrollmentPeer {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			var req RenewRequest
			if !decode(&req) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			out, err = svc.renewDispatch(r.Context(), peer, req.HoldID, req.Allocation)
		case RouteReleaseDispatch:
			if peer != roles.OwnerSPKI && !enrollmentPeer {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			var req ReleaseRequest
			if !decode(&req) || !validHex32(req.HoldID) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			out, err = struct{}{}, svc.releaseDispatch(peer, req.HoldID)
		case RoutePromote:
			if peer != roles.PromoterSPKI {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			var req PromoteRequest
			if !decode(&req) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			out, err = svc.Promote(r.Context(), req.PreviousAllocationSHA, req.Next)
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err != nil || r.Context().Err() != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		encoded, err := json.Marshal(out)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(encoded)
	})
	return srv, nil
}

// Client is a pinned mTLS 1.3 client of the independent generation fence.
// It implements tier1writer.GuardedDirGenerationFence directly.
type Client struct {
	endpoint string
	http     *http.Client
}

func NewClient(endpoint, serverSPKI string, trust *tls.Config) (*Client, error) {
	u, err := url.Parse(endpoint)
	pinned, own := exactTLS(trust)
	if err != nil || u.Scheme != "https" || u.String() != "https://"+u.Host || !validAddr(u.Host) ||
		pinned == nil || !validHex32(serverSPKI) || serverSPKI == own {
		return nil, ErrUnavailable
	}
	pinned.VerifyConnection = func(state tls.ConnectionState) error {
		if verifiedPeerKey(&state) != serverSPKI {
			return ErrUnavailable
		}
		return nil
	}
	transport := &http.Transport{
		TLSClientConfig:     pinned,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 2 * time.Second,
	}
	return &Client{
		endpoint: u.String(),
		http: &http.Client{
			Transport: transport,
			Timeout:   8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *Client) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *Client) post(ctx context.Context, route string, in, out any) error {
	if c == nil || c.http == nil || ctx == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	raw, err := json.Marshal(in)
	if err != nil || len(raw) > maxRecordBytes {
		return ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+route, bytes.NewReader(raw))
	if err != nil {
		return ErrUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
		return ErrSuperseded
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRecordBytes+1))
	if err != nil || len(body) > maxRecordBytes || json.Unmarshal(body, out) != nil {
		return ErrUnavailable
	}
	return nil
}

func (c *Client) Current(ctx context.Context) (GenerationRecord, error) {
	var out GenerationRecord
	err := c.post(ctx, RouteCurrent, struct{}{}, &out)
	if err == nil && !out.Valid() {
		return GenerationRecord{}, ErrConflict
	}
	return out, err
}

func (c *Client) VerifyCurrentHead(ctx context.Context, a nativeidentity.DirAllocation) (writeranchor.Head, error) {
	var out VerifyResponse
	if err := c.post(ctx, RouteVerifyCurrent, VerifyRequest{Allocation: a}, &out); err != nil {
		return writeranchor.Head{}, err
	}
	if out.AllocationSHA256 != a.Digest() || out.Head.Epoch == 0 || !validHex32(out.Head.CheckpointSHA256) {
		return writeranchor.Head{}, ErrSuperseded
	}
	return out.Head, nil
}

// VerifyCurrent satisfies tier1writer.GuardedDirGenerationFence.
func (c *Client) VerifyCurrent(ctx context.Context, a nativeidentity.DirAllocation) error {
	_, err := c.VerifyCurrentHead(ctx, a)
	return err
}

// WithCurrent satisfies tier1writer.GuardedDirGenerationFence. It acquires a
// server-side dispatch hold that blocks concurrent promotion, renews the hold
// while fn runs, cancels gateContext immediately on any renewal failure, and
// re-verifies the generation after fn returns.
func (c *Client) WithCurrent(ctx context.Context, a nativeidentity.DirAllocation, fn func(context.Context) error) error {
	if c == nil || ctx == nil || ctx.Err() != nil || fn == nil || !a.Valid() || !a.Staged() {
		return ErrSuperseded
	}
	var lease DispatchLease
	if err := c.post(ctx, RouteAcquireDispatch, VerifyRequest{Allocation: a}, &lease); err != nil {
		return err
	}
	if !validHex32(lease.HoldID) || lease.AllocationSHA256 != a.Digest() || lease.ExpiresAt.IsZero() {
		return ErrSuperseded
	}
	defer func() {
		relCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.post(relCtx, RouteReleaseDispatch, ReleaseRequest{HoldID: lease.HoldID}, new(struct{}))
	}()

	gateCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var lost atomic.Bool
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ttl := time.Until(lease.ExpiresAt)
		interval := ttl / 3
		if interval < 50*time.Millisecond {
			interval = 50 * time.Millisecond
		}
		if interval > time.Second {
			interval = time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-gateCtx.Done():
				return
			case <-ticker.C:
				renewCtx, stop := context.WithTimeout(gateCtx, 2*time.Second)
				var renewed DispatchLease
				err := c.post(renewCtx, RouteRenewDispatch, RenewRequest{HoldID: lease.HoldID, Allocation: a}, &renewed)
				stop()
				if err != nil || renewed.HoldID != lease.HoldID || renewed.AllocationSHA256 != a.Digest() {
					lost.Store(true)
					cancel()
					return
				}
			}
		}
	}()

	runErr := fn(gateCtx)
	close(done)
	wg.Wait()
	if runErr != nil {
		return runErr
	}
	if lost.Load() || gateCtx.Err() != nil {
		return ErrSuperseded
	}
	return c.VerifyCurrent(ctx, a)
}

func (c *Client) Promote(ctx context.Context, previousAllocationSHA string, next nativeidentity.DirAllocation) (GenerationRecord, error) {
	var out GenerationRecord
	err := c.post(ctx, RoutePromote, PromoteRequest{
		PreviousAllocationSHA: previousAllocationSHA,
		Next:                  next,
	}, &out)
	if err == nil && !out.Valid() {
		return GenerationRecord{}, ErrConflict
	}
	return out, err
}
