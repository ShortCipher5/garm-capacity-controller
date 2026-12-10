//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const (
	RouteExclusionLease  = "/v1/exclusion/lease"
	RouteExclusionRetire = "/v1/exclusion/retire"
)

// ExclusionLeaseRequest asks the separately administered host exclusion
// authority for a fresh challenge-bound DirExclusionEnvelope covering a lease.
type ExclusionLeaseRequest struct {
	Allocation nativeidentity.DirAllocation `json:"allocation"`
	PreStart   *nativeidentity.DirPreStart  `json:"pre_start,omitempty"`
	Challenge  string                       `json:"challenge"`
}

// ExclusionRetireRequest asks the separately administered host exclusion
// authority for a fresh challenge-bound DirExclusionEnvelope covering original
// physical storage retirement.
type ExclusionRetireRequest struct {
	Original  nativeidentity.DirIncarnation       `json:"original"`
	Process   nativeidentity.DirProcessRetirement `json:"process"`
	Challenge string                              `json:"challenge"`
}

// ExclusionClient is a pinned mTLS 1.3 client used by the native owner to
// obtain fresh host-exclusion permits without possessing the exclusion signing key.
type ExclusionClient struct {
	endpoint string
	http     *http.Client
}

func NewExclusionClient(endpoint, serverSPKI string, conf *tls.Config) (*ExclusionClient, error) {
	dest, err := url.Parse(endpoint)
	pinned, own := exactTLS(conf)
	if err != nil || dest.Scheme != "https" || dest.String() != "https://"+dest.Host || !addressOK(dest.Host) ||
		pinned == nil || !validHash(serverSPKI) || serverSPKI == own {
		return nil, ErrHeld
	}
	pinned.VerifyConnection = func(state tls.ConnectionState) error {
		if verifiedKey(&state) != serverSPKI {
			return ErrHeld
		}
		return nil
	}
	transport := &http.Transport{
		TLSClientConfig:     pinned,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 2 * time.Second,
	}
	return &ExclusionClient{
		endpoint: dest.String(),
		http: &http.Client{
			Transport: transport,
			Timeout:   8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *ExclusionClient) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func randomExclusionChallenge() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", ErrHeld
	}
	return hex.EncodeToString(raw[:]), nil
}

func (c *ExclusionClient) postRaw(ctx context.Context, route string, in any) (json.RawMessage, error) {
	if c == nil || c.http == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrHeld
	}
	raw := canonical(in)
	if len(raw) == 0 || len(raw) > bodyLimit {
		return nil, ErrHeld
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+route, bytes.NewReader(raw))
	if err != nil {
		return nil, ErrHeld
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, ErrHeld
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
		return nil, ErrHeld
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(body) == 0 || len(body) > 4096 || ctx.Err() != nil {
		return nil, ErrHeld
	}
	return json.RawMessage(body), nil
}

// RequestLease satisfies tier1writer.GuardedDirLeaseSource by generating a fresh
// challenge and fetching the signed DirExclusionEnvelope from the separate host
// exclusion authority.
func (c *ExclusionClient) RequestLease(ctx context.Context, a nativeidentity.DirAllocation, pre *nativeidentity.DirPreStart) (LeaseRequest, error) {
	challenge, err := randomExclusionChallenge()
	if err != nil {
		return LeaseRequest{}, err
	}
	exclusion, err := c.postRaw(ctx, RouteExclusionLease, ExclusionLeaseRequest{
		Allocation: a,
		PreStart:   pre,
		Challenge:  challenge,
	})
	if err != nil {
		return LeaseRequest{}, err
	}
	return LeaseRequest{
		PreStart:  pre,
		Challenge: challenge,
		Exclusion: exclusion,
	}, nil
}

// RequestRetirement satisfies tier1writer.GuardedDirRetirementExclusion.
func (c *ExclusionClient) RequestRetirement(ctx context.Context, original nativeidentity.DirIncarnation, process nativeidentity.DirProcessRetirement, challenge string) (json.RawMessage, error) {
	if !validHash(challenge) {
		return nil, ErrHeld
	}
	return c.postRaw(ctx, RouteExclusionRetire, ExclusionRetireRequest{
		Original:  original,
		Process:   process,
		Challenge: challenge,
	})
}

// Status reads the exclusion authority's durable continuity state and hold
// diagnostics (requires a reader-role mTLS client certificate).
func (c *ExclusionClient) Status(ctx context.Context) (ExclusionStatus, error) {
	raw, err := c.postRaw(ctx, RouteExclusionStatus, struct{}{})
	if err != nil {
		return ExclusionStatus{}, err
	}
	var out ExclusionStatus
	if json.Unmarshal(raw, &out) != nil {
		return ExclusionStatus{}, ErrHeld
	}
	return out, nil
}
