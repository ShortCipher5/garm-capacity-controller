//go:build linux

package dirintake

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const RouteReadContinuity = "/v1/egress/read-continuity"

type ContinuityEndpoint struct {
	Endpoint   string               `json:"endpoint"`
	ServerSPKI string               `json:"server_spki_sha256"`
	TLS        securefiles.TLSFiles `json:"tls"`
	Pin        ContinuityPin        `json:"pin"`
}

func (e ContinuityEndpoint) Open(intakeServerSPKI string) (*ContinuityClient, error) {
	if e.ServerSPKI == intakeServerSPKI {
		return nil, ErrContinuityBroken
	}
	trust, err := securefiles.LoadTLS(e.TLS)
	if err != nil {
		return nil, ErrContinuityBroken
	}
	return NewContinuityClient(e.Endpoint, e.ServerSPKI, trust, e.Pin)
}

// ContinuityClient has read-only credentials for an external enforcement
// authority. This repository supplies no production issuer for this protocol.
type ContinuityClient struct {
	transport *AuthorityClient
	pin       ContinuityPin
}

func NewContinuityClient(endpoint, serverSPKI string, trust *tls.Config, pin ContinuityPin) (*ContinuityClient, error) {
	if !pin.Valid() {
		return nil, ErrContinuityBroken
	}
	client, err := NewAuthorityClient(endpoint, serverSPKI, trust, pin.publicKey())
	if err != nil {
		return nil, ErrContinuityBroken
	}
	return &ContinuityClient{transport: client, pin: pin}, nil
}

func (c *ContinuityClient) Close() {
	c.transport.Close()
}

func (c *ContinuityClient) Read(ctx context.Context, query ContinuityRequest) (ContinuityEnvelope, error) {
	var env ContinuityEnvelope
	if ctx == nil || ctx.Err() != nil || !query.valid() ||
		query.LeaseID != c.pin.LeaseID || query.EnforcementSHA256 != c.pin.EnforcementSHA256 {
		return env, ErrContinuityBroken
	}
	body, err := json.Marshal(query)
	if err != nil {
		return env, ErrContinuityBroken
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.transport.endpoint+RouteReadContinuity, bytes.NewReader(body))
	if err != nil {
		return env, ErrContinuityBroken
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.transport.http.Do(req)
	if err != nil {
		return env, ErrContinuityBroken
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
		return env, ErrContinuityBroken
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFenceBodyBytes+1))
	if err != nil || len(raw) > maxFenceBodyBytes || ctx.Err() != nil || json.Unmarshal(raw, &env) != nil {
		return ContinuityEnvelope{}, ErrContinuityBroken
	}
	canonical, err := json.Marshal(env)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ContinuityEnvelope{}, ErrContinuityBroken
	}
	return env, nil
}

func (c *ContinuityClient) VerifyStart(ctx context.Context, binding ContinuityBinding, opening *ContinuityEnvelope) error {
	if opening == nil {
		return ErrContinuityBroken
	}
	// Require coverage through the start of this independent read and the
	// exact epoch observed during the immutable stock CREATE commission.
	env, err := c.pin.read(ctx, c.Read, binding, time.Now().UTC())
	if err != nil || !env.Statement.StartedAt.Equal(opening.Statement.StartedAt) {
		return ErrContinuityBroken
	}
	return nil
}

// ForPin reuses only the trusted transport. Each enrolled original has a
// distinct immutable lease, under the same separately pinned public key.
func (c *ContinuityClient) ForPin(pin ContinuityPin) (*ContinuityClient, error) {
	if c == nil || !pin.Valid() || c.pin.PublicKeyHex != pin.PublicKeyHex {
		return nil, ErrContinuityBroken
	}
	return &ContinuityClient{transport: c.transport, pin: pin}, nil
}
func (c *AuthorityClient) ForContinuity(pin ContinuityPin) (*AuthorityClient, error) {
	if c == nil || !pin.Valid() || len(c.continuity) != 1 || c.continuity[0].PublicKeyHex != pin.PublicKeyHex {
		return nil, ErrContinuityBroken
	}
	clone := *c
	clone.continuity = []ContinuityPin{pin}
	return &clone, nil
}
